use cqlmatic::{app, contracts::*, environment::Pack};
use proptest::{collection::vec, prelude::*, sample::select, test_runner::*};
use std::cell::Cell;

fn check(query: &str, pack: Option<&Pack>, strict: bool) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context {
                require_observed: strict,
                ..Context::default()
            },
        },
        pack,
    )
}

#[test]
fn regex_literals_bind_in_every_filter_position() {
    for query in [
        "rank=3 label =~ /mint/i",
        "label =~ /mint/i rank=3",
        "label =~ /mint/i and rank=3",
        "label =~ /mint/i or rank=4",
        "label=~/mint/i zone =~ /west/",
        "not label =~ /mint/i rank=3",
        "!label=~/mint/i rank=3",
        "(label=~/mint/i or rank=4) zone=west",
        "case { rank=3 label =~ /mint/i; * }",
        "groupBy([label]) | _count>0 label=~/mint/i",
        r#"createEvents(["label=mint"]) | kvParse() | rank=3 label =~ /mint/i"#,
        "rank=3 label =~ /(?<plant>mint)/ | plant=*",
        "rank=3 label=~/mint/g",
    ] {
        let result = check(query, None, false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn refused_bindings_explain_how_to_rewrite_the_filter() {
    for (query, hints) in [
        ("label !=~ /mint/i", &["label!=/mint/i"][..]),
        (r#"label =~ "mint""#, &[r#"label="mint""#, "label=/mint/"]),
        (
            r#"rank=3 label =~ "mint""#,
            &[r#"label="mint""#, "label=/mint/"],
        ),
        ("rank=3 label =~ *", &["label=*"]),
        (
            r#"rank=3 addr =~ cidr("198.51.100.0/24")"#,
            &["pipe", "addr =~ cidr("],
        ),
        (
            r#"label =~ in(values=["mint"]) rank=3"#,
            &["pipe", "label =~ in("],
        ),
        (
            r#"rank=3 or label=~wildcard("min*")"#,
            &["case { rank=3; label =~ wildcard("],
        ),
        (
            r#"rank=3 addr =~ !cidr("198.51.100.0/24")"#,
            &["pipe", "addr =~ !cidr("],
        ),
        (
            r#"not addr =~ cidr("198.51.100.0/24")"#,
            &[r#"addr =~ !cidr(subnet="198.51.100.0/24")"#],
        ),
        (
            r#"(label =~ in(values=["mint"]))"#,
            &["own stage", "label =~ in("],
        ),
    ] {
        let result = check(query, None, false);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        for hint in hints {
            assert!(
                result.diagnostics.iter().any(|d| d.message.contains(hint)),
                "{query}, expected {hint:?}: {result:?}"
            );
        }
    }
}

#[test]
fn capture_rules_and_function_placement_still_apply() {
    for (query, code) in [
        (
            "rank=4 or label =~ /(?<plant>mint)/",
            "CQL_UNSUPPORTED_REGEX_FILTER_COMPOSITION",
        ),
        ("not label=~/(?<plant>mint)/", "CQL_NEGATED_CAPTURE"),
    ] {
        let result = check(query, None, false);
        assert_ne!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {result:?}"
        );
    }
    let call = r#"cidr(addr, subnet="198.51.100.0/24")"#;
    assert_eq!(
        check(&format!("not {call}"), None, false).outcome,
        Outcome::Ready
    );
    for joiner in [" ", " or "] {
        let query = format!("rank=3{joiner}{call}");
        let result = check(&query, None, false);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
    }
}

// A field regex has the same meaning with = or =~ wherever a filter term stands.
#[test]
fn bound_regexes_match_the_ordinary_comparison() {
    compare_regex_spellings(false);
}

#[test]
fn bound_regexes_match_under_strict_grounding() {
    compare_regex_spellings(true);
}

fn compare_regex_spellings(strict: bool) {
    let config = contextualize_config(Config {
        cases: 384,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    });
    let count = config.cases;
    let pack: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    let fields = select(["user", "alias", r#""alias label""#].as_slice());
    let patterns = select(
        [
            "/^mint/",
            "/[mn]int/i",
            "/m.nt/F",
            "/mint/g",
            "/(?<plant>mint)/",
            "/(?<plant>mint)/g",
            "/mint/im",
            r"/mint\/tea/",
        ]
        .as_slice(),
    );
    let terms = vec((fields, patterns), 1..=4);
    let inputs = (terms, 0..9usize, 1..10u8);
    let exercised = Cell::new(0);
    TestRunner::new(config)
        .run(&inputs, |(terms, form, rank)| {
            let query = |op| {
                let tests = terms
                    .iter()
                    .map(|(field, re)| format!("{field}{op}{re}"))
                    .collect::<Vec<_>>()
                    .join(" and ");
                match form {
                    0 => format!("rank={rank} {tests}"),
                    1 => format!("{tests} and rank={rank}"),
                    2 => format!("rank={rank} or ({tests})"),
                    3 => format!("not ({tests}) rank={rank}"),
                    4 => format!("!({tests}) rank={rank}"),
                    5 => format!("case {{ rank={rank} {tests}; * }}"),
                    6 => format!("groupBy([user]) | _count>{rank} {tests}"),
                    7 => {
                        format!(r#"createEvents(["user=mint"]) | kvParse() | {tests} rank={rank}"#)
                    }
                    _ => format!("rank={rank} {tests} | plant=*"),
                }
            };
            let plain = query("=");
            let expected = check(&plain, Some(&pack), strict);
            let codes = |result: &Analysis| {
                result
                    .diagnostics
                    .iter()
                    .map(|d| (d.code.clone(), d.severity.clone()))
                    .collect::<Vec<_>>()
            };
            for op in ["=~", " =~ "] {
                let bound = query(op);
                let actual = check(&bound, Some(&pack), strict);
                prop_assert_eq!(
                    (
                        &actual.outcome,
                        &actual.validation.status,
                        codes(&actual),
                        &actual.grounding.missing
                    ),
                    (
                        &expected.outcome,
                        &expected.validation.status,
                        codes(&expected),
                        &expected.grounding.missing
                    ),
                    "strict={}\n{}\n{}\nmap fields: user\n{:#?}\n{:#?}",
                    strict,
                    plain,
                    bound,
                    expected,
                    actual
                );
            }
            exercised.set(exercised.get() + 1);
            Ok(())
        })
        .unwrap();
    assert_eq!(exercised.get(), count);
}
