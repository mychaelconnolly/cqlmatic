use cqlmatic::{app, contracts::*, environment::Pack};

fn check(query: &str, pack: Option<&Pack>) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context::default(),
        },
        pack,
    )
}

#[test]
fn bound_call_advice_keeps_the_connective_and_negation() {
    for (query, replacement) in [
        (
            r#"label =~ in(values=["mint"]) or rank=3"#,
            r#"case { label =~ in(values=["mint"]); rank=3 }"#,
        ),
        (
            r#"rank=3 or label =~ in(values=["mint"])"#,
            r#"case { rank=3; label =~ in(values=["mint"]) }"#,
        ),
        (
            r#"rank=3 not addr =~ cidr("198.51.100.0/24")"#,
            r#"rank=3 | addr =~ !cidr(subnet="198.51.100.0/24")"#,
        ),
    ] {
        let result = check(query, None);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(replacement)),
            "{query}: {result:?}"
        );
        assert_eq!(check(replacement, None).outcome, Outcome::Ready);
    }
    let query = r#"rank=3 label =~ in(values=["mint"]) or score=4"#;
    let result = check(query, None);
    assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains(['|', '{'])),
        "{result:?}"
    );
}

#[test]
fn a_line_comment_cannot_swallow_a_suggested_stage() {
    let query = "rank=3 // keep this condition\nlabel =~ in(values=[\"mint\"])";
    let result = check(query, None);
    assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("Write rank=3")),
        "{result:?}"
    );
}

#[test]
fn incomplete_or_ambiguous_wildcards_get_no_partial_rewrite() {
    for query in [
        r#"label =~ *"mint tea"*"#,
        "label =~ *`mint`*",
        r#"label =~ """#,
        r#"label =~ "mint`tea""#,
    ] {
        let result = check(query, None);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("label=")),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn unfinished_single_quoted_colon_chain_gets_no_partial_rewrite() {
    let query = "eventClass:'garden'+BadgeName:'";
    let result = check(query, None);
    assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    assert!(result.diagnostics.iter().any(|d| d.code == "CQL_QUOTE"));
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("eventClass=")),
        "{result:?}"
    );
}

#[test]
fn negated_regex_advice_preserves_negation_and_only_legal_flags() {
    for (query, replacement) in [
        ("label !=~ /mint/gi", "label!=/mint/i"),
        ("label =~ !/mint/gi", "label!=/mint/i"),
        ("rank=3 label =~ !/mint/i", "label!=/mint/i"),
    ] {
        let result = check(query, None);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(replacement)),
            "{query}: {result:?}"
        );
        assert_eq!(check(replacement, None).outcome, Outcome::Ready);
    }
    for query in ["label !=~ /(?<plant>mint)/", "label =~ !/(?<plant>mint)/"] {
        let result = check(query, None);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("cannot capture"))
                && !result
                    .diagnostics
                    .iter()
                    .any(|d| d.message.contains("label!=")),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn bound_path_advice_uses_ordinary_comparisons() {
    for (query, replacement) in [
        ("rank=3 label=~/mint/path", r#"label="/mint/path""#),
        ("rank=3 label =~ /mint/tea/bin", r#"label="/mint/tea/bin""#),
        ("rank=3 label=~/mint", r#"label="/mint""#),
    ] {
        let result = check(query, None);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(replacement)),
            "{query}: {result:?}"
        );
        assert_eq!(check(replacement, None).outcome, Outcome::Ready);
    }
}

#[test]
fn mapped_colon_advice_offers_a_comparison_and_the_original_text() {
    let pack: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    let mut data = pack.data;
    for name in ["host.name", "event.code", "destination.port"] {
        let mut field = data.fields[0].clone();
        field["id"] = format!("env:field:example:{name}").into();
        field["path"] = name.into();
        data.fields.push(field);
    }
    let pack = Pack::new(pack.environment, pack.created_at, data).unwrap();
    for (query, comparison, text) in [
        ("user:443", "user=443", r#""user:443""#),
        ("host.name:443", "host.name=443", r#""host.name:443""#),
        ("event.code:4625", "event.code=4625", r#""event.code:4625""#),
        (
            "destination.port:443",
            "destination.port=443",
            r#""destination.port:443""#,
        ),
        ("user:null", r#"user="null""#, r#""user:null""#),
        (
            "user:device.name",
            r#"user="device.name""#,
            r#""user:device.name""#,
        ),
    ] {
        let result = check(query, Some(&pack));
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| {
                d.code == "CQL_OPERATOR_TEXT"
                    && d.message.contains(comparison)
                    && d.message.contains(text)
            }),
            "{query}: {result:?}"
        );
        for replacement in [comparison, text] {
            assert_eq!(check(replacement, Some(&pack)).outcome, Outcome::Ready);
        }
    }
}
