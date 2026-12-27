use cqlmatic::{
    app,
    contracts::{Acceptance, Analysis, CheckRequest, Context, Diagnostic, Outcome},
    environment::{Pack, PackData},
    language::{
        ast::{Filter, Pattern, Step},
        parser,
    },
};
use proptest::{
    collection::vec,
    option::weighted,
    prelude::*,
    sample::{Index, select},
    test_runner::{Config, RngSeed, TestCaseError, TestRunner, contextualize_config},
};
use serde_json::{from_value, json};
use std::cell::Cell;

const UNMAPPED: &str = "CQL_UNMAPPED_SOURCE";
type Map = [Vec<(u8, u8)>];

fn repo(index: usize) -> String {
    format!("synthetic_repo_{index}")
}

fn dataset(repo: usize, kind: usize, index: u8) -> String {
    format!("dataset_{repo}_{kind}_{index}")
}

fn date(day: u8) -> String {
    format!("2026-01-{day:02}")
}

fn pack(map: &Map) -> Pack {
    let mut data = PackData::default();
    for (r, types) in map.iter().enumerate() {
        for (t, &(end_day, dataset_count)) in types.iter().enumerate() {
            let provenance = format!("prov:source:{r}:{t}");
            let window = format!("2026-01-01T00:00:00Z/{}T23:00:00Z", date(end_day));
            let datasets: Vec<_> = (0..dataset_count).map(|i| dataset(r, t, i)).collect();
            data.provenance.push(json!({
                "id": provenance, "source_type": "mcp-observation", "canonical_source": "synthetic",
                "retrieved_at": "2026-02-01T00:00:00Z", "redaction_status": "none",
                "coverage_status": "complete", "observation_window": window,
            }));
            data.sources.push(json!({
                "id": format!("env:repo:source:{r}:{t}"), "kind": "repo", "name": repo(r),
                "selectors": {"repo": repo(r), "type": format!("kind_{t}")},
                "relationship": {"datasets": datasets}, "inventory_status": "observed-only",
                "evidence": {"observed": true, "observation_window": window},
                "provenance_ids": [provenance],
            }));
        }
    }
    let environment = from_value(json!({
        "cloud": "us1", "tenant": "0".repeat(32), "view": "all",
    }))
    .unwrap();
    Pack::new(environment, "2026-03-01T00:00:00Z".into(), data).unwrap()
}

fn check(query: &str, pack: &Pack, strict: bool) -> Analysis {
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed: strict,
                accept_mixed_record_kinds: strict,
                ..Context::default()
            },
        },
        Some(pack),
    )
}

fn unmapped(result: &Analysis) -> Option<&Diagnostic> {
    result.diagnostics.iter().find(|d| d.code == UNMAPPED)
}

fn mentions_parser_change(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    (message.contains("parser") || message.contains("#type"))
        && [
            "chang",
            "switch",
            "mov",
            "replac",
            "reassign",
            "renam",
            "different",
            "updat",
            "new parser",
            "retir",
        ]
        .iter()
        .any(|word| message.contains(word))
}

fn known_tags(filter: &Filter, repo: &str, datasets: &[String]) -> bool {
    match filter {
        Filter::And(filters) => filters.iter().all(|f| known_tags(f, repo, datasets)),
        Filter::Compare {
            field,
            op,
            value: Pattern::Text(value),
            ..
        } if op == "=" => match field.as_str() {
            "#repo" => value == repo,
            "#event.dataset" => datasets.contains(value),
            _ => false,
        },
        _ => false,
    }
}

fn check_advice(
    map: &Map,
    r: usize,
    t: usize,
    query_dataset: Option<&str>,
    strict: bool,
) -> Result<(), TestCaseError> {
    let repo = repo(r);
    let kind = format!("kind_{t}");
    let mut query = format!("#repo={repo} #type={kind}");
    if let Some(dataset) = query_dataset {
        query.push_str(&format!(" #event.dataset={dataset}"));
    }
    let mut datasets: Vec<_> = map[r]
        .iter()
        .enumerate()
        .flat_map(|(t, &(_, count))| (0..count).map(move |i| dataset(r, t, i)))
        .collect();
    datasets.extend(query_dataset.map(str::to_owned));
    let newest = date(map[r].iter().map(|&(end_day, _)| end_day).max().unwrap());
    let pack = pack(map);
    let result = check(&query, &pack, strict);
    let context = format!(
        "\nquery: {query}\nmap (indexed repositories and types, with end days and dataset counts): {map:?}\n\
         expected: blocking {UNMAPPED} naming {kind} and {newest}, explaining a possible parser change, \
         and offering a working #repo={repo} selector without #type, with any dataset from {datasets:?}\n\
         actual: {:?}, {:?}",
        result.outcome, result.diagnostics
    );
    prop_assert!(
        result.validation.status == Acceptance::Accepted,
        "{context}"
    );
    prop_assert!(result.outcome == Outcome::NeedsFix, "{context}");
    let Some(finding) = unmapped(&result) else {
        return Err(TestCaseError::fail(context));
    };
    let message = &finding.message;
    prop_assert!(
        message.contains(&kind) && message.contains(&newest),
        "{context}"
    );
    prop_assert!(mentions_parser_change(message), "{context}");
    let spans: Vec<_> = message.split('`').collect();
    let suggestions: Vec<_> = spans
        .windows(3)
        .step_by(2)
        .map(|span| span[1])
        .filter(|text| text.starts_with("#repo=") && !text.contains("#type"))
        .collect();
    prop_assert!(!suggestions.is_empty(), "{context}");
    for selector in suggestions {
        let parsed = parser::parse(selector);
        prop_assert!(
            parsed.is_ok_and(|pipeline| !pipeline.steps.is_empty()
                && pipeline.steps.iter().all(|step| matches!(step,
                    Step::Filter(filter) if known_tags(filter, &repo, &datasets)))),
            "unexpected selector {selector:?}{context}"
        );
        let replay = check(selector, &pack, false);
        prop_assert!(
            replay.outcome == Outcome::Ready && unmapped(&replay).is_none(),
            "selector {selector:?} rechecked as {:?}, {:?}{context}",
            replay.outcome,
            replay.diagnostics
        );
    }
    Ok(())
}

fn generated_advice(strict: bool) {
    const CASES: u32 = 192;
    let sources = vec(vec((2u8..=24, 0u8..=2), 1..=3), 1..=3);
    let inputs = (sources, any::<Index>(), 0usize..4, any::<bool>());
    let config = contextualize_config(Config {
        cases: CASES,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    });
    // The lowest count over ten seeds was 84 of 192.
    let floor = u64::from(config.cases) * 41 / u64::from(CASES);
    let exercised = Cell::new(0u32);
    TestRunner::new(config)
        .run(&inputs, |(map, r, t, include_dataset)| {
            let r = r.index(map.len());
            if t >= map[r].len() {
                let query_dataset = (include_dataset && !strict).then_some("dataset_from_query");
                check_advice(&map, r, t, query_dataset, strict)?;
                exercised.set(exercised.get() + 1);
            }
            Ok(())
        })
        .unwrap_or_else(|error| panic!("{error}"));
    let count = exercised.get();
    println!("{count} inputs exercised the rule");
    assert!(
        u64::from(count) >= floor,
        "only {count} inputs exercised the rule"
    );
}

/// An unknown type in a known repository gets dated advice and a working selector independent of
/// the parser name.
#[test]
fn an_unmapped_type_gets_a_dated_selector() {
    generated_advice(false);
}

/// Requiring observed evidence does not suppress the advice for a literal source.
#[test]
fn an_unmapped_type_gets_a_dated_selector_in_strict_checks() {
    generated_advice(true);
}

/// A condition as a query spells it, the types that can pass it and the types that it can drop,
/// one bit for each of six types.
type Condition = (String, u8, u8);

fn or(any: Vec<Condition>) -> Condition {
    let any = any.into_iter();
    let any = any.reduce(|x, y| (x.0 + " or " + &y.0, x.1 | y.1, x.2 & y.2));
    let (text, passes, drops) = any.unwrap();
    (format!("({text})"), passes, drops)
}

fn and(all: Vec<Condition>) -> Condition {
    let all = all.into_iter();
    let all = all.reduce(|x, y| (x.0 + " and " + &y.0, x.1 & y.1, x.2 | y.2));
    let (text, passes, drops) = all.unwrap();
    (format!("({text})"), passes, drops)
}

fn not((text, passes, drops): Condition) -> Condition {
    let text = match text.strip_prefix("#type=") {
        Some(name) => format!("#type!={name}"),
        None => format!("not {text}"),
    };
    (text, drops, passes)
}

/// Conditions that name types, alone or as alternatives, and one on another field.
fn names() -> impl Strategy<Value = Condition> {
    let name = (0u8..6).prop_map(|t| (format!("#type=kind_{t}"), 1 << t, !(1 << t)));
    let other = Just(("user.name=alice".to_owned(), !0, !0));
    prop_oneof![2 => name.clone(), 3 => vec(name, 2..=4).prop_map(or), 1 => other]
}

/// An `in()` with one to four types, or its negation, and one with the same words for another field.
fn lists() -> impl Strategy<Value = Condition> {
    let list = vec(0u8..6, 1..=4).prop_map(|types| {
        let values: Vec<_> = types.iter().map(|t| format!("\"kind_{t}\"")).collect();
        let passes = types.iter().fold(0, |all, t| all | 1 << t);
        let text = format!("in(#type, values=[{}])", values.join(", "));
        (text, passes, !passes)
    });
    let other = Just(("in(user.name, values=[\"kind_0\"])".to_owned(), !0, !0));
    prop_oneof![2 => list.clone(), 2 => list.prop_map(not), 1 => other]
}

/// These, joined and negated at any depth. They can leave the source open.
fn trees() -> impl Strategy<Value = Condition> {
    names().prop_recursive(2, 6, 3, |inner| {
        let some = vec(inner.clone(), 2..=3);
        prop_oneof![
            some.clone().prop_map(or),
            some.prop_map(and),
            inner.prop_map(not)
        ]
    })
}

/// The rule: a check lists exactly the mapped sources of the query's repository whose `#type`
/// passes the filters at the start of the query that selects them. The query of a join has its own
/// filters. A query over the same events, in a function or a branch, adds no source, and neither
/// does a condition after another step take one away. The list may be missing when no source is
/// left, or when a comparison of the type is negated or stands beside a condition on another field.
#[test]
fn a_check_lists_the_types_that_pass_the_first_filters() {
    const CASES: u32 = 768;
    let stage = || prop_oneof![2 => names(), 3 => lists(), 1 => trees()];
    let closed = || prop_oneof![1 => names(), 1 => lists()];
    let later = select(vec![
        " | groupBy(host.name, function={LATER | count()})",
        " | case { LATER | x := 1; * | x := 2 }",
        " | x := 1 | LATER",
    ]);
    let later = weighted(0.4, (later, stage()));
    let joined = weighted(0.3, vec(closed(), 1..=2));
    let inputs = (
        1usize..=6,
        vec(stage(), 1..=3),
        later,
        joined,
        any::<bool>(),
    );
    let config = contextualize_config(Config {
        cases: CASES,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    });
    // The lowest count over ten seeds was 300 of 768.
    let floor = u64::from(config.cases) * 150 / u64::from(CASES);
    let exercised = Cell::new(0u32);
    TestRunner::new(config)
        .run(&inputs, |(mapped, stages, later, joined, strict)| {
            let select = |stages: Vec<Condition>| {
                let texts: Vec<_> = stages.iter().map(|x| x.0.clone()).collect();
                let passes = stages.iter().fold(!0u8, |all, x| all & x.1);
                (format!("#repo={} | {}", repo(0), texts.join(" | ")), passes)
            };
            let (mut query, mut passes) = select(stages);
            let open = query.contains("!=") || query.contains("not (") || query.contains("alice");
            if let Some((text, condition)) = later {
                query.push_str(&text.replace("LATER", &condition.0));
            }
            if let Some(joined) = joined.filter(|_| !open) {
                let (joined, also) = select(joined);
                query.push_str(&format!(" | join({{{joined}}}, field=user.name)"));
                passes |= also;
            }
            let everything = u8::MAX >> (8 - mapped);
            let expected = passes & everything;
            let pack = pack(&[vec![(2, 0); mapped], vec![(4, 0)]]);
            let result = check(&query, &pack, strict);
            let listed = &result.grounding.mapped_sources;
            let context = format!(
                "\nquery: {query}\n{mapped} mapped types, expected bits {expected:#08b}\nactual: {listed:?}, {:?}",
                result.diagnostics
            );
            prop_assert!(result.validation.status == Acceptance::Accepted, "{context}");
            if listed.is_empty() {
                prop_assert!(expected == 0 || open, "nothing listed{context}");
                return Ok(());
            }
            let mut bits = 0;
            for source in listed {
                let prefix = format!("#repo={} #type=kind_", repo(0));
                let Some(kind) = source.selector.strip_prefix(&prefix) else {
                    return Err(TestCaseError::fail(format!("{source:?}{context}")));
                };
                bits |= 1 << kind.parse::<u8>().unwrap();
            }
            prop_assert!(bits == expected, "listed bits {bits:#08b}{context}");
            exercised.set(exercised.get() + u32::from(bits != everything));
            Ok(())
        })
        .unwrap_or_else(|error| panic!("{error}"));
    let count = exercised.get();
    println!("{count} inputs exercised the rule");
    assert!(
        u64::from(count) >= floor,
        "only {count} inputs exercised the rule"
    );
}

#[test]
fn an_unmapped_type_still_blocks() {
    let pack = pack(&[vec![(2, 0)]]);
    let query = "#repo=synthetic_repo_0 #type=kind_1";
    for strict in [false, true] {
        let result = check(query, &pack, strict);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(unmapped(&result).is_some(), "{query}: {result:?}");
    }
}

#[test]
fn a_mapped_pair_has_no_unmapped_source_finding() {
    let pack = pack(&[vec![(2, 0), (3, 1)], vec![(4, 2)]]);
    for strict in [false, true] {
        let query = "#repo=synthetic_repo_0 #type=kind_1";
        let result = check(query, &pack, strict);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(unmapped(&result).is_none(), "{query}: {result:?}");
    }
}

#[test]
fn an_unmapped_repository_gets_no_parser_change_advice() {
    let pack = pack(&[vec![(2, 0), (3, 1)], vec![(4, 2)]]);
    for strict in [false, true] {
        for query in [
            "#repo=synthetic_repo_3 #type=kind_0",
            "#repo=synthetic_repo_3 #type=kind_3",
        ] {
            let result = check(query, &pack, strict);
            let finding = unmapped(&result).unwrap_or_else(|| panic!("{query}: {result:?}"));
            assert!(
                !mentions_parser_change(&finding.message),
                "{query}: {finding:?}"
            );
        }
    }
}
