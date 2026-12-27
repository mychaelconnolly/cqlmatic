use cqlmatic::{app, contracts::*};
use serde_json::json;

const CODE: &str = "CQL_OR_NO_EFFECT";
const NOTE: &str = "CQL_OR_PRECEDENCE";

fn check(query: &str) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context::default(),
        },
        None,
    )
}

#[test]
fn required_equality_blocks_a_dead_or_unconditional_alternative() {
    for (filter, alternative, effect) in [
        (
            "#type=amber score=low or #type=violet",
            "#type = \"violet\"",
            "never matches",
        ),
        (
            "#type=amber score=low or #type=amber label=/open/",
            "#type = \"amber\"",
            "always matches",
        ),
    ] {
        for query in [
            filter.into(),
            format!("case {{ {filter}; * }}"),
            format!("join({{ {filter} }}, field=label)"),
        ] {
            let result = check(&query);
            assert_eq!(result.validation.status, Acceptance::Accepted, "{query}");
            assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
            let diagnostic = result.diagnostics.iter().find(|d| d.code == CODE).unwrap();
            assert_eq!(diagnostic.severity, Severity::Warning, "{query}");
            for text in [alternative, effect, "read as", "To group"] {
                assert!(diagnostic.message.contains(text), "{query}: {diagnostic:?}");
            }
            let (_, suggestion) = diagnostic.message.split_once("write `").unwrap();
            let (suggestion, _) = suggestion.split_once('`').unwrap();
            let suggested = query.replace(filter, suggestion);
            assert_eq!(check(&suggested).outcome, Outcome::Ready, "{suggested}");
            assert!(result.diagnostics.iter().all(|d| d.code != NOTE), "{query}");
        }
    }
}

#[test]
fn required_equalities_follow_conjunctions_and_filter_stages() {
    for query in [
        "hue=x (mark=y or hue=z)",
        "hue=x (zone=x (mark=y or (hue=z type=t)))",
        "(hue=x zone=z) ((mark=y or hue=z) and type=t)",
        "hue=x | state=* | mark=y or hue=z",
        "hue=x | mark=y or hue=x",
        "case { hue=x | mark=y or hue=z; * }",
    ] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d.code == CODE),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn a_matchable_disjunction_stays_ready() {
    for query in [
        "(hue=x mark=y) or (hue=z mark=w)",
        "hue=x (mark=y or mark=z)",
        "hue=x or hue=z mark=y",
        "hue=* mark=y or hue=z",
        "hue=x* mark=y or hue=xa",
        "hue=\"x?\" mark=y or hue=xa",
        "hue=/x/ mark=y or hue=xa",
        "not hue=x mark=y or hue=z",
        "hue!=x mark=y or hue=z",
        "hue=x (mark=y or (hue=x area=z))",
        "hue=x or (mark=y or hue=z)",
        "(hue=x mark=y) or (mark=y or hue=z)",
        "hue=x mark=y or #hue=z",
        "hue=x mark=y or Hue=z",
        "hue[0]=x mark=y or hue[0]=z",
        "hue=1 mark=y or hue=1.0",
        "hue=x opened mark=y or area=z",
        "hue=x | hue:=\"z\" | mark=y or hue=z",
        "hue=x | label=/(?<hue>z)/ | mark=y or hue=z",
        r#"hue=x | regex("(?<hue>z)", field=label, strict=true) | mark=y or hue=z"#,
        "hue=x | join({mark=y or hue=z}, field=label)",
        "case { hue=x; mark=y or hue=z; * }",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(result.diagnostics.iter().all(|d| d.code != CODE), "{query}");
    }
}

#[test]
fn precedence_notes_still_explain_other_mixed_groups() {
    let query = "hue=x mark=y or hue=z zone=x or scope=y";
    let result = check(query);
    assert!(
        result.diagnostics.iter().any(|d| d.code == CODE),
        "{result:?}"
    );
    assert!(
        result.diagnostics.iter().any(|d| d.code == NOTE),
        "{result:?}"
    );
    let result = check("hue=x mark=y or zone=z");
    let note = result.diagnostics.iter().find(|d| d.code == NOTE).unwrap();
    assert_eq!(note.severity, Severity::Info);
    assert_eq!(
        note.message,
        "or binds tighter than and: this is read as (hue = \"x\" AND (mark = \"y\" OR zone = \"z\")). Add parentheses to make the intent explicit."
    );
    let result = check("zone=x hue=y or hue=z");
    let note = result.diagnostics.iter().find(|d| d.code == NOTE).unwrap();
    assert!(note.message.contains("the platform reads"), "{note:?}");
    assert!(
        note.message
            .contains("(zone = \"x\" AND (hue = \"y\" OR hue = \"z\"))"),
        "{note:?}"
    );
    assert!(!note.message.contains("write `"), "{note:?}");
}

#[test]
fn typed_generation_checks_required_equalities() {
    for alternative in ["x", "z"] {
        let request = json!({
            "schema_version": 1,
            "input": {"mode":"plan","plan": {"source": {}, "filters": [
                {"op":"eq","field":"hue","value":"x"},
                {"op":"any","items":[
                    {"op":"eq","field":"mark","value":"y"},
                    {"op":"eq","field":"hue","value":alternative}
                ]}
            ]}}
        });
        let result = app::generate(serde_json::from_value(request).unwrap(), None);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
        assert!(result.query.is_none());
        assert!(
            result.diagnostics.iter().any(|d| d.code == CODE),
            "{result:?}"
        );
    }
}

#[test]
fn rewrites_keep_each_side_complete() {
    for (query, expected) in [
        (
            "#type=amber score=low or #type=amber label=/open/",
            r#"(#type = "amber" score = "low") or (#type = "amber" label = /open/)"#,
        ),
        (
            "#type=amber score=low or #type=violet score=high or #type=indigo score=mid",
            r#"(#type = "amber" score = "low") or (#type = "violet" score = "high") or (#type = "indigo" score = "mid")"#,
        ),
        (
            "#type=amber not score=low or #type=violet",
            r#"(#type = "amber" !(score = "low")) or (#type = "violet")"#,
        ),
        (
            "#type=amber /* first */ score=low // second\nor #type=violet // third\n| count()",
            r#"(#type = "amber" score = "low") or (#type = "violet")"#,
        ),
    ] {
        let result = check(query);
        let warnings: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == CODE)
            .collect();
        assert_eq!(warnings.len(), 1, "{query}: {result:?}");
        let diagnostic = &warnings[0];
        assert!(diagnostic.message.contains("source"), "{diagnostic:?}");
        let (_, offered) = diagnostic.message.split_once("write `").unwrap();
        assert_eq!(offered.split_once('`').unwrap().0, expected, "{query}");
        assert_eq!(check(expected).outcome, Outcome::Ready, "{expected}");
    }
}

#[test]
fn unsafe_rewrites_are_withheld() {
    for query in [
        "#type=amber score=low or #type=amber",
        "mark=y or hue=x hue=z",
        "#type=amber label=?{label=\"*\"} or #type=violet",
        "#type=amber label=?label or #type=violet",
    ] {
        let result = check(query);
        let warning = result.diagnostics.iter().find(|d| d.code == CODE).unwrap();
        assert!(!warning.message.contains("write `"), "{query}: {warning:?}");
    }
}

#[test]
fn defaults_do_not_prove_a_required_value() {
    for query in [
        "hue=?{hue=x} (mark=y or hue=z)",
        "hue=?{hue=x} | mark=y or hue=z",
        "hue=x (mark=y or hue=?{hue=x})",
        "hue=x (mark=y or hue=?{hue=z})",
        "hue=?{hue=x} hue=z",
        "hue=x | hue=?{hue=z}",
        "hue=prefix?{hue=x}suffix hue=z",
        "hue!=?{hue=x} or hue!=z",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().all(|d| !matches!(
                d.code.as_str(),
                CODE | "CQL_FILTER_CONTRADICTION" | "CQL_FILTER_NO_EFFECT"
            )),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn intervening_stages_keep_only_unchanged_facts() {
    for stage in [
        "counted := 1",
        "in(mark, values=[y])",
        "cidr(ip, subnet=\"192.0.2.0/24\")",
        "test(mark == \"y\")",
        r#"regex("y", field=mark)"#,
    ] {
        let query = format!("hue=x | {stage} | mark=y or hue=z");
        let result = check(&query);
        assert!(
            result.diagnostics.iter().any(|d| d.code == CODE),
            "{query}: {result:?}"
        );
    }
    let query = r#"hue=x | regex(?{pattern="y"}, field=mark) | mark=y or hue=z"#;
    assert!(
        check(query).diagnostics.iter().all(|d| d.code != CODE),
        "{query}"
    );
}

#[test]
fn checks_filters_within_each_or_alternative() {
    for (filter, code, explanation, rewrite) in [
        (
            "region=west or (region=east and (badge!=green or badge!=blue))",
            "CQL_FILTER_NO_EFFECT",
            "always matches",
            r#"(badge!="green" and badge!="blue")"#,
        ),
        (
            "(region=east badge=green badge=blue) or region=west",
            "CQL_FILTER_CONTRADICTION",
            "This alternative never matches",
            r#"(badge="green" or badge="blue")"#,
        ),
        (
            "region=west or (region=east (rack=entry or (rack=exit badge=* not badge=*)))",
            "CQL_FILTER_CONTRADICTION",
            "both present and absent",
            "Keep only the intended condition",
        ),
    ] {
        for query in [
            format!("{filter} | count()"),
            format!("case {{ {filter}; * }}"),
            format!("site match {{ * => {filter} }}"),
            format!("join({{ {filter} }}, field=label)"),
        ] {
            let result = check(&query);
            assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
            let warnings: Vec<_> = result
                .diagnostics
                .iter()
                .filter(|d| d.code == code)
                .collect();
            assert_eq!(warnings.len(), 1, "{query}: {result:?}");
            assert!(
                warnings[0].message.contains(explanation),
                "{query}: {warnings:?}"
            );
            assert!(
                warnings[0].message.contains(rewrite),
                "{query}: {warnings:?}"
            );
        }
    }
}

#[test]
fn suggested_groups_fit_beside_other_filters() {
    for (part, group) in [
        (
            "badge=green badge=blue",
            r#"(badge="green" or badge="blue")"#,
        ),
        (
            "(badge!=green or badge!=blue)",
            r#"(badge!="green" and badge!="blue")"#,
        ),
    ] {
        for place in [
            "PART",
            "region=east PART",
            "region=east | PART",
            "region=east PART lane=x | count()",
            "region=west or (region=east PART)",
        ] {
            let result = check(&place.replace("PART", part));
            assert_eq!(result.outcome, Outcome::NeedsFix, "{place}: {result:?}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.message.contains(&format!("write {group}."))),
                "{place}: {result:?}"
            );
            let repaired = check(&place.replace("PART", group));
            assert_eq!(repaired.outcome, Outcome::Ready, "{place}: {repaired:?}");
        }
    }
}

#[test]
fn independent_or_alternatives_do_not_share_required_values() {
    for query in [
        "(region=east badge=green) or (region=west badge=blue)",
        "not (region=west or (region=east badge=green badge=blue))",
        "region=west or (region=east not (badge!=green or badge!=blue))",
        "region=west or (region=east badge=?{color=green} badge=blue)",
        "region=west or (region=east badge=gr* badge=green)",
        "region=west or (region=east badge=/gr/ badge=green)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().all(|d| !matches!(
                d.code.as_str(),
                "CQL_FILTER_CONTRADICTION" | "CQL_FILTER_NO_EFFECT"
            )),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn test_expressions_keep_their_existing_boolean_limits() {
    let result = check(r#"test((badge == "green" and badge == "blue") or region == "west")"#);
    assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    assert!(
        result.diagnostics.iter().all(|d| !matches!(
            d.code.as_str(),
            "CQL_FILTER_CONTRADICTION" | "CQL_FILTER_NO_EFFECT"
        )),
        "{result:?}"
    );
}

#[test]
fn skips_only_the_conflict_already_reported_by_an_outer_equality() {
    for (query, expected) in [
        ("badge=green (region=west or (badge=blue badge=green))", 0),
        ("badge=green (region=west or (badge=blue badge=yellow))", 1),
        (
            "badge=green (region=west or (badge=blue badge=green lane=x lane=y))",
            1,
        ),
        ("badge=green region=west or (badge=blue badge=green)", 0),
    ] {
        let result = check(query);
        assert_eq!(
            result.diagnostics.iter().filter(|d| d.code == CODE).count(),
            1,
            "{query}: {result:?}"
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .filter(|d| d.code == "CQL_FILTER_CONTRADICTION")
                .count(),
            expected,
            "{query}: {result:?}"
        );
    }
}

#[test]
fn an_always_matching_or_chain_is_reported_once() {
    let result = check("region=west or (region=east (lane=x or (badge!=green or badge!=blue)))");
    assert_eq!(
        result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_FILTER_NO_EFFECT")
            .count(),
        1,
        "{result:?}"
    );
}
