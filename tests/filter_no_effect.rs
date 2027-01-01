use cqlmatic::{app, contracts::*};
use serde_json::json;

const CODE: &str = "CQL_FILTER_NO_EFFECT";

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
fn repeated_filters_scope_the_ineffective_exclusions() {
    for query in [
        "(#repo=lab badge!=green) or (#repo=lab badge!=blue)",
        "(#repo!=archive badge!=green) or (#repo!=archive badge!=blue)",
        "(badge!=red badge!=green) or (badge!=green badge!=blue)",
        r#"((#repo="lab" lane=/^a/) "user badge"!="green mark") or
            (not "user badge"="blue mark" lane=/^a/ #repo=lab)"#,
        "(#repo=lab badge=* badge!=green) or (#repo=lab (badge=* not badge=blue))",
        "((lane=east or lane=west) badge!=green) or (badge!=blue (lane=east or lane=west))",
        "(site=east badge!=green) or (site=west badge!=green) or (site=east badge!=blue)",
        "case { (#repo=lab badge!=green) or (#repo=lab badge!=blue); * }",
        "join({ (#repo=lab badge!=green) or (#repo=lab badge!=blue) }, field=badge)",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        let warnings: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == CODE)
            .collect();
        assert_eq!(warnings.len(), 1, "{query}: {result:?}");
        let warning = warnings[0];
        assert_eq!(warning.severity, Severity::Warning);
        assert!(warning.message.contains("shared filters"), "{warning:?}");
        assert!(warning.message.contains(" and "), "{warning:?}");
    }
}

#[test]
fn exclusions_with_different_scope_or_overlapping_matches_still_filter() {
    for query in [
        "(#repo=lab badge!=green) or (#repo=archive badge!=blue)",
        "(#repo!=lab badge!=green) or (#repo!=archive badge!=blue)",
        "(#repo!=archive badge!=green) or (#repo!=archive badge!=green badge!=blue)",
        "(#repo=lab lane=east badge!=green) or (#repo=lab lane=west badge!=blue)",
        "(#repo=lab badge=* badge!=green) or (#repo=lab badge!=blue)",
        "(#repo=lab badge!=green) or (#repo=lab label!=blue)",
        "(#repo=lab badge!=green) or (#repo=lab badge!=green)",
        "(#repo=lab badge[0]!=green) or (#repo=lab badge[0]!=blue)",
        "(#repo=lab badge!=1) or (#repo=lab badge!=1.0)",
        r#"(#repo=lab badge!="gr*") or (#repo=lab badge!="*een")"#,
        r#"(#repo=lab badge!=/^g/) or (#repo=lab badge!="green")"#,
        r#"(#repo=lab lane=/^a/i badge!=green) or (#repo=lab lane=/^a/ badge!=blue)"#,
        r#"(#repo=lab lane="/^a/" badge!=green) or (#repo=lab lane=/^a/ badge!=blue)"#,
        "(#repo=lab badge!=?{badge=green}) or (#repo=lab badge!=blue)",
        "(site=?{area=east} badge!=green) or (site=east badge!=blue)",
        "not ((#repo=lab badge!=green) or (#repo=lab badge!=blue))",
        "#repo=lab badge!=green or #repo=lab badge!=blue",
        "#repo=lab badge!=green | #repo=lab badge!=blue",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert!(
            result.diagnostics.iter().all(|d| d.code != CODE),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn a_regex_that_writes_the_compared_field_cannot_be_a_shared_filter() {
    let result =
        check("(lane=/(?<badge>green)/ badge!=green) or (lane=/(?<badge>green)/ badge!=blue)");
    assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
    assert!(
        result.diagnostics.iter().all(|d| d.code != CODE),
        "{result:?}"
    );
}

#[test]
fn typed_alternatives_preserve_the_missing_policy() {
    for (first, second, warns) in [
        ("include", "include", true),
        ("exclude", "exclude", true),
        ("include", "exclude", false),
    ] {
        let branch = |value, missing| {
            json!({"op":"all","items":[
                {"op":"eq","field":"region","value":"west"},
                {"op":"not-eq","field":"badge","value":value,"missing":missing}
            ]})
        };
        let request = serde_json::from_value(json!({
            "schema_version":1,
            "input":{"mode":"plan","plan":{"source":{},"filters":[
                {"op":"any","items":[branch("green", first),branch("blue", second)]}
            ]}}
        }))
        .unwrap();
        let result = app::generate(request, None);
        assert_eq!(result.validation.status, Acceptance::Accepted, "{result:?}");
        assert_eq!(
            result.diagnostics.iter().any(|d| d.code == CODE),
            warns,
            "{result:?}"
        );
    }
}
