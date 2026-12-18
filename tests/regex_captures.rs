use cqlmatic::{
    app,
    assess::{self, AssessRequest},
    catalog,
    contracts::*,
    environment::{Pack, PackData},
    language::{ast::Step, parser, validate},
};
use serde_json::json;

fn pack() -> Pack {
    let source_id = cqlmatic::discovery::source_id(&Scope {
        repo: Some("example_repo".into()),
        ..Scope::default()
    });
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "example_repo".into(),
        },
        "2026-01-01T00:00:00Z".into(),
        PackData {
            sources: vec![json!({
                "id": source_id,
                "kind": "source",
                "name": "example_repo",
                "inventory_status": "observed-only",
                "selectors": {"repo": "example_repo"},
                "evidence": {"observed": true},
                "provenance_ids": ["prov:example_repo"]
            })],
            fields: vec![json!({
                "id": "env:field:example_repo:user",
                "source_id": source_id,
                "path": "user",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": true},
                "provenance_ids": ["prov:example_repo"]
            })],
            provenance: vec![json!({
                "id": "prov:example_repo",
                "source_type": "ngsiem-api",
                "canonical_source": "Synthetic measurement",
                "retrieved_at": "2026-01-01T00:00:00Z",
                "redaction_status": "none",
                "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap()
}

fn check(query: &str, require_observed: bool) -> Analysis {
    let pack = pack();
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed,
                ..Context::default()
            },
        },
        Some(&pack),
    )
}

fn codes(result: &Analysis) -> Vec<&str> {
    result.diagnostics.iter().map(|d| d.code.as_str()).collect()
}

fn unmapped_messages(result: &Analysis) -> Vec<&str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_UNMAPPED_FIELD")
        .map(|d| d.message.as_str())
        .collect()
}

#[test]
fn repetition_limit_keeps_valid_named_captures_in_scope_while_preserving_profile_ceiling() {
    let q_1000 = r#"#repo=example_repo | regex("(?<ctx>a.{0,1000})", field=@rawstring) | table([ctx], limit=5)"#;
    let r_1000 = check(q_1000, false);
    assert_eq!(r_1000.outcome, Outcome::Ready, "{r_1000:?}");
    assert_eq!(r_1000.validation.status, Acceptance::Accepted);
    assert!(!codes(&r_1000).contains(&"CQL_UNSUPPORTED_REGEX"));
    assert!(codes(&r_1000).contains(&"CQL_REGEX_STRICT_DEFAULT"));
    assert!(unmapped_messages(&r_1000).is_empty(), "{r_1000:?}");
    assert_eq!(
        r_1000
            .grounding
            .basis
            .get("example_repo:*:ctx")
            .map(String::as_str),
        Some("query-produced")
    );
    assert_eq!(check(q_1000, true).outcome, Outcome::Ready);

    for limit in [1001, 1400] {
        let query = format!(
            r#"#repo=example_repo | regex("(?<ctx>a.{{0,{limit}}})", field=@rawstring) | table([ctx], limit=5)"#
        );
        let result = check(&query, false);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
        assert_eq!(result.validation.status, Acceptance::Unknown, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_REGEX"
                    && d.message == "Repetition exceeds the conservative profile limit."),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            codes(&result).contains(&"CQL_REGEX_STRICT_DEFAULT"),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            unmapped_messages(&result).is_empty(),
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            result
                .grounding
                .basis
                .get("example_repo:*:ctx")
                .map(String::as_str),
            Some("query-produced; conditional; incoming field unverified"),
            "{query}: {:?}",
            result.grounding
        );
        // Over-limit captures are not treated as guaranteed populated fields.
        let strict = check(&query, true);
        assert_eq!(strict.outcome, Outcome::Unsupported, "{query}: {strict:?}");
        assert!(
            strict
                .grounding
                .missing
                .iter()
                .any(|m| m == "example_repo:*:ctx"),
            "{query}: {:?}",
            strict.grounding.missing
        );

        // Unrelated typos next to `ctx` remain flagged as unmapped.
        let typo_query = format!(
            r#"#repo=example_repo | regex("(?<ctx>a.{{0,{limit}}})", field=@rawstring) | table([ctx, typo], limit=5)"#
        );
        let typo_result = check(&typo_query, false);
        let unmapped = unmapped_messages(&typo_result);
        assert_eq!(unmapped.len(), 1, "{typo_query}: {unmapped:?}");
        assert!(
            unmapped[0].starts_with("typo is not observed"),
            "{typo_query}: {unmapped:?}"
        );
    }

    // Filter-literal regex syntax behaves identically for capture visibility and profile warning.
    let filter_query =
        r#"#repo=example_repo | @rawstring=/(?<ctx>a.{0,1001})/ | table([ctx, typo], limit=5)"#;
    let filter_result = check(filter_query, false);
    assert_eq!(filter_result.outcome, Outcome::Unsupported);
    assert!(codes(&filter_result).contains(&"CQL_UNSUPPORTED_REGEX"));
    let unmapped = unmapped_messages(&filter_result);
    assert_eq!(unmapped.len(), 1, "{unmapped:?}");
    assert!(
        unmapped[0].starts_with("typo is not observed"),
        "{unmapped:?}"
    );

    // Projection flow does not emit a false CQL_DROPPED_FIELD for `ctx`, while still flagging typos.
    let projected = check(
        r#"#repo=example_repo | select([@rawstring]) | regex("(?<ctx>a.{0,1001})", field=@rawstring) | table([ctx], limit=5)"#,
        false,
    );
    assert_eq!(projected.outcome, Outcome::Unsupported, "{projected:?}");
    assert!(!codes(&projected).contains(&"CQL_DROPPED_FIELD"));
    assert!(unmapped_messages(&projected).is_empty());

    let projected_typo = check(
        r#"#repo=example_repo | select([@rawstring]) | regex("(?<ctx>a.{0,1001})", field=@rawstring) | table([ctx, typo], limit=5)"#,
        false,
    );
    assert!(
        projected_typo
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("typo")),
        "{:?}",
        projected_typo.diagnostics
    );
}

#[test]
fn broken_syntax_reversed_bounds_escapes_classes_duplicates_and_other_unsupported_do_not_manufacture_captures()
 {
    for (pattern, expected_code, expected_outcome) in [
        ("(?<ctx>a.{0,1001}", "CQL_REGEX_SYNTAX", Outcome::Invalid),
        ("(?<ctx>a.{0,1001}))", "CQL_REGEX_SYNTAX", Outcome::Invalid),
        (
            "(?<ctx>a.{0,1001})[z-a]",
            "CQL_REGEX_SYNTAX",
            Outcome::Invalid,
        ),
        (
            "(?<ctx>a.{2000,1001})",
            "CQL_REGEX_SYNTAX",
            Outcome::Invalid,
        ),
        (
            "(?<ctx>a.{1001,1000})",
            "CQL_REGEX_SYNTAX",
            Outcome::Invalid,
        ),
        (
            "(?<ctx>a.{0,99999999999})",
            "CQL_REGEX_SYNTAX",
            Outcome::Invalid,
        ),
        (
            "(?<ctx>a.{0,1001})(?<ctx>b)",
            "CQL_REGEX_SYNTAX",
            Outcome::Invalid,
        ),
        (
            r"\(?<ctx>a.{0,1001}\)",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
        (
            "[(?<ctx>)]a.{0,1001}",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
        (
            "[?<ctx>]a.{0,1001}",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
        (
            "(?<ctx>a.{0,1001})(?=b)",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
        (
            "(?=b)(?<ctx>a.{0,1001})",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
        (
            "(?<ctx>a.{0,1001})++",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
        (
            r"(?<ctx>a.{0,1001})\1",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
    ] {
        assert!(
            validate::regex_captures(pattern).is_empty(),
            "{pattern} should not produce captures"
        );
        assert!(
            validate::regex_syntax(pattern).is_err(),
            "{pattern} should not be supported"
        );
        let escaped = pattern.replace('\\', r"\\");
        let query = format!(
            r#"#repo=example_repo | regex("{escaped}", field=@rawstring) | table([ctx], limit=5)"#
        );
        let result = check(&query, false);
        assert_eq!(result.outcome, expected_outcome, "{pattern}: {result:?}");
        assert!(
            codes(&result).contains(&expected_code),
            "{pattern}: {:?}",
            result.diagnostics
        );
        let unmapped = unmapped_messages(&result);
        assert!(
            unmapped
                .iter()
                .any(|m| m.starts_with("ctx is not observed")),
            "{pattern}: expected ctx to stay unmapped, got {:?}",
            result.diagnostics
        );
    }

    // Nesting budget (> 32) remains enforced and produces no captures.
    let deep = format!("{}(?<ctx>a.{{0,1001}}){}", "(".repeat(33), ")".repeat(33));
    assert_eq!(
        validate::regex_analysis(&deep).unwrap_err(),
        (true, "Regex nesting exceeds the profile budget.".into())
    );
    assert!(validate::regex_captures(&deep).is_empty());
}

#[test]
fn optional_branches_and_over_limit_captures_are_not_guaranteed_writes_across_consumers() {
    for pattern in [
        "(?<out>a.{0,1000})|b",
        "(?<out>a.{0,1000})?",
        "(?<out>a.{0,1001})",
        "(?<out>a.{0,1001})|b",
        "(?<out>a.{0,1001})?",
    ] {
        let info = validate::regex_analysis(pattern).unwrap();
        assert!(info.captures.contains("out"), "{pattern}");
        assert!(
            info.guaranteed.is_empty(),
            "{pattern} must not be guaranteed: {info:?}"
        );
    }

    // `array:eval` requires every surviving branch to write the output array element field.
    for (query, should_fail_inline_output) in [
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,1000})", field=v)})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={v=/(?<out>a.{0,1000})/})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,1000})|b", field=v)})"#,
            true,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,1000})?", field=v)})"#,
            true,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,1000})", field=v, strict=false)})"#,
            true,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,1001})", field=v)})"#,
            true,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={v=/(?<out>a.{0,1000})|b/})"#,
            true,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={v=/(?<out>a.{0,1001})/})"#,
            true,
        ),
    ] {
        let result = app::check(
            CheckRequest {
                schema_version: 1,
                id: None,
                query: query.into(),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            codes(&result).contains(&"CQL_UNSUPPORTED_INLINE_OUTPUT"),
            should_fail_inline_output,
            "{query}: {:?}",
            result.diagnostics
        );
    }

    // Optional or over-limit captures do not silence CQL_JOIN_MAX by claiming an overwrite.
    for (query, expects_join_max) in [
        (
            "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts]) | msg=/(?<conn_ts>a.{0,1000})/ | test(conn_ts >= dns_ts)",
            false,
        ),
        (
            "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts]) | msg=/(?<conn_ts>a.{0,1000})?/ | test(conn_ts >= dns_ts)",
            true,
        ),
        (
            "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts]) | msg=/(?<conn_ts>a.{0,1001})/ | test(conn_ts >= dns_ts)",
            true,
        ),
    ] {
        let result = app::check(
            CheckRequest {
                schema_version: 1,
                id: None,
                query: query.into(),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            codes(&result).contains(&"CQL_JOIN_MAX"),
            expects_join_max,
            "{query}: {:?}",
            result.diagnostics
        );
    }

    // `catalog::output_writes` exposes `ctx` as written but not as a required output above 1,000.
    let pipeline = parser::parse(r#"regex("(?<ctx>a.{0,1001})", field=@rawstring)"#).unwrap();
    let Step::Call(call) = &pipeline.steps[0] else {
        panic!("expected regex call");
    };
    let writes = catalog::output_writes(call).unwrap();
    assert!(writes.fields.contains("ctx"));
    assert!(writes.required.is_empty());

    // `assess` treats an over-limit capture as optional rather than requiring every row to emit it,
    // while keeping the within-limit positive control required.
    let assessed_within = assess::assess(
        AssessRequest {
            schema_version: 1,
            id: None,
            query: r#"#repo=example_repo | regex("(?<ctx>a.{0,1000})", field=@rawstring)"#.into(),
            result: json!({"result": [{"@rawstring": "synthetic"}]}),
            context: Context::default(),
        },
        None,
    );
    assert!(
        assessed_within
            .findings
            .iter()
            .any(|f| f.code == "RESULT_NULL_FIELDS"),
        "{:?}",
        assessed_within.findings
    );
    let assessed_over = assess::assess(
        AssessRequest {
            schema_version: 1,
            id: None,
            query: r#"#repo=example_repo | regex("(?<ctx>a.{0,1001})", field=@rawstring)"#.into(),
            result: json!({"result": [{"@rawstring": "synthetic"}]}),
            context: Context::default(),
        },
        None,
    );
    assert!(
        assessed_over
            .findings
            .iter()
            .all(|f| f.code != "RESULT_NULL_FIELDS"),
        "{:?}",
        assessed_over.findings
    );

    // Match arm capture rejection still catches named captures when repetition exceeds 1,000.
    let match_arm = check(
        r#"#repo=example_repo | @rawstring match { /(?<ctx>a.{0,1001})/ => count(); * => count() }"#,
        false,
    );
    assert!(
        codes(&match_arm).contains(&"CQL_MATCH_ARM_CAPTURE"),
        "{:?}",
        match_arm.diagnostics
    );

    // Typed plan lowering preserves the conservative 1,000 repetition ceiling for both filter
    // predicates and match-arm patterns.
    for plan in [
        json!({
            "source": {"repo": "example_repo"},
            "steps": [{
                "op": "filter",
                "predicate": {
                    "op": "regex",
                    "field": "@rawstring",
                    "pattern": "(?<ctx>a.{0,1001})"
                }
            }]
        }),
        json!({
            "source": {"repo": "example_repo"},
            "steps": [{
                "op": "match",
                "field": "@rawstring",
                "arms": [
                    {
                        "pattern": {"kind": "regex", "pattern": "a.{0,1001}"},
                        "plan": {"source": {}, "steps": [{"op": "count", "as": "_count"}]}
                    },
                    {
                        "pattern": {"kind": "any"},
                        "plan": {"source": {}, "steps": [{"op": "count", "as": "_count"}]}
                    }
                ]
            }]
        }),
    ] {
        let plan_result = app::generate(
            serde_json::from_value(json!({
                "schema_version": 1,
                "input": {
                    "mode": "plan",
                    "plan": plan
                }
            }))
            .unwrap(),
            None,
        );
        assert_eq!(plan_result.outcome, Outcome::Unsupported, "{plan_result:?}");
        assert_eq!(plan_result.query, None);
        assert!(
            plan_result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_REGEX"
                    && d.message == "Repetition exceeds the conservative profile limit."),
            "{:?}",
            plan_result.diagnostics
        );
    }
}
