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

#[test]
fn listed_inputs_keep_capture_text_informational() {
    let result = check(
        r#"#repo=example_repo | @rawstring=/(?:<user>blue)/ | table([user])"#,
        false,
    );
    let note = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_REGEX_CAPTURE_TEXT")
        .unwrap();
    assert_eq!(note.severity, Severity::Info, "{result:?}");
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
}

fn check(query: &str, require_observed: bool) -> Analysis {
    let pack = pack();
    app::check(
        CheckRequest {
            parameters: Default::default(),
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

fn check_without_pack(query: &str) -> Analysis {
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context::default(),
        },
        None,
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
    let q_100000 = r#"#repo=example_repo | regex("(?<ctx>a.{0,100000})", field=@rawstring) | table([ctx], limit=5)"#;
    let r_100000 = check(q_100000, false);
    assert_eq!(r_100000.outcome, Outcome::Ready, "{r_100000:?}");
    assert_eq!(r_100000.validation.status, Acceptance::Accepted);
    assert!(!codes(&r_100000).contains(&"CQL_UNSUPPORTED_REGEX"));
    assert!(codes(&r_100000).contains(&"CQL_REGEX_STRICT_DEFAULT"));
    assert!(unmapped_messages(&r_100000).is_empty(), "{r_100000:?}");
    assert_eq!(
        r_100000
            .grounding
            .basis
            .get("example_repo:*:ctx")
            .map(String::as_str),
        Some("query-produced")
    );
    assert_eq!(check(q_100000, true).outcome, Outcome::Ready);

    for limit in [100001, 140000] {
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
                    && d.message == "CQLmatic checks repetition counts up to 100,000."),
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
        r#"#repo=example_repo | @rawstring=/(?<ctx>a.{0,100001})/ | table([ctx, typo], limit=5)"#;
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
        r#"#repo=example_repo | select([@rawstring]) | regex("(?<ctx>a.{0,100001})", field=@rawstring) | table([ctx], limit=5)"#,
        false,
    );
    assert_eq!(projected.outcome, Outcome::Unsupported, "{projected:?}");
    assert!(!codes(&projected).contains(&"CQL_DROPPED_FIELD"));
    assert!(unmapped_messages(&projected).is_empty());

    let projected_typo = check(
        r#"#repo=example_repo | select([@rawstring]) | regex("(?<ctx>a.{0,100001})", field=@rawstring) | table([ctx, typo], limit=5)"#,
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
fn malformed_and_unsupported_patterns_do_not_manufacture_captures() {
    for (pattern, expected_code, expected_outcome) in [
        ("(?<ctx>a.{0,100001}", "CQL_REGEX_SYNTAX", Outcome::Invalid),
        (
            "(?<ctx>a.{0,100001}))",
            "CQL_REGEX_SYNTAX",
            Outcome::Invalid,
        ),
        (
            "(?<ctx>a.{0,100001})[z-a]",
            "CQL_REGEX_SYNTAX",
            Outcome::Invalid,
        ),
        (
            "(?<ctx>a.{0,99999999999})",
            "CQL_REGEX_SYNTAX",
            Outcome::Invalid,
        ),
        (
            r"\(?<ctx>a.{0,100001}\)",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
        (
            "[(?<ctx>)]a.{0,100001}",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
        (
            "[?<ctx>]a.{0,100001}",
            "CQL_UNSUPPORTED_REGEX",
            Outcome::Unsupported,
        ),
        (
            r"(?<ctx>a.{0,100001})\j",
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
    let deep = format!("{}(?<ctx>a.{{0,100001}}){}", "(".repeat(33), ")".repeat(33));
    assert_eq!(
        validate::regex_analysis(&deep).unwrap_err(),
        (true, "Regex nesting exceeds the profile budget.".into())
    );
    assert!(validate::regex_captures(&deep).is_empty());
}

#[test]
fn optional_branches_and_over_limit_captures_are_not_guaranteed_writes_across_consumers() {
    for pattern in [
        "(?<out>a.{0,100000})|b",
        "(?<out>a.{0,100000})?",
        "(?<out>a.{0,100001})",
        "(?<out>a.{0,100001})|b",
        "(?<out>a.{0,100001})?",
    ] {
        let info = validate::regex_analysis(pattern).unwrap();
        assert!(info.captures.contains("out"), "{pattern}");
        assert!(
            info.guaranteed.is_empty(),
            "{pattern} must not be guaranteed: {info:?}"
        );
    }

    // `array:eval` leaves out the elements for which its function sets no output, so one possible
    // capture is enough, whatever its limit is.
    for (query, writes_nothing) in [
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a)", field=v, repeat=true, strict=true)})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,100000})", field=v)})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={v=/(?<out>a.{0,100000})/})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,100000})|b", field=v)})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,100000})?", field=v)})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,100000})", field=v, strict=false)})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={regex("(?<out>a.{0,100001})", field=v)})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={v=/(?<out>a.{0,100000})|b/})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={v=/(?<out>a.{0,100001})/})"#,
            false,
        ),
        (
            r#"array:eval("v[]", asArray="out[]", function={v=/(?<other>a)/})"#,
            true,
        ),
    ] {
        let result = app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.into(),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            codes(&result).contains(&"CQL_ARRAY_NO_OUTPUT"),
            writes_nothing,
            "{query}: {:?}",
            result.diagnostics
        );
    }

    // Optional or over-limit captures do not silence CQL_JOIN_MAX by claiming an overwrite.
    for (query, expects_join_max) in [
        (
            "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts]) | msg=/(?<conn_ts>a.{0,100000})/ | test(conn_ts >= dns_ts)",
            false,
        ),
        (
            "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts]) | msg=/(?<conn_ts>a.{0,100000})?/ | test(conn_ts >= dns_ts)",
            true,
        ),
        (
            "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts]) | msg=/(?<conn_ts>a.{0,100001})/ | test(conn_ts >= dns_ts)",
            true,
        ),
    ] {
        let result = app::check(
            CheckRequest {
                parameters: Default::default(),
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

    // `catalog::output_writes` exposes `ctx` as written but not as a required output above 100,000.
    let pipeline = parser::parse(r#"regex("(?<ctx>a.{0,100001})", field=@rawstring)"#).unwrap();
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
            query: r#"#repo=example_repo | regex("(?<ctx>a.{0,100000})", field=@rawstring)"#.into(),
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
            query: r#"#repo=example_repo | regex("(?<ctx>a.{0,100001})", field=@rawstring)"#.into(),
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

    // Match arm capture rejection still catches named captures when repetition exceeds 100,000.
    let match_arm = check(
        r#"#repo=example_repo | @rawstring match { /(?<ctx>a.{0,100001})/ => count(); * => count() }"#,
        false,
    );
    assert!(
        codes(&match_arm).contains(&"CQL_MATCH_ARM_CAPTURE"),
        "{:?}",
        match_arm.diagnostics
    );

    // Typed plan lowering preserves the conservative 100,000 repetition ceiling for both filter
    // predicates and match-arm patterns.
    for plan in [
        json!({
            "source": {"repo": "example_repo"},
            "steps": [{
                "op": "filter",
                "predicate": {
                    "op": "regex",
                    "field": "@rawstring",
                    "pattern": "(?<ctx>a.{0,100001})"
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
                        "pattern": {"kind": "regex", "pattern": "a.{0,100001}"},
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
                    && d.message == "CQLmatic checks repetition counts up to 100,000."),
            "{:?}",
            plan_result.diagnostics
        );
    }
}

#[test]
fn regex_literal_escapes_and_caseless_characters_are_accepted() {
    for c in ('!'..='~')
        .filter(char::is_ascii_punctuation)
        .chain([' ', '—'])
    {
        let query = format!(r"user=/a\{c}/");
        let result = check(&query, false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }

    for query in [
        r"user=/\x41\u0042[\x30-\u0039]/",
        r#"regex("\\x41\\u0042", field=user, strict=true)"#,
        r"user=/[-–—―]日本/i",
        r"user=/[一-鿿]/i",
        r"user=/(?i:日本)é/",
        r"user=/(?-i:é)/i",
        r"user=/(?i)–(?-i)é/",
    ] {
        let result = check(query, false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn regex_diagnostics_name_the_offending_character() {
    for (query, outcome, code, character) in [
        (
            r"user=/\j/",
            Outcome::Unsupported,
            "CQL_UNSUPPORTED_REGEX",
            r"\j",
        ),
        (
            r"user=/C:\apps/",
            Outcome::NeedsFix,
            "CQL_REGEX_PATH_ESCAPE",
            r"\a",
        ),
        (
            r"user=/C:\Zoom/",
            Outcome::NeedsFix,
            "CQL_REGEX_PATH_ESCAPE",
            r"\Z",
        ),
        (r"user=/\x4/", Outcome::Invalid, "CQL_REGEX_SYNTAX", r"\x"),
        (
            r"user=/\uXX00/",
            Outcome::Invalid,
            "CQL_REGEX_SYNTAX",
            r"\u",
        ),
        (
            r"user=/[\x7a-\x41]/",
            Outcome::Invalid,
            "CQL_REGEX_SYNTAX",
            "range",
        ),
        (
            "user=/é/i",
            Outcome::Ready,
            "CQL_UNSUPPORTED_REGEX_UNICODE_CASE",
            "é",
        ),
        (
            r"user=/\u00e9/i",
            Outcome::Ready,
            "CQL_UNSUPPORTED_REGEX_UNICODE_CASE",
            "é",
        ),
        (
            "user=/(?i:[é])/",
            Outcome::Ready,
            "CQL_UNSUPPORTED_REGEX_UNICODE_CASE",
            "é",
        ),
        // Neither end of the range has another case, but the letters between them do.
        (
            "user=/[×-÷]/i",
            Outcome::Ready,
            "CQL_UNSUPPORTED_REGEX_UNICODE_CASE",
            "Ø",
        ),
    ] {
        let result = check(query, false);
        assert_eq!(result.outcome, outcome, "{query}: {:?}", result.diagnostics);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == code && d.message.contains(character)),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn regex_case_folding_checks_inline_flags_uppercase_and_function_flags() {
    let failures: Vec<_> = [
        ("a=/(?i)é/ | count()", "é"),
        ("a=/É/i | count()", "É"),
        (r#"regex("é", field=a, flags="i") | count()"#, "é"),
    ]
    .into_iter()
    .filter_map(|(query, character)| {
        let result = check_without_pack(query);
        let named = result.diagnostics.iter().any(|d| {
            d.code == "CQL_UNSUPPORTED_REGEX_UNICODE_CASE"
                && d.severity == Severity::Info
                && d.message.contains(character)
        });
        (result.outcome != Outcome::Ready || !named).then_some(query)
    })
    .collect();
    assert!(
        failures.is_empty(),
        "Missing case folding diagnostics: {failures:?}"
    );
}

#[test]
fn regex_ranges_with_supplementary_endpoints_suggest_alternatives() {
    for query in [
        "a=/[😀-😎]/",
        "a=/[😀-😎]/i",
        "a=/[a-😎]/",
        r#"regex("[😀-😎]", field=a, flags="i")"#,
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| {
                d.code == "CQL_UNSUPPORTED_REGEX"
                    && d.message.contains("U+FFFF")
                    && d.message.contains("alternative")
            }),
            "{query}: {result:?}"
        );
    }
    for query in ["a=/(?:😀|😎)/", "a=/(?:😀|😎)/i", "a=/[😀😎]/", "a=/[a-z]/"] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn repeated_capture_names_are_accepted_and_conditional() {
    for pattern in [
        r"(?<hit>\d+)|(?<hit>x)",
        "(?<hit>a)(?<hit>b)",
        "(?<hit>(?<hit>a))",
        "(?:(?<hit>a)|(?<hit>b))+",
    ] {
        let query = format!("#repo=example_repo | user=/{pattern}/ | table([hit], limit=5)");
        let result = check(&query, false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert_eq!(
            result
                .grounding
                .basis
                .get("example_repo:*:hit")
                .map(String::as_str),
            Some("query-produced; conditional; incoming field unverified"),
            "{query}: {:?}",
            result.grounding
        );
    }
    let result = check(
        r#"#repo=example_repo | regex("(?<hit>a.{0,100001})(?<hit>b)", field=user) | table([hit], limit=5)"#,
        false,
    );
    assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
    assert!(unmapped_messages(&result).is_empty(), "{result:?}");
}

#[test]
fn capture_names_preserve_the_output_field_spelling() {
    for name in [
        "source.ip",
        "@timestamp",
        "vendor-name",
        "items[0]",
        "9code",
        "résultat",
        "значение",
        "اسم",
        "code٩",
        "日本",
        "#category",
    ] {
        let check_query = format!(
            r#"#repo=example_repo | regex("(?<{name}>a)", field=user, strict=true) | table(["{name}"], limit=5)"#
        );
        let checked = check(&check_query, true);
        assert_eq!(
            checked.outcome,
            Outcome::Ready,
            "{check_query}: {checked:?}"
        );
        assert_eq!(
            checked
                .grounding
                .basis
                .get(&format!("example_repo:*:{name}"))
                .map(String::as_str),
            Some("query-produced"),
            "{check_query}: {:?}",
            checked.grounding
        );

        let query = format!(r#"regex("(?<{name}>a)", field=user, strict=true)"#);
        let result = assess::assess(
            AssessRequest {
                schema_version: 1,
                id: None,
                query,
                result: json!({"result": [{"user": "a", (name): "a"}]}),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            result.columns.get(name).map(|column| column.present),
            Some(1),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn malformed_capture_names_are_distinct_from_lookbehind() {
    for query in [
        r#"regex("(?<>a)", field=user)"#,
        r#"regex("(?<a@b>a)", field=user)"#,
        r#"regex("(?<@>a)", field=user)"#,
    ] {
        let result = check(query, false);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_REGEX_SYNTAX" && d.message.contains("capture name")),
            "{query}: {result:?}"
        );
    }
    let lookbehind = check(r"user=/(?<=a)b/", false);
    assert_eq!(lookbehind.outcome, Outcome::Ready);
    let variable_width = check(r"user=/(?<=a+)b/", false);
    assert_eq!(variable_width.outcome, Outcome::Invalid);
    assert!(
        variable_width
            .diagnostics
            .iter()
            .any(|d| { d.code == "CQL_REGEX_SYNTAX" && d.message.contains("fixed input length") })
    );
}

#[test]
fn capture_names_outside_the_profile_are_unsupported() {
    for name in [".field", "-field", "[item]", "name+part"] {
        let query = format!(r#"regex("(?<{name}>a)", field=user)"#);
        let result = check_without_pack(&query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
        assert!(codes(&result).contains(&"CQL_UNSUPPORTED_REGEX"));
    }
}

#[test]
fn global_regex_requires_a_positive_field_comparison_outside_or() {
    for query in [
        "/a/g",
        "user!=/a/g",
        "NOT user=/a/g",
        "NOT NOT user=/a/g",
        "user match { /a/g => * }",
        "user=/a/g OR kind=b",
        "kind=a (user=/b/g OR kind=b)",
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            codes(&result).contains(&"CQL_REGEX_FLAGS"),
            "{query}: {result:?}"
        );
    }
    for query in [
        "user=/a/g",
        "kind=a AND (user=/a/g host=b)",
        "(kind=a OR kind=b) AND user=/a/g",
        "case { user=/a/g | note:=1; * }",
        "kind match { a => user=/a/g; * => * }",
        r#"regex("a", field=user, repeat=true)"#,
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
    let function_flag = check_without_pack(r#"regex("a", field=user, flags="g")"#);
    assert!(codes(&function_flag).contains(&"CQL_UNSUPPORTED_REGEX_FLAGS"));
}

#[test]
fn typed_match_arm_rejects_global_regex() {
    let result = app::generate(
        serde_json::from_value(json!({
            "schema_version": 1,
            "input": {
                "mode": "plan",
                "plan": {
                    "source": {"repo": "example_repo"},
                    "steps": [{
                        "op": "match",
                        "field": "user",
                        "arms": [
                            {
                                "pattern": {"kind": "regex", "pattern": "a", "flags": "g"},
                                "plan": {"source": {}, "steps": []}
                            },
                            {
                                "pattern": {"kind": "any"},
                                "plan": {"source": {}, "steps": []}
                            }
                        ]
                    }]
                }
            }
        }))
        .unwrap(),
        None,
    );
    assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    assert_eq!(result.query, None);
    assert!(codes(&result).contains(&"CQL_REGEX_FLAGS"), "{result:?}");
}

#[test]
fn repeating_regex_ends_the_bound_before_sort_and_count() {
    for (extract, enlarges) in [
        ("user=/(?<hit>[a-z])/g", true),
        ("(user=/(?<hit>[a-z])/g kind=a)", true),
        ("case { user=/(?<hit>[a-z])/g; * }", true),
        ("kind match { a => user=/(?<hit>[a-z])/g; * => * }", true),
        (
            r#"regex("(?<hit>[a-z])", field=user, repeat=true, strict=true)"#,
            true,
        ),
        (
            r#"case { regex("(?<hit>[a-z])", field=user, repeat=true, strict=true); * }"#,
            true,
        ),
        (
            r#"kind match { a => regex("(?<hit>[a-z])", field=user, repeat=true, strict=true); * => * }"#,
            true,
        ),
        ("user=/(?<hit>[a-z])/", false),
        ("(user=/(?<hit>[a-z])/ kind=a)", false),
        ("case { user=/(?<hit>[a-z])/; * }", false),
        ("kind match { a => user=/(?<hit>[a-z])/; * => * }", false),
        (
            r#"regex("(?<hit>[a-z])", field=user, repeat=false, strict=true)"#,
            false,
        ),
    ] {
        let query = format!("head(50) | {extract} | sort(hit) | count()");
        let result = check_without_pack(&query);
        assert_eq!(
            codes(&result).contains(&"CQL_DEFAULT_ROW_LIMIT"),
            enlarges,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn repeating_regex_ends_the_one_row_join_proof() {
    for (extract, enlarges) in [
        ("user=/a/g", true),
        ("case { kind=a AND user=/a/g; * }", true),
        ("kind match { a => user=/a/g; * => * }", true),
        (r#"regex("a", field=user, repeat=true, strict=true)"#, true),
        ("user=/a/", false),
        ("case { kind=a AND user=/a/; * }", false),
        ("kind match { a => user=/a/; * => * }", false),
    ] {
        let query = format!(
            "join({{seen:=@timestamp | head(1) | {extract}}},field=user,include=[seen]) | test(seen > @timestamp)"
        );
        let result = check_without_pack(&query);
        assert_eq!(
            codes(&result).contains(&"CQL_JOIN_MAX"),
            enlarges,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn repeating_regex_ends_the_lookup_table_row_bound() {
    for (flags, enlarges) in [("g", true), ("", false)] {
        let query = format!(
            r#"defineTable(query={{ seen:=@timestamp | head(2) | user=/a/{flags} }}, name="seen_users", include=[user, seen]) | match(table="seen_users",field=user,include=[seen],nrows=2) | test(seen > @timestamp)"#
        );
        let result = check_without_pack(&query);
        assert_eq!(
            codes(&result).contains(&"CQL_MATCH_NROWS"),
            enlarges,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn strict_repeated_capture_has_grounded_scalar_output() {
    for extraction in [
        r#"regex("(?<hit>a)", field=user, repeat=true, strict=true)"#,
        r"user=/(?<hit>a)/g",
    ] {
        let query = format!("#repo=example_repo | {extraction} | table([hit], limit=5)");
        let result = check(&query, true);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert_eq!(
            result
                .grounding
                .basis
                .get("example_repo:*:hit")
                .map(String::as_str),
            Some("query-produced"),
            "{query}: {:?}",
            result.grounding
        );
    }
}

#[test]
fn assessment_expires_row_caps_upstream_of_repeating_regex() {
    for (extract, enlarges) in [
        ("@rawstring=/(?<hit>[a-z])/g", true),
        ("(@rawstring=/(?<hit>[a-z])/g AND @rawstring=*)", true),
        ("case { @rawstring=/(?<hit>[a-z])/g; * }", true),
        (
            "@rawstring match { * => @rawstring=/(?<hit>[a-z])/g }",
            true,
        ),
        (r#"regex("(?<hit>[a-z])", repeat=true, strict=true)"#, true),
        ("@rawstring=/(?<hit>[a-z])/", false),
        ("(@rawstring=/[a-z]/ OR @rawstring=*)", false),
    ] {
        let query = format!(r#"createEvents(["abc"]) | head(1) | {extract}"#);
        let result = assess::assess(
            AssessRequest {
                schema_version: 1,
                id: None,
                query: query.clone(),
                result: json!({"result": [
                    {"@rawstring": "abc", "hit": "a"},
                    {"@rawstring": "abc", "hit": "b"},
                    {"@rawstring": "abc", "hit": "c"}
                ]}),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            result
                .findings
                .iter()
                .any(|d| d.code == "RESULT_CAP_EXCEEDED"),
            !enlarges,
            "{query}: {:?}",
            result.findings
        );
    }
}

#[test]
fn assessment_cannot_use_a_repeating_case_condition_to_verify_an_upstream_cap() {
    for (flags, enlarges) in [("g", true), ("", false)] {
        let result = assess::assess(
            AssessRequest {
                schema_version: 1,
                id: None,
                query: format!("groupBy(h, limit=max) | case {{ h=/a/{flags} | t:=1; * | t:=2 }}"),
                result: json!({"result": [{"h": "aaa", "_count": 1, "t": 1}]}),
                context: Context::default(),
            },
            None,
        );
        let case_hides_rows = result.findings.iter().any(|d| {
            d.code == "RESULT_UPSTREAM_CAP_UNVERIFIED" && d.message.contains("later case stage")
        });
        assert_eq!(case_hides_rows, enlarges, "{flags}: {:?}", result.findings);
    }
}

#[test]
fn repeated_captures_are_scalar_comparison_outputs_and_conditional_columns() {
    for repeat in [false, true] {
        let query = format!(
            r#"createEvents(["A,B"]) | expected:="A" | regex("(?<hit>[A-Z])", repeat={repeat}, strict=true)"#
        );
        let literal = check_without_pack(&format!("{query} | expected=hit"));
        assert!(
            codes(&literal).contains(&"CQL_FIELD_COMPARE_LITERAL"),
            "{literal:?}"
        );
        let comparison = check_without_pack(&format!("{query} | test(expected==hit)"));
        assert_eq!(comparison.outcome, Outcome::Ready, "{comparison:?}");

        let rows = if repeat {
            json!([{"@rawstring":"A,B", "expected":"A", "hit":"A"}, {"@rawstring":"A,B", "expected":"A", "hit":"B"}])
        } else {
            json!([{"@rawstring":"A,B", "expected":"A", "hit":"A"}])
        };
        let result = assess::assess(
            AssessRequest {
                schema_version: 1,
                id: None,
                query,
                result: json!({"result": rows}),
                context: Context::default(),
            },
            None,
        );
        let present = if repeat { 2 } else { 1 };
        assert_eq!(
            result.columns.get("hit").map(|column| column.present),
            Some(present),
            "{result:?}"
        );
    }
}

#[test]
fn a_repeated_capture_displaces_a_count_alias() {
    let result = assess::assess(
        AssessRequest {
            schema_version: 1,
            id: None,
            query: r#"count(as=n) | payload:="0" | regex("(?<n>[0-9])", field=payload, repeat=true, strict=true)"#.into(),
            result: json!({"result": [{"n": "0", "payload":"0"}]}),
            context: Context::default(),
        },
        None,
    );
    assert!(
        result
            .findings
            .iter()
            .all(|finding| finding.code != "RESULT_ZERO_COUNT"),
        "{:?}",
        result.findings
    );
}

#[test]
fn negated_regex_literals_cannot_extract_named_groups() {
    for query in [
        "user!=/(?<name>a)/",
        "not user=/(?<name>a)/",
        "!user=/(?<name>a)/",
        "!/(?<name>a)/",
        "not (user=/(?<name>a)/)",
        "a=1 and not (b=2 and c=/(?<name>a)/)",
        "not (not user=/(?<name>a)/)",
        "not user!=/(?<name>a)/",
        "case { not user=/(?<name>a)/ | found:=1; * }",
        "join({!user=/(?<name>a)/}, field=user, key=user)",
        "selfJoinFilter(field=user, where=[{!user=/(?<name>a)/},{user=*}])",
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let capture = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_NEGATED_CAPTURE")
            .unwrap_or_else(|| panic!("{query}: {result:?}"));
        assert!(capture.message.contains("(?<name>"), "{query}: {capture:?}");
        assert!(capture.message.contains("(?:...)"), "{query}: {capture:?}");
    }
}

#[test]
fn negated_capture_check_preserves_other_regex_forms() {
    for query in [
        "user!=/a/",
        "user!=/(a)/",
        "user!=/(?:a)/",
        r"user!=/\(?<name>a/",
        "user!=/[(?<name>a]/",
        r#"!regex("(?<name>a)", field=user)"#,
        r#"not regex("(?<name>a)", field=user)"#,
        "(user=/(?<name>a)/)",
        "user=/(?<name>a)/ | not host=b",
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
    for query in [
        "user!=/(?<name>a)/ or host=b",
        "not (user=/(?<name>a)/ or host=b)",
    ] {
        let result = check_without_pack(query);
        let codes = codes(&result);
        assert!(
            codes.contains(&"CQL_UNSUPPORTED_REGEX_FILTER_COMPOSITION"),
            "{query}: {codes:?}"
        );
        assert!(
            !codes.contains(&"CQL_NEGATED_CAPTURE"),
            "{query}: {codes:?}"
        );
    }
}

#[test]
fn an_accept_comment_cannot_override_negated_capture_errors() {
    let result = check_without_pack(
        "user!=/(?<name>a)/\n// cqlmatic accept CQL_NEGATED_CAPTURE: keep the filter",
    );
    assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    let codes = codes(&result);
    assert!(codes.contains(&"CQL_INVALID_ACCEPT"), "{codes:?}");
    assert!(codes.contains(&"CQL_NEGATED_CAPTURE"), "{codes:?}");
}
