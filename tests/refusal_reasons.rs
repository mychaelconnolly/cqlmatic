use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Outcome, Severity},
};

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

fn message<'a>(result: &'a Analysis, code: &str) -> &'a str {
    &result
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == code)
        .unwrap_or_else(|| panic!("{code}: {:?}", result.diagnostics))
        .message
}

#[test]
fn ranges_name_the_bound_and_supported_sentinel() {
    for (query, range, sentinel) in [
        (
            "head(limit=0)",
            "limit must be between 1 and 200000 for head()",
            Some("limit=max"),
        ),
        (
            "tail(limit=200001)",
            "limit must be between 1 and 200000 for tail()",
            Some("limit=max"),
        ),
        (
            "sort(score, limit=0)",
            "limit must be between 1 and 200000 for sort()",
            Some("limit=max"),
        ),
        (
            "table(score, limit=0)",
            "limit must be between 1 and 200000 for table()",
            Some("limit=max"),
        ),
        (
            "groupBy(score, limit=1000001)",
            "limit must be between 1 and 1000000 for groupBy()",
            Some("limit=max"),
        ),
        (
            r#"match("scores.csv", field=score, nrows=501)"#,
            "nrows must be between 1 and 500 for match()",
            Some("nrows=max"),
        ),
        (
            "fieldstats(limit=10001)",
            "limit must be between 1 and 10000 for fieldstats()",
            None,
        ),
    ] {
        let result = check(query);
        let text = message(&result, "CQL_ARGUMENT_RANGE");
        assert!(text.contains(range), "{query}: {text}");
        assert_eq!(text.contains("=max"), sentinel.is_some(), "{text}");
        if let Some(sentinel) = sentinel {
            assert!(text.contains(sentinel), "{text}");
        }
    }
}

#[test]
fn timestamp_zone_override_only_applies_to_zone_directives() {
    let code = "CQL_TIMESTAMP_ZONE_OVERRIDE";
    for directive in ["XXX", "xx", "Z", "z", "VV", "O", "['at' XXX]", "''XXX"] {
        let query = format!(
            r#"parseTimestamp("yyyy-MM-dd HH:mm:ss{directive}", field=stamp, timezone="Europe/Paris")"#
        );
        let result = check(&query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        let text = message(&result, code);
        assert!(
            text.contains("ignores") && text.contains("Leave out timezone"),
            "{text}"
        );
    }
    let result = check(r#"parseTimestamp("yyyy-MM-dd HH:mm:ssX", field=stamp, timezone=UTC)"#);
    assert_eq!(result.outcome, Outcome::Ready);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == code && d.severity == Severity::Info)
    );
    for query in [
        r#"parseTimestamp("yyyy-MM-dd HH:mm:ss'Z'", field=stamp, timezone="Europe/Paris")"#,
        r#"parseTimestamp("yyyy-MM-dd", field=stamp, timezone=UTC)"#,
        r#"parseTimestamp("milliseconds", field=stamp, timezone=UTC)"#,
        r#"parseTimestamp("yyyy-MM-dd HH:mm:ssXXX", field=stamp)"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            !result.diagnostics.iter().any(|d| d.code == code),
            "{query}"
        );
    }
}

#[test]
fn array_repair_places_brackets_outside_backticks() {
    for (bad, fixed) in [
        (
            r#"array:length("`alert-tags[]`")"#,
            r#"array:length("`alert-tags`[]")"#,
        ),
        (
            r#"array:length("items[0].`alert-tags[]`")"#,
            r#"array:length("items[0].`alert-tags`[]")"#,
        ),
    ] {
        let result = check(bad);
        assert_eq!(result.outcome, Outcome::Invalid);
        let text = message(&result, "CQL_ARGUMENT_TYPE");
        assert!(text.contains(fixed), "{text}");
        assert_eq!(check(fixed).outcome, Outcome::Ready);
    }
    let result = check(r#"array:length("`alert-tags[]`", extra=signal)"#);
    assert!(!message(&result, "CQL_ARGUMENT_TYPE").contains("Write"));
}

#[test]
fn malformed_interval_endpoints_do_not_get_order_advice() {
    for (query, name) in [
        (r#"setTimeInterval(start="- 6m")"#, "start"),
        (r#"setTimeInterval(start=9m, end="- 6m")"#, "end"),
        (
            r#"setTimeInterval(start="+1700000000000", end=1600000000000)"#,
            "start",
        ),
        (
            r#"setTimeInterval(start=1700000000000, end="+1600000000000")"#,
            "end",
        ),
        (r#"setTimeInterval(start="6mins")"#, "start"),
        (
            r#"join(query={count()}, field=label, start="- 6m")"#,
            "start",
        ),
        (
            r#"defineTable(name=labels, query={count()}, start="- 6m")"#,
            "start",
        ),
    ] {
        let result = check(query);
        assert!(
            matches!(result.outcome, Outcome::Unsupported | Outcome::Invalid),
            "{query}: {result:?}"
        );
        let text = message(&result, "CQL_UNSUPPORTED_DURATION");
        assert!(text.contains(&format!("{name}=5m")), "{query}: {text}");
        assert!(
            !result.diagnostics.iter().any(|d| matches!(
                d.code.as_str(),
                "CQL_TIME_INTERVAL_ORDER" | "CQL_FUTURE_TIME"
            )),
            "{query}: {result:?}"
        );
    }
    let result = check("setTimeInterval(start=5m, end=10m)");
    message(&result, "CQL_TIME_INTERVAL_ORDER");
}

#[test]
fn multiline_regex_advice_preserves_the_pattern() {
    for newline in ["\n", "\r\n"] {
        let result = check(&format!("label=/start{newline}finish/"));
        let text = message(&result, "CQL_SYNTAX");
        assert!(text.contains("line") && text.contains(r"\n"), "{text}");
        assert!(!text.contains("For a path"), "{text}");
    }
    assert_eq!(check(r"label=/start\nfinish/").outcome, Outcome::Ready);
    assert!(message(&check("path=/usr/bin/tool"), "CQL_SYNTAX").contains("For a path"));
}

#[test]
fn format_messages_name_the_bad_code_and_supported_codes() {
    for (query, bad, supported) in [
        (r#"format("%3q", field=label)"#, "%3q", ["%i", "%F", "%%"]),
        (r#"formatTime("%E", field=stamp)"#, "%E", ["%Y", "%N", "%%"]),
        (r#"formatTime("%é", field=stamp)"#, "%é", ["%Y", "%N", "%%"]),
        (r#"format("%t!", field=stamp)"#, "%t!", ["%i", "%F", "%%"]),
    ] {
        let result = check(query);
        let text = message(&result, "CQL_ARGUMENT_VALUE");
        assert!(text.contains(bad), "{text}");
        for code in supported {
            assert!(text.contains(code), "{text}");
        }
    }
}

#[test]
fn top_distinguishes_the_default_and_absolute_ceiling() {
    for (limit, bound) in [
        (0, "24,576 by default"),
        (24_577, "24,576 by default"),
        (200_000, "24,576 by default"),
        (200_001, "cannot exceed 200,000"),
    ] {
        let result = check(&format!("top(label, limit={limit})"));
        assert_eq!(result.outcome, Outcome::Invalid);
        let text = message(&result, "CQL_ARGUMENT_RANGE");
        assert!(
            text.contains(bound) && !text.contains("limit=max"),
            "{text}"
        );
    }
    assert_eq!(check("top(label, limit=24576)").outcome, Outcome::Ready);
}

#[test]
fn output_argument_repairs_offer_one_checked_form() {
    for (bad, write, fixed) in [
        (
            r#"array:dedup("labels[]", as=unique)"#,
            r#"asArray="unique[]""#,
            r#"array:dedup("labels[]", asArray="unique[]")"#,
        ),
        (
            r#"array:sort("labels[]", as="ordered[]")"#,
            r#"asArray="ordered[]""#,
            r#"array:sort("labels[]", asArray="ordered[]")"#,
        ),
        (
            "parseUri(link, as=parsed)",
            r#"prefix="parsed""#,
            r#"parseUri(link, prefix="parsed")"#,
        ),
    ] {
        let result = check(bad);
        assert_eq!(result.outcome, Outcome::Invalid);
        let text = message(&result, "CQL_ARGUMENT_UNKNOWN");
        assert!(text.contains(write), "{text}");
        assert_eq!(text.matches("Write ").count(), 1, "{text}");
        assert_eq!(check(fixed).outcome, Outcome::Ready);
    }
    let result = check("parseUri(link, as=parsed, prefix=existing)");
    assert!(!message(&result, "CQL_ARGUMENT_UNKNOWN").contains("Write prefix="));
}

#[test]
fn lower_reports_an_unknown_type_and_names_the_locale_argument() {
    for query in [
        "lower(signal, type=string)",
        "lower(field=signal, type=ambient)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let text = message(&result, "CQL_ARGUMENT_UNKNOWN");
        assert!(
            text.contains("'type'") && text.contains("locale=") && text.contains("omit"),
            "{text}"
        );
    }
    assert_eq!(check("lower(signal, locale=en_US)").outcome, Outcome::Ready);
    assert_eq!(check("lower(signal)").outcome, Outcome::Ready);
}
