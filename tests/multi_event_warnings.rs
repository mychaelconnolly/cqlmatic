use cqlmatic::{app, contracts::*};

fn check_with(query: &str, require_observed: bool) -> Analysis {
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
        None,
    )
}

fn check(query: &str) -> Analysis {
    check_with(query, false)
}

/// The check result of a query that must be accepted, so that a missing warning is not an
/// invalid query. It needs a fix exactly while a blocking warning is unanswered.
fn ready(query: &str) -> Analysis {
    let result = check(query);
    assert_eq!(
        result.outcome,
        accepted_outcome(&result),
        "{query}: {:?}",
        result.diagnostics
    );
    result
}

fn accepted_outcome(result: &Analysis) -> Outcome {
    if result.diagnostics.iter().any(app::is_unanswered_blocking) {
        Outcome::NeedsFix
    } else {
        Outcome::Ready
    }
}

fn messages_with_severity<'a>(
    result: &'a Analysis,
    code: &str,
    severity: Severity,
) -> Vec<&'a str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .inspect(|d| assert_eq!(d.severity, severity, "{d:?}"))
        .map(|d| d.message.as_str())
        .collect()
}

fn messages<'a>(result: &'a Analysis, code: &str) -> Vec<&'a str> {
    messages_with_severity(result, code, Severity::Warning)
}

fn join_warning(compared: &str) -> String {
    format!(
        "join keeps one matching subquery row per key unless max is set, so the later comparison of {compared} may test only one of several matches. Set max=<N> on join(...) to retain multiple matches per key, or, when one summary value per key suffices, aggregate the join subquery to one row per key with groupBy(...)."
    )
}

const JOIN: &str = "kind=login | login_at := @timestamp | join({kind=alert | alert_at := @timestamp}, field=[user], include=[alert_at]";

#[test]
fn join_without_max_warns_before_a_comparison_of_a_joined_value() {
    for (rest, compared) in [
        (") | test(alert_at >= login_at)", "alert_at"),
        (
            ", mode=inner, limit=5000) | test(alert_at > login_at)",
            "alert_at",
        ),
        (") | gap := alert_at - login_at | test(gap <= 60000)", "gap"),
        (") | gap := alert_at - login_at | gap >= \"0\"", "gap"),
        (
            ") | gap := alert_at - login_at | gap > 0 gap < 60000",
            "gap",
        ),
        (") | eval(gap = alert_at - login_at) | gap < 60000", "gap"),
        (
            ") | eval(seen = alert_at, gap = seen - login_at) | test(gap > 0)",
            "gap",
        ),
        (
            ") | user := lower(user) | test(alert_at > login_at)",
            "alert_at",
        ),
        (") | lower(user) | test(alert_at > login_at)", "alert_at"),
        (
            ") | format(\"%s\", field=user, as=u) | test(alert_at > login_at)",
            "alert_at",
        ),
        (") | drop(host) | test(alert_at > login_at)", "alert_at"),
        (
            ") | rename(host, as=hostname) | test(alert_at > login_at)",
            "alert_at",
        ),
        (
            ") | formatTime(\"%H\", field=login_at, as=hour) | test(alert_at > login_at)",
            "alert_at",
        ),
        (
            ") | seen_at := lower(alert_at) | test(seen_at > login_at)",
            "seen_at",
        ),
        (
            ") | lower(alert_at, as=seen_at) | test(seen_at > login_at)",
            "seen_at",
        ),
        (") | kind=alert | test(alert_at > login_at)", "alert_at"),
        (") | head(5) | test(alert_at > login_at)", "alert_at"),
        (
            ") | in(kind, values=[alert]) | test(alert_at > login_at)",
            "alert_at",
        ),
        (
            ") | case { kind=vpn | note := 1; * } | test(alert_at > login_at)",
            "alert_at",
        ),
        (
            ") | kind match { vpn => note := 1; * => * } | test(alert_at > login_at)",
            "alert_at",
        ),
        (
            ") | match(file=\"hosts.csv\", field=host, include=[site]) | test(alert_at > login_at)",
            "alert_at",
        ),
        (
            ") | parseJson(message, prefix=\"message.\") | test(alert_at > login_at)",
            "alert_at",
        ),
    ] {
        let query = format!("{JOIN}{rest}");
        assert_eq!(
            messages(&ready(&query), "CQL_JOIN_MAX"),
            [join_warning(compared)],
            "{query}"
        );
    }
}

#[test]
fn join_with_max_or_without_a_comparison_of_a_joined_value_is_quiet() {
    for rest in [
        ", max=500) | test(alert_at >= login_at)",
        ", max=1) | gap := alert_at - login_at | test(gap <= 60000)",
        ") | groupBy([user], function=count())",
        ") | alert_at = \"x\"",
        ") | test(login_at > 0)",
        ") | alert_at := login_at | test(alert_at > 0)",
        ") | eval(alert_at = login_at) | test(alert_at > 0)",
        ") | drop(alert_at) | test(alert_at > login_at)",
        ") | lower(user, as=alert_at) | test(alert_at > login_at)",
        ") | alert_at := lower(user) | test(alert_at > login_at)",
        ") | parseJson(field=message) | test(alert_at > login_at)",
        ") | message=/(?<alert_at>[0-9]+)/ | test(alert_at > login_at)",
        // Renaming or overwriting an included field ends tracking for that field.
        ") | rename(alert_at, as=seen_at) | test(seen_at > login_at)",
        ") | seen_at := rename(\"alert_at\") | test(seen_at > login_at)",
        ") | rename(alert_at, as=seen) | groupBy([user], function=count(as=seen), limit=max) | seen > 1",
        ") | groupBy([user], function=max(alert_at, as=alert_at), limit=max) | alert_at > 0",
        ") | case { kind=vpn | alert_at := login_at; * } | test(alert_at > login_at)",
        ") | match(file=\"seen.csv\", field=user, include=[alert_at]) | test(alert_at > login_at)",
    ] {
        let query = format!("{JOIN}{rest}");
        assert!(
            messages(&ready(&query), "CQL_JOIN_MAX").is_empty(),
            "{query}"
        );
    }
    let query = "kind=a | join({kind=b}, field=user, include=[time_a, time_b]) | drop(time_a) | rename(host, as=hostname) | test(time_b > @timestamp)";
    assert_eq!(
        messages(&ready(query), "CQL_JOIN_MAX"),
        [join_warning("time_b")]
    );
    let result = ready(
        "kind=login | test(login_at > 0) | join({kind=alert}, field=[user], include=[alert_at])",
    );
    assert!(messages(&result, "CQL_JOIN_MAX").is_empty());
}

#[test]
fn join_to_a_subquery_with_one_row_per_key_is_quiet() {
    let joined = |subquery: &str| {
        format!(
            "kind=login | join({{kind=alert | {subquery}}}, field=[user, host], include=[alert_at]) | test(alert_at > @timestamp)"
        )
    };
    for subquery in [
        "groupBy([user, host], function=max(@timestamp, as=alert_at), limit=max)",
        "groupBy([user, host], function=[count(as=alerts), max(@timestamp, as=alert_at)], limit=max)",
        "groupBy([user, host], function=max(@timestamp, as=alert_at), limit=max) | select([user, host, alert_at])",
        "alert_at := @timestamp | head(1)",
        "groupBy([user, process], function=max(@timestamp, as=alert_at), limit=1)",
        // One row per user that carries its host is one row per user and host.
        "alert_at := @timestamp | groupBy([user], function=selectFromMax(field=@timestamp, include=[host, alert_at]), limit=max)",
    ] {
        let query = joined(subquery);
        assert!(
            messages(&ready(&query), "CQL_JOIN_MAX").is_empty(),
            "{query}"
        );
    }
    for subquery in [
        "groupBy([user, host, process], function=max(@timestamp, as=alert_at), limit=max)",
        // Grouped by only some of the join keys, the subquery no longer has the others to join on.
        "groupBy([user], function=max(@timestamp, as=alert_at), limit=max)",
        "alert_at := @timestamp | groupBy([user, host], function=head(2), limit=max)",
        "alert_at := @timestamp | head(2)",
    ] {
        let query = joined(subquery);
        assert_eq!(
            messages(&ready(&query), "CQL_JOIN_MAX"),
            [join_warning("alert_at")],
            "{query}"
        );
    }
    let result = ready(
        "kind=login | join({kind=alert | groupBy([account], function=count(as=alerts), limit=max)}, field=[user], key=[account], include=[alerts]) | alerts > 0",
    );
    assert!(messages(&result, "CQL_JOIN_MAX").is_empty());
}

#[test]
fn an_outer_value_of_a_nested_grouping_is_equal_in_every_row_of_its_key() {
    // One row for each user, host and process: `per_user` repeats in all rows of a user.
    let grouped = "kind=alert | groupBy([user], limit=max, function=[count(host, distinct=true, as=per_user), groupBy([host], limit=max, function=[count(as=per_host), groupBy([process], limit=max, function=count(as=per_process))])])";
    for (keys, field, warned) in [
        ("[user]", "per_user", false),
        ("[user]", "per_host", true),
        ("[user]", "per_process", true),
        ("[user, host]", "per_user", false),
        ("[user, host]", "per_host", false),
        ("[user, host]", "per_process", true),
        // Rows of several users share a host.
        ("[host]", "per_user", true),
    ] {
        for (query, code) in [
            (
                format!(
                    "kind=login | join({{{grouped}}}, field={keys}, include=[{field}]) | {field} <= 3"
                ),
                "CQL_JOIN_MAX",
            ),
            (
                format!(
                    "defineTable(name=summary, query={{{grouped}}}, include=[*]) | kind=login | match(file=summary, field={keys}, include=[{field}], strict=false) | default(field={field}, value=0) | {field} <= 3"
                ),
                "CQL_MATCH_NROWS",
            ),
        ] {
            let result = ready(&query);
            assert_eq!(
                messages(&result, code).len(),
                usize::from(warned),
                "{query}: {result:?}"
            );
        }
    }
    // A pattern can match the rows of several keys, and an overwritten output says nothing.
    for query in [
        format!(
            "defineTable(name=summary, query={{{grouped}}}, include=[*]) | kind=login | match(file=summary, field=[user], include=[per_user], mode=glob) | per_user <= 3"
        ),
        format!(
            "defineTable(name=summary, query={{{grouped} | per_user := per_process}}, include=[*]) | kind=login | match(file=summary, field=[user], include=[per_user]) | per_user <= 3"
        ),
    ] {
        let result = ready(&query);
        assert_eq!(
            messages(&result, "CQL_MATCH_NROWS").len(),
            1,
            "{query}: {result:?}"
        );
    }
}

#[test]
fn join_compared_on_its_own_key_is_quiet() {
    for query in [
        "kind=conn | join({flagged=true}, field=local_port, key=port, include=port) | port > 1023 | count()",
        "kind=conn | join({flagged=true}, field=[port], include=[port]) | test(port > \"1023\")",
    ] {
        assert!(
            messages(&ready(query), "CQL_JOIN_MAX").is_empty(),
            "{query}"
        );
    }
    let query = "kind=conn | join({flagged=true}, field=local_port, key=port, include=[port, seen]) | seen > 1023 | count()";
    assert_eq!(
        messages(&ready(query), "CQL_JOIN_MAX"),
        [join_warning("seen")]
    );
}

const SEQUENCE: &str = "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, within=5m)";

#[test]
fn correlate_names_a_field_it_does_not_export_and_its_query() {
    let cases = [
        (
            format!("{SEQUENCE} | groupBy([first.host], limit=max)"),
            "first.host is not exported by correlate query first. Add missing fields to first's include: [...] clause after the closing brace (for example, first: { ... } include: [host]), or keep them in first's pipeline.",
        ),
        (
            format!("{SEQUENCE} | groupBy([host, user], limit=max)"),
            "host, user are not exported by correlate, which names the fields of each query QUERY.FIELD. Prefix each field with the query label (QUERY.FIELD) and, for a mandatory query, list non-metadata fields in its include: [...] clause after the closing brace.",
        ),
        (
            // The aggregation query's columns are unknown, but an unprefixed name is still not one.
            "correlate(query=first: { kind=a }, aggregation=[later: { kind=b | user <=> first.user | head(1) }], within=5m, root=\"first\") | groupBy([host], limit=max)".into(),
            "host is not exported by correlate, which names the fields of each query QUERY.FIELD. Prefix it with the query label (QUERY.FIELD) and, for a mandatory query, list non-metadata fields in its include: [...] clause after the closing brace.",
        ),
        (
            // Every named event query needs an event ID and a timestamp.
            "correlate(first: { kind=a | select([user]) } include: [user], second: { kind=b | user <=> first.user }, sequence=true, within=5m) | groupBy([first.user], limit=max)".into(),
            "correlate() needs @id and @timestamp from each query, and query first drops @id. Include the missing fields in select(), or keep them through drop() and rename().",
        ),
        (
            "correlate(first: { kind=a | select([user, @id]) } include: [user], second: { kind=b | user <=> first.account }, sequence=true, within=5m) | groupBy([first.user], limit=max)".into(),
            "account is not exported by correlate query first. Keep or compute it inside first's pipeline.",
        ),
    ];
    for (query, message) in cases {
        assert_eq!(
            messages(&ready(&query), "CQL_UNEXPORTED_FIELD"),
            [message],
            "{query}"
        );
    }
}

#[test]
fn an_unexported_read_identifies_its_stage() {
    let query = format!("{SEQUENCE}\n| groupBy([first.host], limit=max)");
    let result = ready(&query);
    let span = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_UNEXPORTED_FIELD")
        .and_then(|d| d.span.as_deref())
        .unwrap();
    assert_eq!(
        (span.line, &query[span.start..span.end]),
        (2, "groupBy([first.host], limit=max)")
    );
}

#[test]
fn a_read_gets_one_export_warning_and_unrelated_drops_are_kept() {
    for (query, unexported, dropped) in [
        (
            format!("{SEQUENCE} | groupBy([first.host], limit=max)"),
            "first.host is not exported by correlate query first. Add missing fields to first's include: [...] clause after the closing brace (for example, first: { ... } include: [host]), or keep them in first's pipeline.",
            None,
        ),
        (
            // A removes user and reads it; B, separately, does not export it.
            "correlate(A: { select([other, @id]) | user=* }, B: { select(@id) | user <=> A.other })".into(),
            "user is not exported by correlate query B. Keep or compute it inside B's pipeline.",
            Some("'user' is not among the known projected/aggregate outputs. Available fields are @id, @timestamp, other. To keep it, name it in the earlier select([...]) or table([...]), or add collect(user) to the functions of groupBy() or bucket(). A further key changes the groups."),
        ),
    ] {
        let result = ready(&query);
        assert_eq!(
            messages(&result, "CQL_UNEXPORTED_FIELD"),
            [unexported],
            "{query}"
        );
        assert_eq!(messages(&result, "CQL_DROPPED_FIELD"), dropped.as_slice(), "{query}");
    }
}

#[test]
fn correlate_names_a_field_its_query_removed_before_correlate_reads_it() {
    for (query, message) in [
        (
            "correlate(first: { kind=a }, second: { kind=b | select([@id]) | user <=> first.user }, within=5m)",
            "user is not exported by correlate query second. Keep or compute it inside second's pipeline.",
        ),
        (
            "correlate(query=first: { kind=a }, aggregation=[later: { kind=b | select([user]) | drop(@timestamp) | user <=> first.user | count() }], within=5m, root=\"first\")",
            "@timestamp is not exported by correlate query later. Keep or compute it inside later's pipeline.",
        ),
        (
            "correlate(first: { kind=a | drop([host]) } include: *, second: { kind=b | user <=> first.user }, within=5m) | first.host = *",
            "first.host is not exported by correlate query first. Keep or compute it inside first's pipeline.",
        ),
        (
            "correlate(first: { kind=a | rename(host, as=hostname) } include: *, second: { kind=b | user <=> first.user }, within=5m) | first.host = *",
            "first.host is not exported by correlate query first. Keep or compute it inside first's pipeline.",
        ),
    ] {
        assert_eq!(
            messages(&ready(query), "CQL_UNEXPORTED_FIELD"),
            [message],
            "{query}"
        );
    }
}

#[test]
fn a_field_removed_after_correlate_is_not_reported_against_it() {
    let query = "correlate(first: { kind=a | host := \"h1\" } include: *, second: { kind=b | user <=> first.user }, within=5m) | drop([first.host]) | first.host != *";
    assert!(messages(&ready(query), "CQL_UNEXPORTED_FIELD").is_empty());
}

fn generate(plan: serde_json::Value) -> Analysis {
    let result = app::generate(
        serde_json::from_value(
            serde_json::json!({"schema_version": 1, "input": {"mode": "plan", "plan": plan}}),
        )
        .unwrap(),
        None,
    );
    assert_eq!(
        result.outcome,
        accepted_outcome(&result),
        "{:?}",
        result.diagnostics
    );
    result
}

#[test]
fn generate_reports_a_field_correlate_does_not_export() {
    let linked = generate(
        serde_json::json!({"source": {}, "steps": [{"op": "correlate", "within": "5m",
        "queries": [
            {"name": "first", "plan": {"source": {}, "filters": [{"op": "eq", "field": "kind", "value": "a"}]}},
            {"name": "second", "plan": {"source": {}, "filters": [{"op": "eq", "field": "kind", "value": "b"}],
                "steps": [{"op": "select", "fields": ["@id"]}]}}
        ],
        "links": [{"from": "second", "field": "user", "to": "first", "key": "user"}]}]}),
    );
    assert_eq!(
        messages(&linked, "CQL_UNEXPORTED_FIELD"),
        [
            "user is not exported by correlate query second. Keep or compute it inside second's pipeline."
        ]
    );
    let read = generate(serde_json::json!({"source": {}, "steps": [
        {"op": "call", "function": "correlate", "args": [{"value": {"kind": "named-query", "name": "first",
            "plan": {"source": {}, "filters": [{"op": "eq", "field": "kind", "value": "a"}]},
            "include": {"mode": "fields", "fields": ["user"]}}},
            {"value": {"kind": "named-query", "name": "second",
                "plan": {"source": {}, "steps": [{"op": "link", "field": "user", "to": "first", "key": "user"}]}}}]},
        {"op": "filter", "predicate": {"op": "exists", "field": "first.host"}}
    ]}));
    assert_eq!(
        messages(&read, "CQL_UNEXPORTED_FIELD"),
        [
            "first.host is not exported by correlate query first. Add missing fields to first's include: [...] clause after the closing brace (for example, first: { ... } include: [host]), or keep them in first's pipeline."
        ]
    );
    assert!(messages(&read, "CQL_DROPPED_FIELD").is_empty());
}

#[test]
fn exported_fields_other_drops_and_strict_mode_add_no_unexported_warning() {
    for query in [
        format!("{SEQUENCE} | groupBy([first.user, second.user], limit=max)"),
        format!("{SEQUENCE} | groupBy([first.user], function=count(first.@id), limit=max)"),
        "kind=a | groupBy([user], function=count(), limit=max) | test(host > 0)".into(),
    ] {
        let result = ready(&query);
        assert!(
            messages(&result, "CQL_UNEXPORTED_FIELD").is_empty(),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let result = check_with(
        &format!("{SEQUENCE} | groupBy([first.host], limit=max)"),
        true,
    );
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(messages(&result, "CQL_UNEXPORTED_FIELD").is_empty());
    assert_eq!(messages(&result, "CQL_DROPPED_FIELD").len(), 1);
    assert!(
        result
            .grounding
            .missing
            .contains(&"*:*:first.host: not exported by preceding query.".to_string()),
        "{:?}",
        result.grounding.missing
    );
}

#[test]
fn correlate_sequence_by_equated_key_warns() {
    for (query, expected) in [
        (
            "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, sequenceBy=user, within=5m)",
            "user",
        ),
        (
            "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, sequenceBy=[user, kind], within=5m)",
            "user",
        ),
        (
            "correlate(first: { kind=a } include: [user], second: { kind=b }, globalConstraints=[user], sequence=true, sequenceBy=[user], within=5m)",
            "user",
        ),
        (
            "correlate(first: { kind=a | user <=> second.user } include: [user], second: { kind=b }, sequence=true, sequenceBy=user, within=5m)",
            "user",
        ),
    ] {
        let result = ready(query);
        let warns = messages(&result, "CQL_CORRELATION_SEQUENCE_BY");
        assert_eq!(warns.len(), 1, "{query}: {warns:?}");
        assert!(warns[0].contains(expected), "{query}: {}", warns[0]);
        assert!(warns[0].contains("@id"), "{query}: {}", warns[0]);
    }
    for quiet in [
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, within=5m)",
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, sequenceBy=@timestamp, within=5m)",
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, sequenceBy=[@timestamp, @timestamp.nanos], within=5m)",
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, sequenceBy=ordinal, within=5m)",
        "correlate(first: { kind=a } include: [src], second: { kind=b | dst <=> first.src }, sequence=true, sequenceBy=src, within=5m)",
        "correlate(first: { kind=a }, aggregation=[agg: { kind=b | count() }], globalConstraints=[user], sequence=true, sequenceBy=user, within=5m)",
    ] {
        assert!(
            messages(&ready(quiet), "CQL_CORRELATION_SEQUENCE_BY").is_empty(),
            "{quiet}"
        );
    }
}

#[test]
fn correlate_query_argument_forms() {
    for accepted in [
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, within=5m)",
        "correlate(query=[first: { kind=a } include: [user], second: { kind=b | user <=> first.user }], sequence=true, within=5m)",
        "correlate([first: { kind=a } include: [user], second: { kind=b | user <=> first.user }], sequence=true, within=5m)",
        "correlate(query=first: { kind=a } include: [user], aggregation=[agg: { kind=b | user <=> first.user | count() }], within=5m)",
        "correlate(query=[first: { kind=a } include: [user]], aggregation=[agg: { kind=b | user <=> first.user | count() }], within=5m)",
    ] {
        let result = ready(accepted);
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.severity != Severity::Error),
            "{accepted}: {:?}",
            result.diagnostics
        );
    }
    for rejected in [
        "correlate(query=first: { kind=a }, second: { kind=b | user <=> first.user }, sequence=true, within=5m)",
        "correlate(first: { kind=a }, query=second: { kind=b | user <=> first.user }, sequence=true, within=5m)",
        "correlate(query=[first: { kind=a }], second: { kind=b | user <=> first.user }, sequence=true, within=5m)",
        "correlate([first: { kind=a }], second: { kind=b | user <=> first.user }, sequence=true, within=5m)",
    ] {
        let result = check(rejected);
        assert_eq!(result.outcome, Outcome::Invalid, "{rejected}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DUPLICATE_ARGUMENT" && d.severity == Severity::Error),
            "{rejected}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn bucket_and_timechart_warn_when_series_limit_is_omitted() {
    for (query, fn_name, severity) in [
        (
            "kind=conn | bucket(span=1h, field=[src], function=[count(as=n), sum(pts, as=score)]) | score >= 20",
            "bucket",
            Severity::Warning,
        ),
        (
            "kind=conn | bucket(span=1h, field=src, function=count())",
            "bucket",
            Severity::Info,
        ),
        (
            "kind=conn | timeChart(series=src, span=1h, function=count())",
            "timeChart",
            Severity::Info,
        ),
        (
            "kind=conn | timeChart(src, span=1h, function=count())",
            "timeChart",
            Severity::Info,
        ),
    ] {
        let result = ready(query);
        let warns = messages_with_severity(&result, "CQL_TIME_BUCKET_SERIES_LIMIT", severity);
        assert_eq!(warns.len(), 1, "{query}: {warns:?}");
        assert!(warns[0].contains(fn_name), "{query}: {}", warns[0]);
        assert!(warns[0].contains("10"), "{query}: {}", warns[0]);
        assert!(warns[0].contains("500"), "{query}: {}", warns[0]);
    }
    for quiet in [
        "kind=conn | bucket(span=1h, function=count())",
        "kind=conn | bucket(span=1h, field=[], function=count())",
        "kind=conn | bucket(span=1h, field=[src], limit=500, function=count())",
        "kind=conn | bucket(span=1h, field=[src], limit=50, function=count())",
        "kind=conn | timeChart(span=1h, function=count())",
        "kind=conn | timeChart(series=src, span=1h, limit=500, function=count())",
    ] {
        assert!(
            messages(&ready(quiet), "CQL_TIME_BUCKET_SERIES_LIMIT").is_empty(),
            "{quiet}"
        );
    }
}

#[test]
fn an_ordinary_filter_preserves_a_lookup_tables_one_row_per_key() {
    let lookup = |after_group| {
        format!(
            "defineTable(name=summary, query={{groupBy([item], function=[count(as=rows), max(@timestamp, as=seen)], limit=max) | {after_group}}}, include=[*]) | match(table=summary, field=item) | test(seen < @timestamp)"
        )
    };
    let filtered = ready(&lookup("rows>=3"));
    assert_eq!(filtered.outcome, Outcome::Ready, "{filtered:?}");
    assert!(messages(&filtered, "CQL_MATCH_NROWS").is_empty());

    let rewritten = ready(&lookup("rows>=3 | item:=\"all\""));
    assert_eq!(messages(&rewritten, "CQL_MATCH_NROWS").len(), 1);
}

#[test]
fn a_grouped_lookup_can_rewrite_the_exported_key() {
    for columns in [r#"["*"]"#, "[item, score]"] {
        let summarize = format!(
            "groupBy([item], function={{item := lower(item) | selectLast({columns})}}, limit=max) | score>0"
        );
        for (query, code) in [
            (
                format!("join({{{summarize}}}, field=item, include=score) | score>5"),
                "CQL_JOIN_MAX",
            ),
            (
                format!(
                    "defineTable(name=summary, query={{{summarize}}}, include=[item, score]) | match(table=summary, field=item) | score>5"
                ),
                "CQL_MATCH_NROWS",
            ),
        ] {
            let result = ready(&query);
            assert_eq!(messages(&result, code).len(), 1, "{query}: {result:?}");
        }
    }
}

#[test]
fn match_against_unaggregated_define_table_warns_before_ordered_comparison() {
    let raw_table = "defineTable(name=\"events_b\", query={kind=b | seen_at := @timestamp | event_id := @id}, include=[key, seen_at, event_id]) | kind=a";
    for (rest, compared, cap_hint, expected_severity) in [
        (
            " | match(table=\"events_b\", field=key, column=key, include=[seen_at], nrows=max) | delta := seen_at - @timestamp | delta >= 0 | delta <= 60000",
            "delta",
            "500",
            Severity::Info,
        ),
        (
            " | match(file=\"events_b\", field=key, column=key, include=[seen_at], nrows=max) | test(seen_at >= @timestamp)",
            "seen_at",
            "500",
            Severity::Info,
        ),
        (
            " | match(table=\"events_b\", field=key, column=key, nrows=max) | delta := seen_at - @timestamp | test(delta >= 0)",
            "delta",
            "500",
            Severity::Info,
        ),
        (
            " | match(table=\"events_b\", field=key, column=key, include=[seen_at]) | test(seen_at >= @timestamp)",
            "seen_at",
            "1",
            Severity::Warning,
        ),
        (
            " | match(table=\"events_b\", field=key, column=key, include=[seen_at], nrows=25) | seen_at > 100",
            "seen_at",
            "25",
            Severity::Info,
        ),
    ] {
        let query = format!("{raw_table}{rest}");
        let result = ready(&query);
        let diags = messages_with_severity(&result, "CQL_MATCH_NROWS", expected_severity);
        assert_eq!(diags.len(), 1, "{query}: {diags:?}");
        assert!(diags[0].contains(compared), "{query}: {}", diags[0]);
        assert!(diags[0].contains(cap_hint), "{query}: {}", diags[0]);
    }
    for non_exact_grouped in [
        "defineTable(name=\"events_b\", query={kind=b | groupBy([key], function=[max(@timestamp, as=last_ts)], limit=max)}, include=[key, last_ts]) | kind=a | match(table=\"events_b\", field=key, column=key, include=[last_ts], ignoreCase=true) | last_ts > 0",
        "defineTable(name=\"events_b\", query={kind=b | groupBy([key], function=[max(@timestamp, as=last_ts)], limit=max)}, include=[key, last_ts]) | kind=a | match(table=\"events_b\", field=key, column=key, include=[last_ts], mode=glob) | last_ts > 0",
        "defineTable(name=\"events_b\", query={kind=b | groupBy([key], function=[max(@timestamp, as=last_ts)], limit=max)}, include=[key, last_ts]) | kind=a | match(table=\"events_b\", field=key, column=key, include=[last_ts], mode=cidr) | last_ts > 0",
    ] {
        let result = ready(non_exact_grouped);
        assert_eq!(
            messages(&result, "CQL_MATCH_NROWS").len(),
            1,
            "{non_exact_grouped}"
        );
    }
    for quiet in [
        "defineTable(name=\"events_b\", query={kind=b | groupBy([key], function=[max(@timestamp, as=last_ts)], limit=max)}, include=[key, last_ts]) | kind=a | match(table=\"events_b\", field=key, column=key, include=[last_ts]) | test(last_ts >= @timestamp)",
        "defineTable(name=\"events_b\", query={kind=b | groupBy([k1, k2], function=[min(@timestamp, as=first_ts)], limit=max)}, include=[k1, k2, first_ts]) | kind=a | match(file=\"events_b\", field=[k1, k2], include=[first_ts], strict=false) | first_ts > 0",
        "defineTable(name=\"events_b\", query={kind=b | seen_at := @timestamp | head(1)}, include=[key, seen_at]) | kind=a | match(table=\"events_b\", field=key, column=key, include=[seen_at], ignoreCase=true) | seen_at > 0",
        "defineTable(name=\"events_b\", query={kind=b | seen_at := @timestamp | head(2)}, include=[key, seen_at]) | kind=a | match(table=\"events_b\", field=key, column=key, include=[seen_at], nrows=2) | seen_at > 0",
        "kind=a | match(file=\"users.csv\", field=user, column=user, include=[risk_score]) | risk_score >= 80",
        "defineTable(name=\"events_b\", query={kind=b | seen_at := @timestamp}, include=[key, seen_at]) | kind=a | !match(table=\"events_b\", field=key, column=key) | seen_at > 0",
        "defineTable(name=\"events_b\", query={kind=b | seen_at := @timestamp}, include=[key, seen_at]) | kind=a | match(table=\"events_b\", field=key, column=key, include=[key, seen_at], nrows=max) | key > 10",
        "defineTable(name=\"events_b\", query={kind=b | seen_at := @timestamp}, include=[key, seen_at]) | kind=a | match(table=\"events_b\", field=key, column=key, include=[seen_at], nrows=max) | seen_at = \"100\"",
    ] {
        assert!(
            messages(&ready(quiet), "CQL_MATCH_NROWS").is_empty(),
            "{quiet}"
        );
    }
}

#[test]
fn join_field_defaults_and_literal_field_reads_track_their_own_inputs() {
    let join = "kind=login | join({kind=alert}, field=user, include=[alert_at])";
    for (steps, expected) in [
        (
            "default(field=[alert_at,login_at], value=0) | test(alert_at > 1000)",
            Some("alert_at"),
        ),
        (
            "default(field=[alert_at,login_at], value=0) | test(login_at > 1000)",
            None,
        ),
        (
            r#"seen := getField("alert_at") | test(seen > login_at)"#,
            Some("seen"),
        ),
        (
            r#"getField("alert_at", as=seen) | test(seen > login_at)"#,
            Some("seen"),
        ),
        (
            r#"seen := getField(lower(alert_at)) | test(seen > login_at)"#,
            None,
        ),
        (
            "lowercase(field=[alert_at,login_at]) | test(alert_at > 1000)",
            Some("alert_at"),
        ),
        (
            "lowercase(field=[alert_at,login_at]) | test(login_at > 1000)",
            None,
        ),
        (r#"getField("user", as=seen) | test(seen > login_at)"#, None),
    ] {
        let query = format!("{join} | {steps}");
        let checked = ready(&query);
        assert_eq!(
            messages(&checked, "CQL_JOIN_MAX"),
            expected.map(join_warning).as_slice(),
            "{query}"
        );
    }
}

#[test]
fn process_identity_on_the_lookup_side_makes_default_multiplicity_advisory() {
    for (left, right, key, expected) in [
        ("ProcessGuid", "ProcessGuid", "", Severity::Info),
        ("event_id", "TargetProcessId", "explicit", Severity::Info),
        ("event_id", "source.pRoCeSsGuId", "explicit", Severity::Info),
        (
            "event_id",
            "endpoint.PROCESS.ENTITY_ID",
            "explicit",
            Severity::Info,
        ),
        ("ProcessGuid", "client_id", "explicit", Severity::Warning),
        (
            "ParentProcessGuid",
            "ParentProcessGuid",
            "",
            Severity::Warning,
        ),
        (
            "event_id",
            "process.parent.entity_id",
            "explicit",
            Severity::Warning,
        ),
    ] {
        let (join_key, match_column) = if key == "explicit" {
            (
                format!(", key=[{right}, host]"),
                format!(", column=[{right}, host]"),
            )
        } else {
            (String::new(), String::new())
        };
        for (query, code, cap) in [
            (
                format!(
                    "kind=start | join({{kind=end | ended := @timestamp}}, field=[{left}, host]{join_key}, include=[ended]) | elapsed := ended - @timestamp | elapsed > 100"
                ),
                "CQL_JOIN_MAX",
                "max=N",
            ),
            (
                format!(
                    "defineTable(name=ended_events, query={{kind=end | ended := @timestamp}}, include=[{right}, host, ended]) | kind=start | match(table=ended_events, field=[{left}, host]{match_column}, include=[ended], strict=true) | ended > 100"
                ),
                "CQL_MATCH_NROWS",
                "nrows=N",
            ),
        ] {
            let result = ready(&query);
            let messages = messages_with_severity(&result, code, expected.clone());
            assert_eq!(messages.len(), 1, "{query}: {result:?}");
            if expected == Severity::Info {
                assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
                assert!(
                    messages[0].contains("start or end event") && messages[0].contains(cap),
                    "{query}: {messages:?}"
                );
            } else {
                assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
            }
        }
    }
}
