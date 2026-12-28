use cqlmatic::{app, contracts::*};
use serde_json::{Value, json};

fn generate(steps: Value) -> Analysis {
    app::generate(
        serde_json::from_value(json!({
            "schema_version": 1,
            "input": {"mode": "plan", "plan": {"source": {}, "steps": steps}}
        }))
        .unwrap(),
        None,
    )
}

fn check(query: &str) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context::default(),
        },
        None,
    )
}

#[test]
fn generate_folds_a_larger_head_when_the_sort_limit_is_omitted() {
    let result = generate(json!([
        {"op": "sort", "fields": ["score", "host"], "order": "asc", "type": "string"},
        {"op": "head", "limit": 300},
        {"op": "select", "fields": ["host"]}
    ]));
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert_eq!(
        result.query.as_deref(),
        Some(
            r#"sort(["score", "host"], order="asc", type="string", limit=300) | select(["host"])"#
        )
    );
}

#[test]
fn generate_keeps_the_smallest_adjacent_row_limit() {
    for (steps, expected) in [
        (
            json!([{"op": "sort", "fields": ["score"], "limit": 3}, {"op": "head", "limit": 300}]),
            3,
        ),
        (
            json!([{"op": "sort", "fields": ["score"], "limit": 1}, {"op": "head", "limit": 3}]),
            1,
        ),
        (
            json!([{"op": "sort", "fields": ["score"]}, {"op": "head", "limit": 3}]),
            3,
        ),
    ] {
        let result = generate(steps);
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        assert_eq!(
            result.query,
            Some(format!(
                r#"sort(["score"], order="desc", type="number", limit={expected})"#
            ))
        );
    }
}

#[test]
fn generate_folds_consecutive_heads_into_the_sort() {
    let result = generate(json!([
        {"op": "sort", "fields": ["total"]},
        {"op": "head", "limit": 200},
        {"op": "head", "limit": 3},
        {"op": "head", "limit": 5}
    ]));
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert_eq!(
        result.query.as_deref(),
        Some(r#"sort(["total"], order="desc", type="number", limit=3)"#)
    );
    assert!(result.diagnostics.iter().all(|d| d.code != "CQL_SORT_HEAD"));
}

#[test]
fn generate_returns_no_query_when_head_or_tail_would_ignore_the_sort() {
    for steps in [
        json!([{"op": "sort", "fields": ["score"], "limit": 20}, {"op": "tail", "limit": 5}]),
        json!([
            {"op": "sort", "fields": ["score"], "limit": 1000},
            {"op": "filter", "predicate": {"op": "eq", "field": "kind", "value": "a"}},
            {"op": "head", "limit": 5}
        ]),
        json!([
            {"op": "sort", "fields": ["score"]},
            {"op": "call", "function": "drop", "args": [
                {"value": {"kind": "array", "items": [{"kind": "field", "name": "host"}]}}
            ]},
            {"op": "head", "limit": 5}
        ]),
    ] {
        let result = generate(steps.clone());
        assert_eq!(result.outcome, Outcome::NeedsFix, "{steps}: {result:?}");
        assert!(result.query.is_none(), "{steps}: {:?}", result.query);
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "CQL_SORT_HEAD" && diagnostic.severity == Severity::Warning
            }),
            "{steps}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn generate_folds_heads_across_select_and_assignments() {
    let select = json!({"op": "select", "fields": ["score"]});
    let assign = json!({
        "op": "assign", "field": "x", "expression": {"kind": "literal", "value": 1}
    });
    for (steps, expected) in [
        (
            json!([{"op": "sort", "fields": ["score"]}, select, {"op": "head", "limit": 5}]),
            r#"sort(["score"], order="desc", type="number", limit=5) | select(["score"])"#,
        ),
        (
            json!([{"op": "sort", "fields": ["score"]}, assign, {"op": "head", "limit": 5}]),
            r#"sort(["score"], order="desc", type="number", limit=5) | x := 1"#,
        ),
        (
            json!([
                {"op": "sort", "fields": ["score"], "limit": 3},
                select,
                {"op": "head", "limit": 5}
            ]),
            r#"sort(["score"], order="desc", type="number", limit=3) | select(["score"])"#,
        ),
        (
            json!([
                {"op": "sort", "fields": ["score"]},
                select,
                {"op": "head", "limit": 10},
                assign,
                {"op": "head", "limit": 3}
            ]),
            r#"sort(["score"], order="desc", type="number", limit=3) | select(["score"]) | x := 1"#,
        ),
    ] {
        let result = generate(steps.clone());
        assert_eq!(result.outcome, Outcome::Ready, "{steps}: {result:?}");
        assert_eq!(result.query.as_deref(), Some(expected), "{steps}");
    }
}

#[test]
fn generate_keeps_a_head_after_an_assignment_that_aggregates() {
    let result = generate(json!([
        {"op": "sort", "fields": ["score"]},
        {"op": "assign", "field": "n", "expression": {"kind": "call", "function": "count"}},
        {"op": "head", "limit": 5}
    ]));
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert_eq!(
        result.query.as_deref(),
        Some(r#"sort(["score"], order="desc", type="number", limit=max) | n := count() | head(5)"#)
    );
}

#[test]
fn generate_uses_the_sort_ceiling_and_discloses_the_cap() {
    let result = generate(json!([
        {"op": "group", "keys": ["user"], "aggregates": [{"function": "count"}]},
        {"op": "sort", "fields": ["_count"]},
        {"op": "count"}
    ]));
    let query = result.query.as_deref().expect("generated query");
    assert!(query.contains(r#"sort(["_count"], order="desc", type="number", limit=max)"#));
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.severity == Severity::Info && diagnostic.message.contains("StateRowLimit")
    }));
    let checked = check(query);
    assert_eq!(result.outcome, checked.outcome);
    assert_eq!(checked.outcome, Outcome::Ready);
    assert_eq!(
        serde_json::to_value(result.diagnostics).unwrap(),
        serde_json::to_value(checked.diagnostics).unwrap()
    );
}

#[test]
fn generate_reports_an_out_of_range_head_after_select_against_head() {
    let result = generate(json!([
        {"op": "sort", "fields": ["score"], "limit": 1},
        {"op": "select", "fields": ["score"]},
        {"op": "head", "limit": 200001}
    ]));
    assert_eq!(result.outcome, Outcome::Invalid, "{:?}", result.diagnostics);
    let range = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_ARGUMENT_RANGE")
        .expect("range diagnostic");
    assert_eq!(range.reference.as_deref(), Some("cql:function:head"));
}

#[test]
fn generate_reports_an_out_of_range_head_against_head() {
    let result = generate(json!([
        {"op": "sort", "fields": ["score"], "limit": 1},
        {"op": "head", "limit": 200001}
    ]));
    assert_eq!(result.outcome, Outcome::Invalid, "{:?}", result.diagnostics);
    let range = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_ARGUMENT_RANGE")
        .expect("range diagnostic");
    assert_eq!(range.reference.as_deref(), Some("cql:function:head"));
}

#[test]
fn generate_preserves_standalone_head_and_rejects_zero_limits() {
    let result = generate(json!([{"op": "head", "limit": 3}]));
    assert_eq!(result.query.as_deref(), Some("head(3)"));

    for (sort, head, code) in [(200, 0, "CQL_LIMIT"), (0, 3, "CQL_SORT")] {
        let result = generate(json!([
            {"op": "sort", "fields": ["score"], "limit": sort},
            {"op": "head", "limit": head}
        ]));
        assert_eq!(result.outcome, Outcome::Invalid);
        assert_eq!(result.diagnostics[0].code, code);
    }
}

#[test]
fn generate_checks_both_typed_limits_against_the_row_ceiling() {
    for (sort, head) in [(200001, 3), (200, 200001)] {
        let result = generate(json!([
            {"op": "sort", "fields": ["score"], "limit": sort},
            {"op": "head", "limit": head}
        ]));
        assert_eq!(result.outcome, Outcome::Invalid, "{:?}", result.diagnostics);
    }
}

#[test]
fn check_warns_on_sort_followed_by_head() {
    for query in [
        "sort(score, order=desc) | head(3)",
        "groupBy(host) | sort(_count, limit=200) | head(3)",
        "sort(score, limit=200) | head(3)",
        "sort(score, limit=max) | head(3)",
        "sort(score, limit=300) | head()",
        "sort(score) | tail(3)",
        "sort(score, limit=200) | tail(3)",
        "sort(score, limit=300) | tail()",
        "#repo=alpha | sort(score) | select([score]) | head(3)",
        "#repo=alpha | sort(score) | select([score]) | head(201)",
        "#repo=alpha | sort(score) | select([score, @timestamp]) | tail(3)",
        "head(50) | sort(@id, order=asc) | select([@id, @timestamp]) | head(3)",
        "head(50) | sort(@id, order=asc) | select([@id, @timestamp]) | tail(2)",
        "head(50) | sort(@id, order=asc) | x := 1 | head(2)",
        "head(50) | sort(@id, order=asc) | drop([x]) | rename(field=a, as=b) | eval(c = 1) | head(2)",
        "groupBy([user]) | sort(_count, order=desc, limit=1000) | _count > 5 | head(10)",
        "sort(score) | score > 0 | head(3)",
        "head(100) | sort(x) | y > 5 | head(5)",
        "sort(score, limit=1000) | score > 5 | tail(3)",
        "sort(score, limit=1000) | test(score > 5) | head(3)",
        r#"sort(score, limit=1000) | in(user, values=["a"]) | head(3)"#,
        "sort(score, limit=1000) | default(field=x, value=0) | head(3)",
        "sort(score, limit=1000) | round(score) | head(3)",
        "sort(score, limit=1000) | lower(user, as=name) | head(3)",
        r#"sort(score, limit=1000) | case { score > 5 | sev := "hi"; * } | head(3)"#,
        r#"sort(score, limit=1000) | kind match { a => label := "a"; * => label := "b" } | head(3)"#,
        "sort(score, limit=5) | split(items) | head(10)",
        "head(5) | sort(score) | split(items) | head(10)",
        "head(250) | sort(score) | head(250)",
        "sort(score, limit=5) | join({kind=b}, field=user, max=3) | head(10)",
        "#repo=alpha | table([score]) | head(3)",
        "#repo=alpha | table([score]) | select([score]) | head(3)",
        "#repo=alpha | table([score, @timestamp]) | select([score, @timestamp]) | tail(3)",
        "#repo=alpha | table([score]) | score > 0 | head(3)",
        "table([score], limit=20) | head(3)",
        r#"createEvents(["a=1", "a=2", "a=3"]) | table([@rawstring, @timestamp], limit=20) | head(2)"#,
        "groupBy([user]) | table([user, _count]) | head(10)",
        "groupBy([user]) | sort(_count, limit=1000) | table([user]) | head(10)",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "CQL_SORT_HEAD" && diagnostic.severity == Severity::Warning
            }),
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            default_row_limit(&result),
            None,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn check_leaves_other_row_caps_quiet() {
    for query in [
        "head(3)",
        "sort(score, limit=3)",
        "sort(score, limit=1) | head(3)",
        "sort(score, limit=3) | head(3)",
        "sort(score, limit=2) | head(limit=3)",
        "sort(score, limit=5) | head()",
        "sort(score, limit=5) | head(max)",
        "sort(score, limit=1) | tail(3)",
        "sort(score, limit=3) | tail(3)",
        "sort(score, limit=3) | select([score]) | head(3)",
        "sort(score, limit=3) | select([score, @timestamp]) | tail(3)",
        "sort(score, limit=3) | score > 0 | head(3)",
        "sort(score, limit=5) | join({kind=b}, field=user, max=3) | head(15)",
        "sort(score, limit=max) | score > 0 | head(max)",
        "table([score], limit=3) | head(3)",
        "table([score], limit=3) | score > 0 | head(3)",
        r#"createEvents(["a"]) | table([@timestamp, @rawstring], limit=20) | head(2)"#,
        r#"createEvents(["a"]) | sort(@rawstring, limit=20) | @rawstring=* | head(2)"#,
        "head(5) | sort(score) | head(10)",
        "head(250) | sort(score, limit=max) | head(250)",
        "sort(score, limit=1000) | table([score], limit=3) | head(3)",
        "sort(score, limit=1000) | n := count() | head(3)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        assert!(
            result.diagnostics.iter().all(|d| d.code != "CQL_SORT_HEAD"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

fn sort_head_message(query: &str) -> String {
    let result = check(query);
    let mut messages = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_SORT_HEAD")
        .map(|d| d.message.clone());
    match (messages.next(), messages.next()) {
        (Some(message), None) => message,
        _ => panic!("{query}: {:?}", result.diagnostics),
    }
}

#[test]
fn check_names_sort_or_table_and_says_when_to_move_the_stages_between() {
    const MOVE: &str = " Move filters and other row-changing stages between them ahead of ";
    for (query, start, moved) in [
        ("sort(score) | head(3)", "head after sort can", None),
        (
            "sort(score) | select([score]) | head(3)",
            "head after sort can",
            None,
        ),
        (
            "sort(score, limit=1000) | score > 5 | head(3)",
            "head after sort can",
            Some("sort"),
        ),
        (
            "sort(score, limit=1000) | x := 1 | score > 5 | tail(3)",
            "tail after sort can",
            Some("sort"),
        ),
        (
            "a=* | sort(score, limit=20) | select([user]) | user=* | head(5)",
            "head after sort can",
            Some("sort"),
        ),
        (
            "table([score], limit=20) | head(3)",
            "head after table can",
            None,
        ),
        (
            "table([score, @timestamp], limit=20) | tail(3)",
            "tail after table can",
            None,
        ),
        (
            "table([score], limit=20) | score > 5 | head(3)",
            "head after table can",
            Some("table"),
        ),
        (
            "sort(score, limit=1000) | table([score]) | head(3)",
            "head after table can",
            None,
        ),
    ] {
        let message = sort_head_message(query);
        assert!(message.starts_with(start), "{query}: {message}");
        match moved {
            Some(stage) => assert!(
                message.ends_with(&format!(
                    "{MOVE}{stage} (keeping projections that drop its sort fields after it), so that its limit applies to the rows they keep."
                )),
                "{query}: {message}"
            ),
            None => assert!(!message.contains(MOVE), "{query}: {message}"),
        }
    }
    assert_eq!(
        sort_head_message("table([score], limit=20) | head(3)"),
        "head after table can select a different set of rows from the first N in the table order. Use table(..., limit=N) to select the first N rows in that order."
    );
    assert_eq!(
        sort_head_message("table([score, @timestamp], limit=20) | tail(3)"),
        "tail after table can select a different set of rows from the last N in the table order. To select the opposite end of the input instead, reverse the table order and use table(..., limit=N); if table already capped the input, reversing it selects from the full input rather than the capped rows."
    );
}

fn default_row_limit(result: &Analysis) -> Option<&Severity> {
    result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_DEFAULT_ROW_LIMIT")
        .map(|d| &d.severity)
}

fn created_events(rows: usize) -> String {
    let rows = (0..rows)
        .map(|i| format!("\"a={i}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!("createEvents([{rows}]) | sort(@rawstring) | count()")
}

#[test]
fn check_blocks_a_default_row_limit_that_later_stages_consume() {
    for query in [
        "#repo=alpha | groupBy([aid], function=count(), limit=max) | sort(_count) | count()",
        "#repo=alpha | table([aid]) | count()",
        "sort(score) | score > 0 | count()",
        "#repo=alpha | table([score]) | score > 0 | count()",
        "groupBy(k, function=head(3), limit=100) | sort(k) | count()",
        "head(10) | case { kind=a | split(items); * } | sort(score) | count()",
        "head(10) | partition(function={head(10) | split(items)}, condition=test(value > 0)) | sort(_index) | count()",
        "top(k, limit=200, rest=true) | sort(k) | count()",
        "stats(function=head(250)) | sort(@timestamp) | count()",
        "stats([head(20), tail(20)]) | sort(@timestamp) | count()",
        "stats([head(201), count()]) | sort(@timestamp) | count()",
        "collect([user], multival=false, limit=250) | sort(user) | count()",
        "collect([user], multival=false) | sort(user) | count()",
        "head(300) | collect([user], multival=false) | sort(user) | count()",
        "#repo=alpha | groupBy([aid]) | sort(_count) | count()",
        "#repo=alpha | groupBy([aid], limit=201) | sort(_count) | count()",
        "top(k, limit=201) | sort(k) | count()",
        "head(201) | sort(x) | count()",
        "fieldstats(limit=300) | sort(field) | count()",
        "fieldstats(limit=201) | sort(field) | count()",
        r#"readFile("hosts.csv", limit=300) | sort(host) | count()"#,
        "selfJoin(field=user, where=[{x=a}, {x=b}]) | sort(user) | count()",
        "selfJoin(field=user, where=[{x=a}, {x=b}], limit=201) | sort(user) | count()",
        "head(10) | split(items) | sort(score) | count()",
        r#"head(10) | regex("(?<d>\\d)", field=x, repeat=true) | sort(d) | count()"#,
        "#repo=alpha | join({kind=b}, field=[user], max=2) | sort(user) | count()",
        r#"head(10) | match(file="hosts.csv", field=host, nrows=max) | sort(host) | count()"#,
        "head(10) | kind match { a => split(items); * => * } | sort(score) | count()",
        r#"array:reduceAll("a[]", var=x, function=groupBy([x], limit=max)) | sort(x) | count()"#,
        "#repo=alpha | groupBy([aid], limit=max) | sort(_count) | table([aid], limit=max)",
        "#repo=alpha | sort(score) | sort(other, limit=500)",
        "#repo=alpha | sort(score) | x := 1 | count()",
    ]
    .map(String::from)
    .into_iter()
    .chain([created_events(201)])
    {
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}");
        assert_eq!(
            default_row_limit(&result),
            Some(&Severity::Warning),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn check_notes_a_default_row_limit_on_the_final_stage() {
    for query in [
        "#repo=alpha | table([aid])",
        "#repo=alpha | groupBy([aid], limit=max) | sort(_count)",
        "#repo=alpha | sort(score) | select([score])",
        "sort(score) | shown := rename(score)",
        "#repo=alpha | groupBy([aid], limit=max) | sort(_count) | table([aid, _count])",
        "#repo=alpha | table([aid]) | sort(aid)",
        "#repo=alpha | groupBy([aid], limit=max) | sort(_count) | pct := _count * 100",
        "#repo=alpha | groupBy([aid], limit=max) | sort(_count) | shown := lower(aid)",
        r#"#repo=alpha | groupBy([aid], limit=max) | sort(_count) | format("%s", field=[aid], as=label)"#,
        "#repo=alpha | sort(score) | eval(y = score * 2)",
        "#repo=alpha | sort(score) | sort(other)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        assert_eq!(
            default_row_limit(&result),
            Some(&Severity::Info),
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(result.exit_code(true), 0, "{query}");
    }
}

#[test]
fn check_notes_a_default_row_limit_it_cannot_bound() {
    for query in [
        "bucket(span=1h) | sort(_bucket) | count()",
        "timeChart(span=1h) | sort(_bucket) | count()",
        "session(maxpause=15m) | sort(_count) | count()",
        "head(10) | bucket(span=1h) | sort(_bucket) | count()",
        "groupBy([status], limit=10) | transpose() | sort(status) | count()",
        r#"readFile("hosts.csv") | sort(host) | count()"#,
        "collect([user, host], multival=false, limit=10) | sort(user) | count()",
        "head(200) | partition(condition=test(value > 0), function={head(1) | appendAggregation(count()) | head(2)}) | sort(@timestamp) | count()",
        "head(200) | groupBy(k, function={head(1) | appendAggregation(count()) | head(2)}) | sort(k) | count()",
        "head(150) | groupBy(k, function=[head(2), count()]) | sort(k) | count()",
        "head(150) | join({kind=b}, field=[user], max=2) | sort(user) | count()",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        assert_eq!(
            default_row_limit(&result),
            Some(&Severity::Info),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            !result.diagnostics.iter().any(app::is_unanswered_blocking),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn check_leaves_explicit_limits_and_bounded_input_quiet() {
    for query in [
        "#repo=alpha | groupBy([aid], function=count(), limit=max) | sort(_count, limit=max) | count()",
        "#repo=alpha | table([aid], limit=max) | count()",
        "head(10) | sort(x) | count()",
        "head(200) | sort(x) | count()",
        "groupBy([aid], limit=50) | sort(_count) | count()",
        "#repo=alpha | groupBy([aid], limit=200) | sort(_count) | count()",
        "groupBy(k, function=head(3), limit=50) | sort(k) | count()",
        "count() | sort(_count) | count()",
        r#"createEvents(["a=1","a=2"]) | sort(@rawstring) | count()"#,
        "#repo=alpha | groupBy([aid], function=sort(FileName)) | count()",
        "head(10) | sort(score, limit=max) | table([score]) | count()",
        "top(k, limit=200, rest=false) | sort(k) | count()",
        "top(k, limit=200) | sort(k) | count()",
        "top(k, limit=199, rest=true) | sort(k) | count()",
        "stats(function=head(10)) | sort(@timestamp) | count()",
        "stats(head(10)) | sort(@timestamp) | count()",
        "stats() | sort(_count) | count()",
        "stats([count(), head(200)]) | sort(@timestamp) | count()",
        "stats([head(20), tail(10)]) | sort(@timestamp) | count()",
        "head(10) | groupBy(k, function=head(250), limit=1) | sort(k) | count()",
        "head(20) | groupBy(k, function=head(20)) | sort(k) | count()",
        "head(200) | partition(condition=test(value > 0), function=head(5)) | sort(@timestamp) | count()",
        "stats([head(10)]) | sort(@timestamp) | count()",
        "stats([head(10), count()]) | sort(@timestamp) | count()",
        "head(20) | groupBy(k, function=[head(20)]) | sort(k) | count()",
        "collect([user], multival=false, limit=10) | sort(user) | count()",
        "head(10) | collect([user], multival=false) | sort(user) | count()",
        "array:reduceAll(\"a[]\", var=x, function=groupBy([x], limit=10)) | sort(x) | count()",
        r#"array:reduceAll("a[]", var=x, function=count()) | sort(_count) | count()"#,
        "readFile(\"hosts.csv\", limit=10) | sort(host) | count()",
        r#"readFile("hosts.csv", limit=200) | sort(host) | count()"#,
        "fieldstats() | sort(field) | count()",
        "fieldstats(limit=200) | sort(field) | count()",
        "selfJoin(field=user, where=[{x=a}, {x=b}], limit=10) | sort(user) | count()",
        "selfJoin(field=user, where=[{x=a}, {x=b}], limit=200) | sort(user) | count()",
        "bucket(span=1h) | head(10) | sort(_bucket) | count()",
        "head(10) | join({kind=b}, field=[user]) | sort(user) | count()",
        "head(10) | join({kind=b}, field=[user], max=2) | sort(user) | count()",
        r#"head(10) | match(file="hosts.csv", field=host, nrows=2) | sort(host) | count()"#,
        r#"head(10) | regex("(?<d>\\d)", field=x) | sort(d) | count()"#,
        "head(10) | accumulate(sum(x)) | sort(x) | count()",
        r#"head(10) | kind match { a => label := "a"; * => label := "b" } | sort(label) | count()"#,
        "head(10) | case { kind=a | x := 1; * } | sort(x) | count()",
    ]
    .map(String::from)
    .into_iter()
    .chain([created_events(200)])
    {
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        assert_eq!(
            default_row_limit(&result),
            None,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let result = check("#repo=alpha | sort(_count) | head(10)");
    assert!(result.diagnostics.iter().any(|d| d.code == "CQL_SORT_HEAD"));
    assert_eq!(default_row_limit(&result), None, "{:?}", result.diagnostics);
}
