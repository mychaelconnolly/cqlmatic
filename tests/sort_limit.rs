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
            parameters: Default::default(),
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
        "head(150) | sort(score) | head(250)",
        "head(5) | top(color) | head(50)",
        "head(250) | sort(score, limit=max) | head(250)",
        "sort(score, limit=1000) | table([score], sortby=score, limit=3) | head(3)",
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
fn head_after_a_ranked_or_time_bucket_result_warns_about_the_other_end() {
    for (producer, advice) in [
        ("top(color, limit=20)", "top(color, limit=4)"),
        ("bucket(span=1h)", "sort(_bucket, order=asc, limit=4)"),
        ("timeChart(span=1h)", "sort(_bucket, order=asc, limit=4)"),
    ] {
        for gap in ["", " | _count >= 1", " | alias := _count"] {
            let query = format!("{producer}{gap} | head(4)");
            let result = check(&query);
            assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
            let message = sort_head_message(&query);
            assert!(
                message.contains("other end") && message.contains(advice),
                "{message}"
            );
        }
    }
    for stage in ["top(color)", "bucket(span=1h)", "timeChart(span=1h)"] {
        let result = check(&format!("{stage} | tail(4)"));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TAIL_WITHOUT_TIMESTAMP")
        );
        assert!(!result.diagnostics.iter().any(|d| d.code == "CQL_SORT_HEAD"));
    }
}

#[test]
fn original_time_order_and_full_row_caps_are_quiet() {
    for query in [
        "sort(@timestamp, order=asc, limit=1000) | head(4)",
        "sort(@timestamp, order=Asc, type=number, limit=1000) | head(4)",
        "sort(@timestamp, order=asc, limit=1000) | select([color]) | head(4)",
        "sort(@timestamp, order=Ascending, limit=1000) | select([@timestamp, color]) | tail(4)",
        "color=blue | sort(@timestamp, order=asc, limit=1000) | score>0 | head(4)",
        "in(color, values=[blue]) | sort(@timestamp, order=asc, limit=1000) | head(4)",
        "color =~ in(values=[blue]) | sort(@timestamp, order=asc, limit=1000) | head(4)",
        "sort(color) | head(200)",
        "table([color, score]) | head(200)",
        "table([@timestamp, color]) | tail(200)",
        "top(color) | head(10)",
        "top(color, rest=true) | head(11)",
        "top(color, limit=4) | color=blue | head(4)",
        "table([color], limit=20) | head(1)",
        "bucket(span=1h) | head(1)",
        "timeChart(span=1h) | head(1)",
        "groupBy(color) | head(4)",
        "stats([count(), max(score)]) | head(4)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(!result.diagnostics.iter().any(|d| d.code == "CQL_SORT_HEAD"));
    }
    for query in [
        "sort(@timestamp, order=desc, limit=1000) | head(4)",
        "sort(@timestamp, order=desc, limit=1000) | tail(4)",
        "sort(@timestamp, reverse=false, limit=1000) | head(4)",
        "sort(@timestamp, order=asc, type=string, limit=1000) | head(4)",
        "@timestamp := score | sort(@timestamp, order=asc, limit=1000) | head(4)",
        "sort(@timestamp, order=asc, limit=1000) | @timestamp := score | head(4)",
        "groupBy(color, function=max(score, as=@timestamp)) | sort(@timestamp, order=asc) | head(4)",
        "top(color, rest=true) | head(10)",
        r#"top(color, limit=4) | "items[0]":="x" | "items[1]":="y" | split(items) | head(4)"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::NeedsFix, "{query}");
        assert!(sort_head_message(query).contains("other end"));
    }
    let result = check("table([color]) | tail(200)");
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TAIL_WITHOUT_TIMESTAMP")
    );
    assert!(!result.diagnostics.iter().any(|d| d.code == "CQL_SORT_HEAD"));
}

#[test]
fn time_order_survives_unrelated_writes() {
    for stage in [
        "x := lower(user)",
        "lower(user, as=x)",
        r#"regex("(?<label>[a-z]+)", field=user, strict=true)"#,
        r#"user=/(?<label>[a-z]+)/"#,
    ] {
        for query in [
            format!("{stage} | sort(@timestamp, order=asc, limit=1000) | head(5)"),
            format!("sort(@timestamp, order=asc, limit=1000) | {stage} | head(5)"),
        ] {
            let result = check(&query);
            assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
            assert!(!result.diagnostics.iter().any(|d| d.code == "CQL_SORT_HEAD"));
        }
    }
    for stage in [
        "@timestamp := lower(user)",
        "lower(user, as=@timestamp)",
        "parseJson()",
    ] {
        let query = format!("{stage} | sort(@timestamp, order=asc, limit=1000) | head(5)");
        assert!(sort_head_message(&query).contains("other end"));
    }
}

#[test]
fn typed_top_uses_the_requested_limit_and_charts_get_explicit_sort_advice() {
    let top = json!({"op":"call","function":"top","args":[
        {"value":{"kind":"literal","value":"color"}},
        {"name":"limit","value":{"kind":"literal","value":12}}
    ]});
    let folded = generate(json!([
        top,
        {"op":"select","fields":["color"]},
        {"op":"head","limit":5},
        {"op":"head","limit":3}
    ]));
    assert_eq!(folded.outcome, Outcome::Ready, "{folded:?}");
    assert_eq!(
        folded.query.as_deref(),
        Some(r#"top("color", limit=3) | select(["color"])"#)
    );
    let default_limit = generate(json!([
        {"op":"call","function":"top","args":[
            {"value":{"kind":"literal","value":"color"}}
        ]},
        {"op":"head","limit":3}
    ]));
    assert_eq!(
        default_limit.query.as_deref(),
        Some(r#"top("color", limit=3)"#),
        "{default_limit:?}"
    );

    for function in ["bucket", "timeChart"] {
        let result = generate(json!([
            {"op":"call","function":function,"args":[
                {"name":"span","value":{"kind":"literal","value":"1h"}}
            ]},
            {"op":"head","limit":3}
        ]));
        assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
        assert!(result.query.is_none());
        assert!(result.diagnostics.iter().any(|d| {
            d.code == "CQL_SORT_HEAD" && d.message.contains("sort(_bucket, order=asc, limit=3)")
        }));
    }
}

#[test]
fn typed_top_keeps_the_default_limit_visible_and_checks_rest_rows() {
    let top = json!({"op":"call","function":"top","args":[
        {"value":{"kind":"literal","value":"color"}}
    ]});
    let above_default = generate(json!([top, {"op":"head","limit":50}]));
    assert_eq!(
        above_default.outcome,
        Outcome::NeedsFix,
        "{above_default:?}"
    );
    assert_eq!(default_row_limit(&above_default), Some(&Severity::Warning));
    assert!(above_default.query.is_none());

    let rest = generate(json!([
        {"op":"call","function":"top","args":[
            {"value":{"kind":"literal","value":"color"}},
            {"name":"limit","value":{"kind":"literal","value":20}},
            {"name":"rest","value":{"kind":"literal","value":true}}
        ]},
        {"op":"head","limit":3}
    ]));
    assert_eq!(rest.outcome, Outcome::NeedsFix, "{rest:?}");
    assert!(rest.query.is_none());
    assert!(rest.diagnostics.iter().any(|d| d.code == "CQL_SORT_HEAD"));
}

#[test]
fn a_table_can_cut_or_reorder_previously_ordered_rows() {
    for query in [
        "sort(score, limit=1000) | table([@timestamp, score], limit=5)",
        "sort(score, limit=500) | table([score])",
        "sort(score) | table([score], limit=5)",
        "sort(score, limit=1000) | score>0 | x := 1 | table([score], limit=5)",
        "groupBy(color) | sort(_count, limit=1000) | table([color, _count], limit=5)",
        "top(color, limit=20) | table([color, _count], limit=5)",
        "sort(@timestamp, order=asc, limit=500) | table([@timestamp, score], limit=100)",
        "sort(@timestamp, order=desc, type=string, limit=500) | table([@timestamp, score], limit=100)",
        "sort([@timestamp, score], order=desc, limit=500) | table([@timestamp, score], limit=100)",
        "@timestamp := score | sort(@timestamp, order=desc, limit=500) | table([@timestamp, score], limit=100)",
        "sort(@timestamp, order=desc, limit=500) | table([@timestamp, score], order=asc, limit=100)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let message = sort_head_message(query);
        assert!(message.contains("other end") && message.contains("select([...])"));
    }
    for query in [
        "sort(score, limit=5) | table([@timestamp, score])",
        "sort(score, limit=max) | table([score], limit=max)",
        "sort(score, limit=5) | score>0 | x := 1 | table([score])",
        "sort(@timestamp, order=asc, limit=5) | table([@timestamp, score])",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(result.diagnostics.iter().any(|d| {
            d.code == "CQL_SORT_HEAD"
                && d.severity == Severity::Info
                && d.message.contains("orders them by @timestamp")
        }));
    }
    for query in [
        "sort(score, limit=5) | select([score])",
        "sort(@timestamp, order=desc, limit=5) | table([@timestamp, score])",
        "sort(@timestamp, order=desc, limit=500) | table([@timestamp, score], limit=100)",
        "sort(@timestamp, limit=500) | table([@timestamp, score])",
        "sort(@timestamp, order=desc) | table([@timestamp, score], limit=100)",
        "sort(@timestamp, order=desc, limit=500) | score>0 | table([@timestamp, score, user])",
        "groupBy(color) | sort(_count, limit=5) | table([color, _count])",
        "sort(score, limit=500) | groupBy(color) | table([color, _count], limit=5)",
        "top(color) | table([color, _count])",
        "sort(score, limit=500) | table([@timestamp, score], sortby=score, order=desc, limit=5)",
        "sort(score, limit=500) | table([@timestamp, score], sortby=@timestamp, order=asc, limit=5)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(!result.diagnostics.iter().any(|d| d.code == "CQL_SORT_HEAD"));
    }
}

#[test]
fn check_names_sort_or_table_and_says_when_to_move_the_stages_between() {
    const MOVE: &str = " Move filters and other row-changing stages ahead of ";
    for (query, start, moved) in [
        ("sort(score) | head(3)", "head after sort does", None),
        (
            "sort(score) | select([score]) | head(3)",
            "head after sort does",
            None,
        ),
        (
            "sort(score, limit=1000) | score > 5 | head(3)",
            "head after sort does",
            Some("sort"),
        ),
        (
            "sort(score, limit=1000) | x := 1 | score > 5 | tail(3)",
            "tail after sort does",
            Some("sort"),
        ),
        (
            "a=* | sort(score, limit=20) | select([user]) | user=* | head(5)",
            "head after sort does",
            Some("sort"),
        ),
        (
            "table([score], limit=20) | head(3)",
            "head after table does",
            None,
        ),
        (
            "table([score, @timestamp], limit=20) | tail(3)",
            "tail after table does",
            None,
        ),
        (
            "table([score], limit=20) | score > 5 | head(3)",
            "head after table does",
            Some("table"),
        ),
        (
            "sort(score, limit=1000) | table([score], sortby=score) | head(3)",
            "head after table does",
            None,
        ),
    ] {
        let message = sort_head_message(query);
        assert!(message.starts_with(start), "{query}: {message}");
        match moved {
            Some(stage) => assert!(
                message.ends_with(&format!(
                    "{MOVE}{stage} when their inputs are available there. Keep projections that drop its input fields after it."
                )),
                "{query}: {message}"
            ),
            None => assert!(!message.contains(MOVE), "{query}: {message}"),
        }
    }
    assert_eq!(
        sort_head_message("table([score], limit=20) | head(3)"),
        "head after table does not keep its order and can return rows from the other end. Use table([score], limit=3) to select the first rows in that order."
    );
    assert_eq!(
        sort_head_message("table([score, @timestamp], limit=20) | tail(3)"),
        "tail after table does not keep its order and can return rows from the other end. Use sort(@timestamp, order=asc, limit=3) in place of tail to select the last rows of the table result."
    );
}

#[test]
fn ordering_advice_uses_checked_calls_from_the_query() {
    for (query, suggestion) in [
        (
            "sort(score, order=desc) | table([a, score], limit=20)",
            "table([a, score], sortby=score, order=desc, limit=20)",
        ),
        (
            "sort(score) | table([a, score])",
            "table([a, score], sortby=score, order=desc, limit=200)",
        ),
        (
            "sort(score, limit=5) | table([a, score])",
            "table([a, score], sortby=score, order=desc, limit=5)",
        ),
        (
            "sort([score, label], order=[desc, asc], type=[number, string]) | table([a, score, label], limit=20)",
            "table([a, score, label], sortby=[score, label], order=[desc, asc], type=[number, string], limit=20)",
        ),
        (
            "sort(score, order=desc) | a=* | table([a, score], limit=20)",
            "table([a, score], sortby=score, order=desc, limit=20)",
        ),
        (
            "top(color) | table([color, _count], limit=3)",
            "table([color, _count], sortby=_count, order=desc, limit=3)",
        ),
        (
            "top(color, as=n) | table([color, n], limit=3)",
            "table([color, n], sortby=n, order=desc, limit=3)",
        ),
        (
            "sort(score, order=desc) | head(10)",
            "sort(score, order=desc, limit=10)",
        ),
        (
            "sort(score, order=desc, limit=50) | tail(5)",
            "sort(score, order=asc, limit=5)",
        ),
        (
            "sort([score, label], order=[desc, asc], type=[number, string], limit=50) | score>0 | tail(5)",
            "sort([score, label], order=[asc, desc], type=[number, string], limit=5)",
        ),
        ("top(color) | head(3)", "top(color, limit=3)"),
    ] {
        let message = sort_head_message(query);
        assert!(
            message.contains(&format!("Use {suggestion}")),
            "{query}: {message}"
        );
        assert!(!message.contains(" | "), "{query}: {message}");
        let result = check(suggestion);
        assert_eq!(result.outcome, Outcome::Ready, "{suggestion}: {result:?}");
    }
}

#[test]
fn ordering_advice_falls_back_for_unchecked_calls() {
    let long = "long_field_name".repeat(5);
    for (query, general) in [
        (
            "sort(score, order=?{direction=desc}) | head(3)".to_string(),
            "Use sort(..., limit=N)",
        ),
        (
            "sort(score, order=sideways) | head(3)".to_string(),
            "Use sort(..., limit=N)",
        ),
        (
            "sort(score, limit=1000) | select([a]) | table([a], limit=20)".to_string(),
            "Use table([...], sortby=FIELD",
        ),
        (
            "sort(score, limit=1000) | select([a, @timestamp]) | tail(5)".to_string(),
            "reverse sort's order",
        ),
        (
            "sort(score, limit=50) | score:=0 | tail(5)".to_string(),
            "reverse sort's order",
        ),
        (
            format!("sort([{long}, {long}_other], order=desc) | head(3)"),
            "Use sort(..., limit=N)",
        ),
    ] {
        let message = sort_head_message(&query);
        assert!(message.contains(general), "{query}: {message}");
    }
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
        "top(k, limit=200, rest=false) | sort(k) | count()",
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
        "head(250) | sort(score) | head(250)",
        "#repo=alpha | sort(score) | select([score]) | head(201)",
        "groupBy(color, limit=max) | sort(_count) | head(max)",
        "table([@timestamp, score]) | tail(250)",
        "top(color) | head(50)",
        "top(color, rest=true) | head(50)",
        "rdns(ip) | sort(ip) | count()",
        "rdns(ip, limit=201) | sort(ip) | count()",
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
        "top(k, limit=200) | sort(k) | count()",
        "top(k, limit=199, rest=true) | sort(k) | count()",
        "stats(function=head(10)) | sort(@timestamp) | count()",
        "stats(head(10)) | sort(@timestamp) | count()",
        "stats() | sort(_count) | count()",
        "stats([count(), head(200)]) | sort(@timestamp) | count()",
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
        "bucket(span=1h) | sort(_bucket, order=asc, limit=10) | table([_bucket]) | count()",
        "head(10) | join({kind=b}, field=[user]) | sort(user) | count()",
        "head(10) | join({kind=b}, field=[user], max=2) | sort(user) | count()",
        r#"head(10) | match(file="hosts.csv", field=host, nrows=2) | sort(host) | count()"#,
        r#"head(10) | regex("(?<d>\\d)", field=x) | sort(d) | count()"#,
        "head(10) | accumulate(sum(x)) | sort(x) | count()",
        "rdns(ip, limit=5) | sort(ip) | count()",
        "rdns(ip, limit=5) | sort(ip) | head(500)",
        "head(10) | rdns(ip) | sort(ip) | count()",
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
    for (query, code) in [
        ("#repo=alpha | sort(_count) | head(10)", "CQL_SORT_HEAD"),
        // 20 times 10 rows stay within the default limit.
        (
            "stats([head(20), tail(10)]) | sort(@timestamp) | count()",
            "CQL_PAIRED_ROWS",
        ),
    ] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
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
fn typed_top_keeps_out_of_range_limits_visible_before_folding_head() {
    for limit in [24_577, 200_000, 200_001] {
        let result = generate(json!([
            {"op":"call","function":"top","args":[
                {"value":{"kind":"literal","value":"shade"}},
                {"name":"limit","value":{"kind":"literal","value":limit}}
            ]},
            {"op":"head","limit":3}
        ]));
        assert_eq!(result.outcome, Outcome::Invalid, "{limit}: {result:?}");
        assert!(result.query.is_none());
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_RANGE"),
            "{limit}: {result:?}"
        );
    }
}

#[test]
fn sequence_functions_and_dns_keep_the_earlier_order_relevant() {
    for stage in [
        "accumulate(function=count())",
        "slidingWindow(events=3, function=count())",
        "slidingTimeWindow(span=1h, function=count())",
        "neighbor(include=score)",
        "rdns(ip)",
        "reverseDns(ip)",
    ] {
        let query = format!("sort(score, limit=20) | {stage} | head(3)");
        assert!(sort_head_message(&query).contains("other end"), "{query}");
        let query = format!("sort(score, limit=3) | {stage}");
        let result = check(&query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        let query = format!("sort(score) | {stage} | head(300)");
        let result = check(&query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DEFAULT_ROW_LIMIT"
                    && d.message.contains("later row limit requests")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for stage in [
        "partition(condition=score>0, function=count())",
        "appendAggregation(count())",
    ] {
        let query = format!("sort(score, limit=20) | {stage} | head(3)");
        assert!(
            !check(&query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SORT_HEAD"),
            "{query}"
        );
    }
}

#[test]
fn ascending_event_time_agrees_with_head_and_tail_after_a_sequence() {
    for stage in [
        "accumulate(sum(amount, as=running), current=include)",
        "neighbor([amount], prefix=prior)",
        "slidingWindow(events=3, function=count())",
        "slidingTimeWindow(span=5m, function=count())",
    ] {
        for cap in ["head(2)", "tail(2)"] {
            for (key, direction, expected) in [
                ("@timestamp", "asc", Outcome::Ready),
                ("@timestamp", "desc", Outcome::NeedsFix),
                ("amount", "asc", Outcome::NeedsFix),
            ] {
                let query = format!(
                    "kind=sample | sort({key}, order={direction}, limit=900) | {stage} | amount > 10 | shown := amount | {cap}"
                );
                let result = check(&query);
                assert_eq!(result.outcome, expected, "{query}: {result:?}");
                assert_eq!(
                    result.diagnostics.iter().any(|d| d.code == "CQL_SORT_HEAD"),
                    expected == Outcome::NeedsFix,
                    "{query}: {result:?}"
                );
            }
        }
    }

    let query = "sort(@timestamp, order=asc, limit=900) | neighbor([amount]) | @timestamp := amount | head(2)";
    assert!(sort_head_message(query).contains("Keep the full input"));
}

#[test]
fn table_after_a_sorted_sequence_advises_on_its_own_order_and_limit() {
    let sort = "kind=sample | sort([account, @timestamp], order=asc, limit=900)";
    for sequence in [
        "accumulate(sum(amount, as=running))",
        "neighbor([device], prefix=prior)",
        "slidingWindow(events=3, function=count())",
        "slidingTimeWindow(span=5m, function=count())",
    ] {
        let query = format!("{sort} | {sequence} | account=* | table([@timestamp, account])");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        let note = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_SORT_HEAD")
            .unwrap();
        assert_eq!(note.severity, Severity::Info, "{query}: {note:?}");
        assert!(
            note.message
                .contains("sortby=FIELD, order=ORDER, limit=200")
        );
        assert!(!note.message.contains("limit in sort"), "{note:?}");
    }

    let query = format!("{sort} | account=* | table([@timestamp, account])");
    assert_eq!(check(&query).outcome, Outcome::NeedsFix, "{query}");
    assert!(
        sort_head_message(&query).contains("limit in sort"),
        "{query}"
    );
}

#[test]
fn tail_without_event_time_gets_one_ordering_remedy() {
    let query = "kind=sample | groupBy(device) | sort(_count, order=desc, limit=30) | tail(6)";
    let result = check(query);
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    let blocking: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| app::is_unanswered_blocking(d))
        .collect();
    assert_eq!(blocking.len(), 1, "{result:?}");
    let warning = blocking[0];
    assert_eq!(warning.code, "CQL_TAIL_WITHOUT_TIMESTAMP", "{result:?}");
    assert!(warning.message.contains("returns no events"), "{warning:?}");
    assert!(
        warning
            .message
            .contains("sort(_count, order=asc, limit=6) in place of tail()"),
        "{warning:?}"
    );

    let result = check("groupBy(device) | tail(6)");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TAIL_WITHOUT_TIMESTAMP"
                && d.message.contains("Keep or restore @timestamp")),
        "{result:?}"
    );
    assert!(sort_head_message("sort(amount, limit=30) | tail(6)").contains("other end"));
}

#[test]
fn table_before_dns_lookup_with_a_sufficient_limit_is_display_only() {
    let table = "kind=sample | table([address, resource])";
    for suffix in [
        "",
        " | rdns(address)",
        " | rdns(address, limit=200)",
        " | rdns(address, limit=800)",
        " | reverseDns(address)",
    ] {
        let query = format!("{table}{suffix}");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert_eq!(
            default_row_limit(&result),
            Some(&Severity::Info),
            "{query}: {result:?}"
        );
    }
    for suffix in [" | rdns(address, limit=199)", " | rdns(address) | count()"] {
        let query = format!("{table}{suffix}");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert_eq!(
            default_row_limit(&result),
            Some(&Severity::Warning),
            "{query}: {result:?}"
        );
    }
}
