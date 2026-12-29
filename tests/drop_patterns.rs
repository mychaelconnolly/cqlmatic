use cqlmatic::{
    app,
    assess::{self, AssessRequest},
    contracts::*,
};
use serde_json::{Value, json};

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

/// The fields that `check` reports as removed by an earlier step.
fn removed(query: &str) -> Vec<String> {
    let result = check(query);
    assert_ne!(
        result.outcome,
        Outcome::Invalid,
        "{query}: {:?}",
        result.diagnostics
    );
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_DROPPED_FIELD")
        .map(|d| d.message.clone())
        .collect()
}

fn columns_missing(query: &str, row: Value) -> Vec<String> {
    let result = assess::assess(
        AssessRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            result: json!({ "result": [row] }),
            context: Context::default(),
        },
        None,
    );
    result
        .findings
        .iter()
        .filter(|finding| finding.code == "RESULT_NULL_FIELDS")
        .map(|finding| finding.message.clone())
        .collect()
}

#[test]
fn a_pattern_removes_the_fields_that_match_it() {
    for (query, field) in [
        (
            r#"drop(["error_*"], mode=glob) | error_code=5"#,
            "error_code",
        ),
        (
            r#"drop("error_*", mode="glob") | error_code=5"#,
            "error_code",
        ),
        (
            r#"drop(["tmp_*", "*_internal"], mode=glob) | groupBy(db_internal)"#,
            "db_internal",
        ),
        (r#"drop(["*"], mode=glob) | status=5"#, "status"),
        (r#"drop([status], mode=glob) | status=5"#, "status"),
        (
            r#"drop(["error?code"], mode=glob) | "error?code"=5"#,
            "error?code",
        ),
        (
            r#"drop(["error_**"], mode=glob) | error_code=5"#,
            "error_code",
        ),
        (
            r#"select([error_code, status]) | drop(["error_*"], mode=glob) | error_code=5"#,
            "error_code",
        ),
        (
            r#"groupBy([error_code, status]) | drop(["error_*"], mode=glob) | sort(error_code)"#,
            "error_code",
        ),
        (
            r#"error_code := 5 | drop(["error_*"], mode=glob) | test(error_code > 3)"#,
            "error_code",
        ),
        (
            r#"drop(["errors[*].code"], mode=glob) | errors[0].code=5"#,
            "errors[0].code",
        ),
        (
            r#"splitString(names, by=",", as=parts) | drop(["parts[*]"], mode=glob) | parts[0]=a"#,
            "parts[0]",
        ),
    ] {
        let messages = removed(query);
        assert_eq!(messages.len(), 1, "{query}: {messages:?}");
        assert!(messages[0].contains(field), "{query}: {messages:?}");
    }
}

#[test]
fn a_pattern_and_the_name_it_matches_are_judged_alike() {
    for tail in [
        "error_code=5",
        "groupBy(error_code)",
        "error_code := 1 | error_code=1",
        "default(field=error_code, value=0) | error_code=0",
        "case { error_code=5; * }",
        "groupBy(status, function=max(error_code))",
        "select([error_code])",
        "status=error_code",
        "groupBy(status, function={ error_code=5 | count() })",
    ] {
        for head in ["", "select([error_code, status]) | ", "error_code := 7 | "] {
            let named = format!("{head}drop([error_code]) | {tail}");
            let pattern = format!(r#"{head}drop(["error_*"], mode=glob) | {tail}"#);
            assert_eq!(
                check(&pattern).outcome,
                check(&named).outcome,
                "{pattern}: {:?}",
                check(&pattern).diagnostics
            );
            assert_eq!(removed(&pattern), removed(&named), "{pattern}");
        }
    }
}

#[test]
fn a_drop_pattern_also_matches_literal_field_names_in_expressions() {
    for tail in [
        r#"getField("error_code", as=flag)"#,
        r#"flag := getField("error_code")"#,
        r#"test(getField("error_code") > 5)"#,
        r#"lower("error_code", as=flag)"#,
    ] {
        let exact = format!("drop(error_code) | {tail}");
        let glob = format!(r#"drop(["error_*"], mode=glob) | {tail}"#);
        let expected = removed(&exact);
        assert_eq!(expected.len(), 1, "{exact}: {expected:?}");
        assert_eq!(removed(&glob), expected, "{glob}");
        assert_eq!(check(&glob).outcome, Outcome::NeedsFix, "{glob}");
    }
    for tail in [r#"getField("status_code")"#, "getField(field_name)"] {
        let query = format!(r#"drop(["error_*"], mode=glob) | {tail}"#);
        assert!(removed(&query).is_empty(), "{query}");
    }
}

#[test]
fn reading_an_entirely_removed_array_needs_a_fix() {
    for query in [
        "select([host]) | concatArray(tags)",
        r#"array:drop("tags[]") | concatArray("tags[]")"#,
        r#"array:drop("tags[]") | array:length("tags[]", as=n)"#,
        r#"select([host]) | objectArray:eval("tags[]", asArray="b[]", function={b := tags.x})"#,
        r#"case { status=1 | array:drop("tags[]"); * | array:drop("tags[]") } | concatArray(tags)"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            removed(query).iter().any(|d| d.contains("tags[]")),
            "{query}: {:?}",
            result.diagnostics
        );
    }

    for query in [
        r#"select([host, "tags[0]"]) | concatArray(tags)"#,
        r#"select([host, "tags[0]"]) | split(tags)"#,
        r#"drop("tags[]") | tags[0] := host | concatArray(tags)"#,
        r#"array:drop("tags[]") | array:append("tags[]", values=[host]) | concatArray(tags)"#,
        r#"array:drop("tags[]") | splitString(host, by=",", as=tags) | concatArray(tags)"#,
        r#"array:drop("tags[]") | kvParse() | concatArray(tags)"#,
        r#"case { status=1 | array:drop("tags[]"); * | tags[0] := host } | concatArray(tags)"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            removed(query).is_empty(),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn fields_that_a_pattern_does_not_match_stay() {
    for query in [
        r#"drop(["error_*"], mode=glob) | status=5"#,
        r#"drop(["error_*"], mode=glob) | errors=5"#,
        r#"select([error_code, status]) | drop(["error_*"], mode=glob) | status=5"#,
        // `*` ends at the first character that equals the one after it.
        r#"drop(["err_*_code"], mode=glob) | err_external_reference_code=5"#,
        r#"drop(["err_*_code"], mode=glob) | err_db_conn_code=5"#,
        r#"drop(["errors[*].code"], mode=glob) | errors[0].internal[0].code=5"#,
        r#"drop(["errors[*]"], mode=glob) | errors[0].code=5"#,
        // `?` is no wildcard.
        r#"drop(["error_?ode"], mode=glob) | error_code=5"#,
        // Names are compared in their own letter case.
        r#"drop(["Error_*"], mode=glob) | error_code=5"#,
        // A field written after the drop is there again.
        r#"drop(["error_*"], mode=glob) | error_code := 5 | error_code=5"#,
    ] {
        assert!(removed(query).is_empty(), "{query}: {:?}", removed(query));
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn an_unsettled_pattern_removes_no_field_by_name() {
    for query in [
        r#"drop([?prefix], mode=glob) | error_code=5"#,
        r#"drop(["error_*"], mode=?mode) | error_code=5"#,
    ] {
        assert!(removed(query).is_empty(), "{query}: {:?}", removed(query));
    }
}

#[test]
fn exact_mode_is_the_default() {
    for (short, long) in [
        (
            "drop([error_code]) | error_code=5",
            "drop([error_code], mode=exact) | error_code=5",
        ),
        (
            r#"drop(["error_*"]) | error_code=5"#,
            r#"drop(["error_*"], mode=exact) | error_code=5"#,
        ),
    ] {
        assert_eq!(check(short).outcome, check(long).outcome, "{long}");
        assert_eq!(removed(short), removed(long), "{long}");
    }
    let result = check("drop([error_code], mode=regex)");
    assert_eq!(result.outcome, Outcome::Invalid);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_ARGUMENT_VALUE")
    );
}

#[test]
fn the_mode_argument_names_the_version_that_added_it() {
    let versions = |query: &str| {
        check(query)
            .diagnostics
            .into_iter()
            .filter(|d| d.message.contains("1.267"))
            .count()
    };
    assert_eq!(versions(r#"drop(["error_*"], mode=glob)"#), 1);
    assert_eq!(versions("drop([error_code])"), 0);
}

#[test]
fn assessment_expects_no_column_that_a_pattern_removed() {
    let query = r#"groupBy([user], function=[count(as=tmp_n), max(bytes, as=peak)]) | drop(["tmp_*"], mode=glob)"#;
    assert!(columns_missing(query, json!({"user": "a", "peak": "3"})).is_empty());
    let missing = columns_missing(query, json!({"user": "a"}));
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert!(missing[0].contains("peak"), "{missing:?}");
    // A column that the call may or may not remove is neither expected nor ruled out.
    let unsettled = r#"groupBy([user], function=[count(as=tmp_n), max(bytes, as=peak)]) | drop(["tmp_*"], mode=?mode)"#;
    assert!(columns_missing(unsettled, json!({"user": "a", "peak": "3"})).is_empty());
    assert!(columns_missing(unsettled, json!({"user": "a", "peak": "3", "tmp_n": "1"})).is_empty());
}

#[test]
fn a_pattern_for_every_name_leaves_no_event() {
    let star = |query: &str| {
        check(query)
            .diagnostics
            .into_iter()
            .filter(|d| d.code == "CQL_STAR_FIELD")
            .map(|d| d.message)
            .collect::<Vec<_>>()
    };
    for query in [
        r#"drop("*", mode=glob) | count()"#,
        r#"drop([user, "*"], mode=glob) | x := 1"#,
        r#"drop(["**"], mode=glob)"#,
    ] {
        let messages = star(query);
        assert_eq!(messages.len(), 1, "{query}: {messages:?}");
        assert!(
            messages[0].contains("nothing is left"),
            "{query}: {messages:?}"
        );
        assert_eq!(check(query).outcome, Outcome::NeedsFix, "{query}");
    }
    for query in [
        r#"drop(["a*"], mode=glob) | count()"#,
        r#"drop([?names], mode=glob) | count()"#,
        // The mode decides what the star means.
        r#"drop("*", mode=?mode) | count()"#,
    ] {
        assert!(star(query).is_empty(), "{query}: {:?}", star(query));
    }
    // Without the mode the star is a plain name, and the advice does not lead to the other form.
    let exact = star(r#"drop("*") | count()"#);
    assert!(
        exact.len() == 1 && !exact[0].contains("mode=glob"),
        "{exact:?}"
    );
}

#[test]
fn array_drop_removes_only_direct_indexed_fields() {
    for query in [
        r#"array:drop("labels[]") | labels[0]=*"#,
        r#"array:drop("buckets[0][]") | "buckets[0][0]"=*"#,
        r#"case { status=1 | array:drop("labels[]"); * | array:drop("labels[]") } | labels[1]=*"#,
    ] {
        assert_eq!(removed(query).len(), 1, "{query}");
    }

    for query in [
        r#"array:drop("labels[]") | labels=*"#,
        r#"array:drop("records[]") | records[0].name=*"#,
        r#"array:drop("buckets[]") | "buckets[0][0]"=*"#,
        r#"array:drop("buckets[0][]") | "buckets[1][0]"=*"#,
        r#""labels[]" := 5 | array:drop("labels[]") | "labels[]"=*"#,
        r#"labels := 5 | array:drop("labels[]") | labels=*"#,
        r#"records[0].name := 5 | array:drop("records[]") | lower(records[0].name)"#,
        r#"select([records[0].name]) | array:drop("records[]") | records[0].name=*"#,
        r#"records[0].name := 5 | array:drop("records[]") | objectArray:eval("records[]", asArray="names[]", function={ names := records.name })"#,
        r#"case { status=1 | array:drop("records[]"); * | array:drop("records[]") } | records[0].name=*"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn exact_drop_keeps_every_field_except_the_named_field() {
    for query in [
        r#"drop(["labels[]"]) | labels[0]=*"#,
        r#"drop(["labels"]) | labels[0]=*"#,
        r#"drop(["records[]"]) | records[0].name=*"#,
        r#"drop(["records[].name"]) | records[0].name=*"#,
        r#"drop(["buckets[]"]) | "buckets[0][0]"=*"#,
        r#"drop(["labels[]"]) | split(labels)"#,
        r#"select([labels[0]]) | drop(["labels[]"]) | labels[0]=*"#,
        r#"drop("labels[0]*", mode=glob) | concatArray(labels)"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }

    for query in [
        r#"drop(["labels[0]"]) | labels[0]=*"#,
        r#"drop(["records[0].name"]) | records[0].name=*"#,
        r#"drop("labels*", mode=glob) | labels[0]=*"#,
        r#"drop("labels[*", mode=glob) | labels[0]=*"#,
        r#"drop("labels[*", mode=glob) | concatArray(labels)"#,
        r#"labels[42] := 1 | drop("labels[*", mode=glob) | concatArray(labels)"#,
        r#"splitString(user, by=",", as=labels) | drop("labels[*]", mode=glob) | array:length("labels[]")"#,
        r#""labels[]" := 5 | drop(["labels[]"]) | "labels[]"=*"#,
    ] {
        assert_eq!(removed(query).len(), 1, "{query}");
    }
}

#[test]
fn whole_array_names_in_field_positions_warn_with_a_repair() {
    for (query, repair) in [
        (r#"table([session, "labels[]"])"#, "concatArray("),
        (r#"table(["labels[]"])"#, "concatArray("),
        (r#"select([session, "labels[]"])"#, "concatArray("),
        (r#"groupBy([session, "labels[]"])"#, "concatArray("),
        (r#"groupBy("labels[]")"#, "concatArray("),
        (r#"top("labels[]")"#, "concatArray("),
        (r#"timeChart("labels[]")"#, "concatArray("),
        (r#"count("labels[]")"#, "array:length("),
        (r#"sum("labels[]")"#, "labels[0]"),
        (r#""labels[]"=5"#, "array:contains("),
        (r#""labels[]"=*"#, "array:contains("),
        (r#""labels[]"!=5"#, "array:contains("),
        (r#"in("labels[]", values=[5])"#, "array:contains("),
        (r#"regex("ready", field="labels[]")"#, "array:contains("),
        (r#"lower("labels[]")"#, "labels[0]"),
        (r#"length("labels[]")"#, "array:length("),
        (r#"getField("labels[]")"#, "labels[0]"),
        (r#"copied := getField("labels[]")"#, "labels[0]"),
        (r#"collect(["labels[]"])"#, "concatArray("),
        (r#"max("labels[]")"#, "labels[0]"),
        (r#"format("%s", field=["labels[]"], as=text)"#, "labels[0]"),
        (r#"rename("labels[]", as="old_labels[]")"#, "labels[0]"),
        (r#"sort("labels[]")"#, "labels[0]"),
        (r#"drop(["labels[]"])"#, r#"array:drop("labels[]")"#),
        (
            r#"splitString(user, by=",", as=labels) | drop(["labels"])"#,
            r#"array:drop("labels[]")"#,
        ),
        (
            r#"labels[0] := 1 | drop(["labels"])"#,
            r#"array:drop("labels[]")"#,
        ),
        (
            r#"labels[0].name := 1 | drop(["labels"])"#,
            r#"drop("labels[*", mode=glob)"#,
        ),
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_ARRAY_PROJECTION_LITERAL")
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics));
        assert_eq!(warning.severity, Severity::Warning, "{query}");
        for text in ["labels[0]", "labels[1]", repair] {
            assert!(
                warning.message.contains(text),
                "{query}: {}",
                warning.message
            );
        }
    }
}

#[test]
fn array_arguments_and_known_literal_field_names_do_not_warn() {
    for query in [
        r#""labels[]" := 1 | "labels[]"=1 | select(["labels[]"])"#,
        r#"default(field="labels[]", value=0) | count("labels[]")"#,
        r#""labels[]" := "abc" | length("labels[]")"#,
        r#""labels[]" := 1 | drop(["labels[]"])"#,
        r#""labels[]" := 1 | drop(["labels[]"]) | "labels[]"=*"#,
        r#"labels := 1 | labels[0] := 2 | drop(["labels"])"#,
        r#"labels[0] := 1 | parseJson() | drop(["labels"])"#,
        r#"array:contains("labels[]", value=5)"#,
        r#"array:length("labels[]", as=n)"#,
        r#"array:drop("labels[]")"#,
        r#"objectArray:eval("records[]", asArray="names[]", function={ names := records.name })"#,
        r#"concatArray("labels", as=label_text)"#,
        r#"split(labels)"#,
        r#"split("labels[]")"#,
        r#"concatArray("labels[]")"#,
        r#"table([labels[0]])"#,
        r#"in(message, values=["labels[]"])"#,
        r#"drop("labels[*", mode=glob)"#,
    ] {
        let result = check(query);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARRAY_PROJECTION_LITERAL"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}
