use cqlmatic::{
    app,
    assess::{self, AssessRequest},
    catalog,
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

fn has(result: &Analysis, code: &str) -> bool {
    result.diagnostics.iter().any(|d| d.code == code)
}

fn ready(query: &str) -> Analysis {
    let result = check(query);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{query}: {:?}",
        result.diagnostics
    );
    result
}

fn refused(query: &str, code: &str) {
    let result = check(query);
    assert_eq!(
        result.outcome,
        Outcome::Invalid,
        "{query}: {:?}",
        result.diagnostics
    );
    assert!(has(&result, code), "{query}: {:?}", result.diagnostics);
}

fn missing_columns(query: &str, rows: Value) -> Vec<String> {
    assess::assess(
        AssessRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            result: json!({ "result": rows }),
            context: Context::default(),
        },
        None,
    )
    .findings
    .iter()
    .filter(|finding| finding.code == "RESULT_NULL_FIELDS")
    .map(|finding| finding.message.clone())
    .collect()
}

#[test]
fn functions_added_to_the_reference_are_known_with_their_version() {
    for (name, version, query) in [
        ("math:iqrOutliers", "1.268", "math:iqrOutliers(latency)"),
        (
            "math:rangeOutliers",
            "1.268",
            "math:rangeOutliers(latency, low=0, high=500)",
        ),
        (
            "math:stdDevOutliers",
            "1.268",
            "math:stdDevOutliers(latency, factor=3)",
        ),
        (
            "statistics:holtWinters",
            "1.269",
            "sort(@timestamp, order=asc, limit=max) | statistics:holtWinters(requests, cycleLength=24)",
        ),
        (
            "persistedAggregationTable",
            "1.270",
            r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t) | match(t, field=host)"#,
        ),
    ] {
        assert!(catalog::function(name).is_some(), "{name}");
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Warning
                    && d.message.contains(name)
                    && d.message
                        .contains(&format!("needs version {version} or newer"))),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn outlier_functions_are_negatable_filters_over_expressions() {
    for query in [
        "math:iqrOutliers(value=latency, lowerQuartile=q25, upperQuartile=q75)",
        "math:iqrOutliers(bytes / 1024, factor=3)",
        "!math:iqrOutliers(latency)",
        "math:rangeOutliers(math:sqrt(latency), low=expected - 1, high=expected * 1.2)",
        "not math:rangeOutliers(value=latency, low=0, high=500)",
        "math:stdDevOutliers(value=latency, average=200, standardDeviation=40, factor=3)",
        "case { math:stdDevOutliers(latency) | unusual := true; * }",
    ] {
        ready(query);
    }
    refused("math:iqrOutliers()", "CQL_ARGUMENT_REQUIRED");
    refused(
        "math:rangeOutliers(latency, low=0)",
        "CQL_ARGUMENT_REQUIRED",
    );
    refused(
        "math:stdDevOutliers(latency, deviation=3)",
        "CQL_ARGUMENT_UNKNOWN",
    );
    // A filter gives no value to assign.
    assert_ne!(
        check("unusual := math:iqrOutliers(latency)").outcome,
        Outcome::Ready
    );
}

#[test]
fn outlier_functions_read_their_default_fields_and_write_none() {
    // The fields that an omitted baseline argument stands for.
    for (query, field) in [
        ("select([latency]) | math:iqrOutliers(latency)", "_25"),
        (
            "select([latency]) | math:stdDevOutliers(latency)",
            "_stddev",
        ),
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains(field)),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    ready(
        "groupBy(host, function=[percentile(latency, percentiles=[25, 75]), max(latency, as=peak)]) | math:iqrOutliers(peak)",
    );
    ready(
        "groupBy(host, function=[avg(latency), stdDev(latency), max(latency, as=peak)]) | math:stdDevOutliers(peak)",
    );
    let query =
        "groupBy(host, function=max(latency, as=peak)) | math:rangeOutliers(peak, low=0, high=500)";
    assert!(missing_columns(query, json!([{"host": "a", "peak": "900"}])).is_empty());
    assert_eq!(
        missing_columns(query, json!([{"host": "a"}])).len(),
        1,
        "a filter keeps the columns of the step before"
    );
}

#[test]
fn holt_winters_needs_an_ordered_aggregate_and_adds_a_prediction() {
    for query in [
        "bucket(1h, function=count(as=requests)) | sort(_bucket, order=asc, limit=max) | statistics:holtWinters(field=requests, cycleLength=24)",
        "sort(@timestamp, order=asc, limit=max) | statistics:holtWinters(field=requests, cycleLength=24) | math:rangeOutliers(value=requests, low=_prediction * 0.8, high=_prediction * 1.2)",
        "sort(@timestamp, order=asc, limit=max) | statistics:holtWinters(requests, cycleLength=7, as=expected, forecastLength=14, seasonalityMode=additive, baselineConstant=0.5, slopeConstant=0, seasonalityConstant=1) | expected=*",
        "sort(@timestamp, order=asc, limit=max) | statistics:holtWinters(requests, cycleLength=2) | requests!=*",
    ] {
        ready(query);
        assert!(!has(&check(query), "CQL_SEQUENCE_ORDER"), "{query}");
    }
    for query in [
        "statistics:holtWinters(requests, cycleLength=24)",
        "createEvents([\"4\"]) | statistics:holtWinters(@rawstring, cycleLength=2)",
    ] {
        refused(query, "CQL_SEQUENCE_PLACEMENT");
    }
    let unordered = "groupBy(day, function=count(as=requests)) | statistics:holtWinters(requests, cycleLength=7)";
    ready(unordered);
    assert!(has(&check(unordered), "CQL_SEQUENCE_ORDER"));
    for (query, code) in [
        (
            "sort(@timestamp) | statistics:holtWinters(requests)",
            "CQL_ARGUMENT_REQUIRED",
        ),
        (
            "sort(@timestamp) | statistics:holtWinters(requests, cycleLength=1)",
            "CQL_ARGUMENT_RANGE",
        ),
        (
            "sort(@timestamp) | statistics:holtWinters(requests, cycleLength=24, forecastLength=0)",
            "CQL_ARGUMENT_RANGE",
        ),
        (
            "sort(@timestamp) | statistics:holtWinters(requests, cycleLength=24, slopeConstant=1.5)",
            "CQL_ARGUMENT_RANGE",
        ),
        (
            "sort(@timestamp) | statistics:holtWinters(requests, cycleLength=24, seasonalityMode=auto)",
            "CQL_ARGUMENT_VALUE",
        ),
        (
            "sort(@timestamp) | stats([statistics:holtWinters(requests, cycleLength=24), groupBy(host)])",
            "CQL_SEQUENCE_STATS",
        ),
    ] {
        refused(query, code);
    }
    // Warm-up rows have no prediction and forecast rows have only the prediction and a time.
    let query = "groupBy(day, function=count(as=requests)) | sort(day, order=asc, limit=max) | statistics:holtWinters(requests, cycleLength=2)";
    let rows = json!([
        {"day": "1", "requests": "5"},
        {"day": "5", "requests": "6", "_prediction": "5.5"},
        {"_prediction": "6.1"}
    ]);
    assert!(
        missing_columns(query, rows.clone()).is_empty(),
        "{:?}",
        missing_columns(query, rows)
    );
}

#[test]
fn a_persisted_aggregation_table_is_a_table_like_any_other() {
    for query in [
        r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t) | readFile(t)"#,
        r#"persistedAggregationTable(tag="hourly", view="synthetic_repo", name="ended", start=7d, end=now) | match(file="ended", field=job, strict=true)"#,
        r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t, start=17ms) | readFile(t)"#,
        r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t, start=1451606301002, end=3ms) | readFile(t)"#,
        r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t, span="30m", timezone="UTC") | readFile(t)"#,
        r#"persistedAggregationTable("hourly", view="synthetic_repo", name=a) | persistedAggregationTable("daily", view="synthetic_repo", name=b) | defineTable(query={match(a, field=host)}, name=c, include=[host]) | match(b, field=host) | match(c, field=host)"#,
    ] {
        ready(query);
    }
    refused(
        r#"persistedAggregationTable("hourly", name=t) | readFile(t)"#,
        "CQL_ARGUMENT_REQUIRED",
    );
    refused(
        r#"persistedAggregationTable("hourly", view="synthetic_repo") | count()"#,
        "CQL_ARGUMENT_REQUIRED",
    );
    refused(
        r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t) | defineTable(query={status=5}, name=t, include=[host]) | readFile(t)"#,
        "CQL_DUPLICATE_TABLE",
    );
    refused(
        r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t, start=1h, end=2h) | readFile(t)"#,
        "CQL_TIME_INTERVAL_ORDER",
    );
    // A definition belongs in front of the query, never behind a filter or inside a function.
    for query in [
        r#"status=5 | persistedAggregationTable("hourly", view="synthetic_repo", name=t) | match(t, field=host)"#,
        r#"groupBy(host, function={persistedAggregationTable("hourly", view="synthetic_repo", name=t) | count()})"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
}

#[test]
fn the_columns_of_a_persisted_aggregation_table_follow_include() {
    let table = |tail: &str| {
        check(&format!(
            r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t, include=[host, typical]) | select([host, bytes]) | match(t, field=host) | {tail}"#
        ))
    };
    for tail in ["typical > 5", "@persistedAggregation.repository.name=*"] {
        assert_eq!(
            table(tail).outcome,
            Outcome::Ready,
            "{tail}: {:?}",
            table(tail).diagnostics
        );
    }
    assert!(has(&table("other_column > 5"), "CQL_DROPPED_FIELD"));
    // Without include the stored result decides, so no later field is called missing.
    ready(
        r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t) | select([host, bytes]) | match(t, field=host) | other_column > 5"#,
    );
}

#[test]
fn reading_a_persisted_aggregation_names_its_view_and_its_fields() {
    for query in [
        r#"readPersistedAggregation("hourly", view="synthetic_repo")"#,
        r#"readPersistedAggregation("hourly", view="synthetic_repo", include=[host, typical]) | typical > 5"#,
        r#"readPersistedAggregation("hourly", view="synthetic_repo", span="1h", timezone="UTC")"#,
    ] {
        ready(query);
    }
    refused(
        r#"readPersistedAggregation("hourly")"#,
        "CQL_ARGUMENT_REQUIRED",
    );
    let versions = |query: &str| {
        check(query)
            .diagnostics
            .iter()
            .filter(|d| d.message.contains("1.271"))
            .count()
    };
    assert_eq!(
        versions(r#"readPersistedAggregation("hourly", view="synthetic_repo", include=[host])"#),
        1
    );
    assert_eq!(
        versions(r#"readPersistedAggregation("hourly", view="synthetic_repo")"#),
        0
    );
    // A stored field that include leaves out is not available.
    assert!(has(
        &check(
            r#"readPersistedAggregation("hourly", view="synthetic_repo", include=[host]) | typical > 5"#
        ),
        "CQL_DROPPED_FIELD"
    ));
}

#[test]
fn omitted_persisted_fields_name_the_include_list() {
    for (field, tail) in [
        ("@timestamp", "bucket(span=1h)"),
        ("cost", r#"value := getField("cost")"#),
        ("cost", r#"getField("cost", as=value)"#),
    ] {
        let query =
            format!(r#"readPersistedAggregation("hourly", view=v, include=[host]) | {tail}"#);
        let result = check(&query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD"
                    && d.message.contains(field)
                    && d.message.contains("readPersistedAggregation")
                    && d.message.contains("include")),
            "{query}: {:?}",
            result.diagnostics
        );

        ready(&format!(
            r#"readPersistedAggregation("hourly", view=v, include=[host, {field}]) | {tail}"#
        ));
    }
    ready(r#"readPersistedAggregation("hourly", view=v) | bucket(span=1h)"#);
    ready(
        r#"readPersistedAggregation("hourly", view=v, include=[host, @timestamp]) | select(host) | bucket(span=1h)"#,
    );
    let projected = check(
        r#"readPersistedAggregation("hourly", view=v, include=[host]) | select(host) | bucket(span=1h)"#,
    );
    assert!(has(&projected, "CQL_DROPPED_FIELD"));
    assert!(
        !projected.diagnostics.iter().any(
            |d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("readPersistedAggregation")
        )
    );
}

#[test]
fn persisted_table_lookups_use_its_declared_exports() {
    let table = r#"persistedAggregationTable("hourly", view=v, name=t, include=[host])"#;
    for (field, tail) in [
        ("bytes", "readFile(t, include=[bytes])"),
        ("other", "match(t, field=host, column=other)"),
        ("other", "match(t, field=other)"),
    ] {
        let query = format!("{table} | {tail}");
        let result = check(&query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNEXPORTED_FIELD"
                    && d.message.contains(field)
                    && d.message.contains(r#"table "t""#)),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    ready(&format!(
        "{table} | readFile(t, include=[host, @persistedAggregation.repository.id, @persistedAggregation.repository.name])"
    ));
    ready(r#"persistedAggregationTable("hourly", view=v, name=t) | readFile(t, include=[bytes])"#);
}

#[test]
fn unused_persisted_tables_warn_unless_a_lookup_reads_them() {
    let table = r#"persistedAggregationTable("hourly", view=v, name=t, include=[host])"#;
    let unused = check(&format!("{table} | count()"));
    assert!(
        unused
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TABLE_UNUSED" && d.message.contains("'t'")),
        "{:?}",
        unused.diagnostics
    );

    for tail in [
        "readFile(t)",
        "match(t, field=host)",
        "defineTable(name=second, include=[host], query={readFile(t)}) | readFile(second)",
    ] {
        let query = format!("{table} | {tail}");
        let result = check(&query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            !has(&result, "CQL_TABLE_UNUSED"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn persisted_rollups_require_a_positive_fixed_span_and_zero_offset_zone() {
    let sources = [
        (r#"readPersistedAggregation("hourly", view=v"#, ")"),
        (
            r#"persistedAggregationTable("hourly", view=v, name=t"#,
            ") | readFile(t)",
        ),
    ];
    for (head, tail) in sources {
        for (args, code) in [
            (r#", span="1h""#, "CQL_ARGUMENT_REQUIRED"),
            (r#", timezone="UTC""#, "CQL_ARGUMENT_REQUIRED"),
            (r#", span="0m", timezone="UTC""#, "CQL_ARGUMENT_VALUE"),
            (r#", span="-1h", timezone="UTC""#, "CQL_ARGUMENT_VALUE"),
            (r#", span="now@d", timezone="UTC""#, "CQL_ARGUMENT_VALUE"),
            (r#", span=1000, timezone="UTC""#, "CQL_ARGUMENT_VALUE"),
            (
                r#", span="1h", timezone="America/New_York""#,
                "CQL_ARGUMENT_VALUE",
            ),
            (
                r#", span="1h", timezone="Europe/London""#,
                "CQL_ARGUMENT_VALUE",
            ),
            (r#", span="1h", timezone="Etc/GMT-3""#, "CQL_ARGUMENT_VALUE"),
            (r#", span="1h", timezone="UTC+00:30""#, "CQL_ARGUMENT_VALUE"),
        ] {
            refused(&format!("{head}{args}{tail}"), code);
        }
        for args in [
            "",
            r#", span="1h", timezone="UTC""#,
            r#", span="1month", timezone="Etc/UTC""#,
            r#", span="1year", timezone="GMT+00:00""#,
            r#", span="3m", timezone="Example/Unverified""#,
            r#", span="1h", timezone="Etc/GMT++2""#,
        ] {
            ready(&format!("{head}{args}{tail}"));
        }
    }
}

#[test]
fn include_of_a_persisted_aggregation_takes_distinct_exact_names() {
    for include in ["[]", r#"["host*"]"#, "[host, host]"] {
        for call in [
            format!(
                r#"readPersistedAggregation("hourly", view="synthetic_repo", include={include})"#
            ),
            format!(
                r#"persistedAggregationTable("hourly", view="synthetic_repo", name=t, include={include}) | readFile(t)"#
            ),
        ] {
            refused(&call, "CQL_ARGUMENT_VALUE");
        }
    }
}

#[test]
fn the_error_of_top_is_a_percentage() {
    for query in [
        "top(host, error=0)",
        "top(host, error=5)",
        "top(host, error=100)",
    ] {
        ready(query);
    }
    for query in [
        "top(host, error=101)",
        "top(host, error=100.5)",
        "top(host, error=-1)",
        "top(host, error=-0.5)",
    ] {
        let result = ready(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Warning
                    && d.message.contains("top(error=...)")
                    && d.message.contains("version 1.269 and newer")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn check_keeps_old_version_requirements_quiet() {
    let result = ready(r#"label := coalesce([primary, "unknown"])"#);
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_TARGET_REQUIREMENT"),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn persisted_aggregation_include_requires_the_version_that_added_it() {
    for query in [
        r#"readPersistedAggregation("daily", view="sample", include=[label])"#,
        r#"persistedAggregationTable("daily", view="sample", name=t, include=[label]) | readFile(t)"#,
    ] {
        let result = ready(query);
        let versions: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning && d.code == "CQL_TARGET_REQUIREMENT")
            .collect();
        assert_eq!(versions.len(), 1, "{query}: {versions:?}");
        assert!(
            versions[0]
                .message
                .contains("(include=...) needs version 1.271 or newer"),
            "{versions:?}"
        );
    }
    let result = ready(r#"readPersistedAggregation("daily", view="sample")"#);
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("1.271")),
        "{:?}",
        result.diagnostics
    );
}
