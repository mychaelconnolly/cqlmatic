use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
};
use serde_json::json;

const SENSOR_TIME: &str = "CQL_SENSOR_TIME_UNITS";
const FORMATTING: &str = r#"shown := formatTime("%F", field=ProcessStartTime)"#;

fn check(query: &str, pack: Option<&Pack>) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context::default(),
        },
        pack,
    )
}

fn warns(query: &str, pack: Option<&Pack>, code: &str, advice: &str) {
    let result = check(query, pack);
    assert_eq!(
        result.validation.status,
        Acceptance::Accepted,
        "{query}: {result:?}"
    );
    assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    let matching: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .collect();
    assert_eq!(matching.len(), 1, "{query}: {result:?}");
    assert_eq!(matching[0].severity, Severity::Warning);
    assert!(
        matching[0].message.contains(advice),
        "{query}: {}",
        matching[0].message
    );
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TIME_INTEGER_INPUT"),
        "{query}: {result:?}"
    );
}

fn ready(query: &str, pack: Option<&Pack>) {
    let result = check(query, pack);
    assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| [SENSOR_TIME, "CQL_TIMESTAMP_SECONDS"].contains(&d.code.as_str())),
        "{query}: {result:?}"
    );
}

#[test]
fn seconds_and_milliseconds_must_match() {
    for (query, field) in [
        (
            "test(ContextTimeStamp > now() - 3600000)",
            "ContextTimeStamp",
        ),
        ("age := now() - ProcessStartTime", "ProcessStartTime"),
        ("test(start() < LogonTime)", "LogonTime"),
        ("offset := ProcessEndTime - end()", "ProcessEndTime"),
        ("test(@timestamp >= ProcessStartTime)", "ProcessStartTime"),
        (
            "delay := @ingesttimestamp - ContextTimeStamp",
            "ContextTimeStamp",
        ),
        ("ProcessStartTime >= 1790000000000", "ProcessStartTime"),
        ("test(1790000000000 > LogonTime)", "LogonTime"),
    ] {
        warns(query, None, SENSOR_TIME, &format!("{field} * 1000"));
    }
    for query in [
        "test(ContextTimeStamp * 1000 > now() - 3600000)",
        "test(ProcessEndTime > ProcessStartTime)",
        "ProcessStartTime >= 1790000000",
        "test(1790000000 > LogonTime)",
        "groupBy([ContextTimeStamp, LogonTime], limit=max)",
        "test(SomeOtherTime > now())",
        "ProcessStartTime := ProcessStartTime * 1000 | test(ProcessStartTime > now())",
        "eval(ProcessStartTime=ProcessStartTime * 1000, recent=ProcessStartTime > now())",
        "rename(field=received, as=ProcessStartTime) | test(ProcessStartTime > now())",
        r#"match(file="sample.csv", field=host, column=host, include=[ProcessStartTime]) | test(ProcessStartTime > now())"#,
        "case { category=scaled | ProcessStartTime := ProcessStartTime * 1000; * } | test(ProcessStartTime > now())",
        "@ingesttimestamp := @ingesttimestamp / 1000 | test(ContextTimeStamp > @ingesttimestamp)",
    ] {
        ready(query, None);
    }
}

#[test]
fn millisecond_timestamps_keep_their_units_with_constant_offsets() {
    for query in [
        r#"test(ProcessStartTime > now() - duration("1h"))"#,
        r#"test(ProcessStartTime < duration(duration="45m") + start())"#,
        "test(ProcessStartTime > end() - 3600 * 1000)",
        "test(ProcessStartTime < 60 * 60 * 1000 + @timestamp)",
        "test(ProcessStartTime < @ingesttimestamp + 45 * 60000)",
    ] {
        warns(query, None, SENSOR_TIME, "ProcessStartTime * 1000");
    }
    for query in [
        r#"test(ProcessStartTime * 1000 > now() - duration("1h"))"#,
        "offset := 10 | test(ProcessStartTime > now() - offset * 1000)",
        "test(ProcessStartTime > now() / 1000 - 45 * 60)",
    ] {
        ready(query, None);
    }
}

#[test]
fn rename_moves_the_unit_of_a_computed_duration() {
    warns(
        "elapsed := ProcessEndTime - ProcessStartTime | rename(field=elapsed, as=display) | formatDuration(display)",
        None,
        SENSOR_TIME,
        "from=s",
    );
    ready(
        "elapsed := ProcessEndTime - ProcessStartTime | milliseconds := elapsed * 1000 | rename(field=milliseconds, as=elapsed) | formatDuration(elapsed)",
        None,
    );
}

#[test]
fn a_newly_parsed_field_does_not_inherit_the_removed_sensor_field_unit() {
    for query in [
        "select([payload]) | kvParse(field=payload) | test(LogonTime >= start())",
        "drop([LogonTime]) | kvParse(field=payload) | test(LogonTime >= start())",
        "groupBy(payload, limit=max) | kvParse(field=payload) | test(LogonTime >= start())",
    ] {
        ready(query, None);
    }
    warns(
        r#"select([payload, LogonTime]) | kvParse(field=payload, as="parsed.") | test(LogonTime >= start())"#,
        None,
        SENSOR_TIME,
        "LogonTime * 1000",
    );
}

#[test]
fn fractional_sensor_time_must_be_converted_before_formatting() {
    for query in [
        FORMATTING,
        r#"shown := formatTime("%F", field="ProcessStartTime", unit=seconds)"#,
        r#"formatTime("%F", field=ProcessStartTime, unit=milliseconds, as=shown)"#,
    ] {
        warns(query, None, SENSOR_TIME, "ProcessStartTime * 1000");
    }
    for query in [
        r#"scaled := ProcessStartTime * 1000 | shown := formatTime("%F", field=scaled)"#,
        r#"ProcessStartTime := ProcessStartTime * 1000 | shown := formatTime("%F", field=ProcessStartTime)"#,
        r#"parseTimestamp(field=ProcessStartTime, format=seconds) | shown := formatTime("%F", field=@timestamp)"#,
        r#"parseTimestamp(field=ProcessStartTime, format=seconds, as=ProcessStartTime) | shown := formatTime("%F", field=ProcessStartTime)"#,
        r#"createEvents(["ProcessStartTime=1790000000123"]) | kvParse() | shown := formatTime("%F", field=ProcessStartTime)"#,
    ] {
        ready(query, None);
    }
}

#[test]
fn converting_fractional_seconds_for_explicit_seconds_also_requires_removing_the_unit() {
    warns(
        r#"formatTime("%F", field=ProcessStartTime, unit=seconds, as=day)"#,
        None,
        SENSOR_TIME,
        "Leave out unit=seconds",
    );
}

#[test]
fn scaled_sensor_times_cannot_be_formatted_as_seconds() {
    for (assignment, output, description) in [
        (
            "t := ProcessStartTime * 1000",
            "t",
            "t holds ProcessStartTime in milliseconds",
        ),
        (
            "t := 1000 * ProcessStartTime",
            "t",
            "t holds ProcessStartTime in milliseconds",
        ),
        (
            "t := ProcessStartTime * 1000 | stamp := t",
            "stamp",
            "stamp holds ProcessStartTime in milliseconds",
        ),
        (
            "t := ProcessStartTime * 1000 | rename(field=t, as=stamp)",
            "stamp",
            "stamp holds ProcessStartTime in milliseconds",
        ),
        (
            "started := ProcessStartTime | t := started * 1000",
            "t",
            "t holds ProcessStartTime in milliseconds",
        ),
        (
            "first := ProcessStartTime * 1000 | last := 1000 * ProcessEndTime | t := coalesce([first, last])",
            "t",
            "t uses milliseconds",
        ),
        (
            "ProcessStartTime := ProcessStartTime * 1000",
            "ProcessStartTime",
            "ProcessStartTime uses milliseconds",
        ),
    ] {
        warns(
            &format!(r#"{assignment} | formatTime("%F", field={output}, unit=seconds, as=day)"#),
            None,
            SENSOR_TIME,
            &format!("{description}. Leave out unit=seconds."),
        );
    }
}

#[test]
fn scaled_sensor_times_use_milliseconds_in_arithmetic_and_formatting() {
    let scaled = "t := ProcessStartTime * 1000 | u := 1000 * ProcessEndTime";
    for expression in ["elapsed := ProcessEndTime - t", "test(ProcessEndTime > t)"] {
        warns(
            &format!("{scaled} | {expression}"),
            None,
            SENSOR_TIME,
            "ProcessEndTime * 1000",
        );
    }
    for expression in [
        "elapsed := u - t",
        "elapsed := now() - t",
        "elapsed := t - @timestamp",
        r#"formatTime("%F", field=t, as=day)"#,
        r#"formatTime("%F", field=t, unit=milliseconds, as=day)"#,
    ] {
        ready(&format!("{scaled} | {expression}"), None);
    }
    for query in [
        r#"t := ProcessStartTime * 10 | formatTime("%F", field=t, unit=seconds, as=day)"#,
        r#"t := otherTime * 1000 | formatTime("%F", field=t, unit=seconds, as=day)"#,
        r#"t := ProcessStartTime * 1000 | t := 1805000000 | formatTime("%F", field=t, unit=seconds, as=day)"#,
    ] {
        ready(query, None);
    }
}

#[test]
fn copying_a_sensor_value_keeps_its_time_unit() {
    for (query, output) in [
        (
            r#"#event_simpleName=ProcessRollup2 | start := ProcessStartTime | shown := formatTime("%F", field=start)"#,
            "start",
        ),
        (
            r#"rename(field=ProcessStartTime, as=started) | shown := formatTime("%F", field=started)"#,
            "started",
        ),
        (
            r#"eval(started=ProcessStartTime) | select([started]) | shown := formatTime("%F", field=started)"#,
            "started",
        ),
    ] {
        warns(
            query,
            None,
            SENSOR_TIME,
            &format!("{output} holds ProcessStartTime"),
        );
    }
}

#[test]
fn aggregating_without_changing_a_sensor_value_keeps_its_time_unit() {
    for (query, output) in [
        (
            r#"#event_simpleName=ProcessRollup2 | groupBy(aid, function=min(ProcessStartTime, as=first), limit=max) | shown := formatTime("%F", field=first)"#,
            "first",
        ),
        (
            r#"min(ProcessStartTime) | shown := formatTime("%F", field=_min)"#,
            "_min",
        ),
        (
            r#"stats(max(ProcessStartTime)) | shown := formatTime("%F", field=_max)"#,
            "_max",
        ),
        (
            r#"started := ProcessStartTime | selectLast([started]) | shown := formatTime("%F", field=started)"#,
            "started",
        ),
        (
            r#"started := ProcessStartTime | groupBy(host, function=selectFromMin(score, include=[started]), limit=max) | shown := formatTime("%F", field=started)"#,
            "started",
        ),
        (
            r#"started := ProcessStartTime | selectFromMax(score, include=[started]) | shown := formatTime("%F", field=started)"#,
            "started",
        ),
    ] {
        warns(
            query,
            None,
            SENSOR_TIME,
            &format!("{output} holds ProcessStartTime"),
        );
    }
}

#[test]
fn transformed_replaced_or_conditional_copies_do_not_inherit_sensor_units() {
    for query in [
        r#"scaled := ProcessStartTime * 1000 | started := scaled | shown := formatTime("%F", field=started)"#,
        r#"started := ProcessStartTime | scaled := started * 1000 | shown := formatTime("%F", field=scaled)"#,
        r#"started := ProcessStartTime | started := 1790000000123 | shown := formatTime("%F", field=started)"#,
        r#"case { category=process | started := ProcessStartTime; * | started := 1790000000123 } | shown := formatTime("%F", field=started)"#,
        r#"started := ProcessStartTime | collect([started]) | shown := formatTime("%F", field=started)"#,
    ] {
        ready(query, None);
    }
}

#[test]
fn format_duration_needs_the_unit_of_the_difference() {
    for query in [
        "elapsed := ProcessEndTime - ProcessStartTime | formatDuration(field=elapsed, as=shown)",
        "eval(elapsed=ProcessEndTime - ProcessStartTime) | formatDuration(elapsed, from=ms, as=shown)",
    ] {
        warns(query, None, SENSOR_TIME, "from=s");
    }
    for query in [
        "elapsed := ProcessEndTime - ProcessStartTime | formatDuration(elapsed, from=s, as=shown)",
        "elapsed := (ProcessEndTime - ProcessStartTime) * 1000 | formatDuration(elapsed, as=shown)",
        "elapsed := ProcessEndTime - ProcessStartTime | elapsed := elapsed * 1000 | formatDuration(elapsed, as=shown)",
        "elapsed := ProcessEndTime - ProcessStartTime | length(field=sample, as=elapsed) | formatDuration(elapsed, as=shown)",
    ] {
        ready(query, None);
    }
}

#[test]
fn a_sensor_timestamp_range_is_a_duration_in_seconds() {
    for query in [
        "groupBy(aid, function=range(ProcessStartTime, as=r), limit=max) | formatDuration(r)",
        "groupBy(aid, function=range(ProcessStartTime, as=r), limit=max) | formatDuration(r, precision=2)",
        "r := range(ProcessStartTime) | formatDuration(r)",
        "started := ProcessStartTime | range(started, as=started) | formatDuration(started)",
    ] {
        warns(query, None, SENSOR_TIME, "from=s");
    }
    for query in [
        "groupBy(aid, function=range(ProcessStartTime, as=r), limit=max) | formatDuration(r, from=s, precision=2)",
        "started := ProcessStartTime * 1000 | range(started, as=r) | formatDuration(r)",
        "range(score, as=r) | formatDuration(r)",
    ] {
        ready(query, None);
    }
}

#[test]
fn top_max_keeps_the_unit_of_its_ranked_field() {
    for (query, name) in [
        (
            "top(host, max=ProcessStartTime, as=t) | test(t >= start())",
            "t",
        ),
        (
            "top(host, max=ProcessStartTime) | test(_max >= start())",
            "_max",
        ),
    ] {
        warns(
            query,
            None,
            SENSOR_TIME,
            &format!("{name} holds ProcessStartTime"),
        );
    }
    ready(
        "top(host, sum=ProcessStartTime, as=t) | test(t >= start())",
        None,
    );
}

#[test]
fn coalesce_keeps_a_unit_shared_by_every_member() {
    for (query, field) in [
        (
            "time := coalesce([ProcessStartTime, LogonTime]) | test(time >= start())",
            "time",
        ),
        (
            "eval(time=coalesce([ProcessStartTime, LogonTime])) | test(time >= start())",
            "time",
        ),
        (
            "coalesce([ProcessStartTime, LogonTime]) | test(_coalesce >= start())",
            "_coalesce",
        ),
    ] {
        warns(query, None, SENSOR_TIME, &format!("{field} * 1000"));
    }
    for query in [
        "time := coalesce([ProcessStartTime, @timestamp]) | test(time >= start())",
        "time := coalesce([LogonTime, alternate]) | test(time >= start())",
        "time := coalesce([LogonTime * 1000, ProcessStartTime]) | test(time >= start())",
    ] {
        ready(query, None);
    }
}

#[test]
fn open_outputs_end_assumptions_about_sensor_field_names() {
    for query in [
        "kvParse(msg) | test(LogonTime >= start())",
        "parseJson(msg) | test(LogonTime >= start())",
        "parseXml(msg) | test(LogonTime >= start())",
        r#"regex("(?<LogonTime>[0-9]+)", field=msg) | test(LogonTime >= start())"#,
        r#"match(file="example.csv", field=host) | test(LogonTime >= start())"#,
    ] {
        ready(query, None);
    }
    for (query, expected) in [
        (
            "parseCsv(msg) | test(LogonTime >= start())",
            Outcome::Invalid,
        ),
        (
            "parseCsv(msg, columns=?columns) | test(LogonTime >= start())",
            Outcome::Unsupported,
        ),
    ] {
        let result = check(query, None);
        assert_eq!(result.outcome, expected, "{query}: {result:?}");
        assert!(
            !result.diagnostics.iter().any(|d| d.code == SENSOR_TIME),
            "{query}: {result:?}"
        );
    }
    warns(
        "parseCsv(msg, columns=[host, status]) | test(LogonTime >= start())",
        None,
        SENSOR_TIME,
        "LogonTime * 1000",
    );
}

#[test]
fn ingest_timestamp_uses_the_same_cutoff_units_as_event_timestamp() {
    for query in [
        "@ingesttimestamp > 1790000000",
        "test(@ingesttimestamp > 1790000000)",
        "test(1790000000 < @ingesttimestamp)",
    ] {
        warns(query, None, "CQL_TIMESTAMP_SECONDS", "1790000000000");
    }
    warns(
        r#"test(@ingesttimestamp >= "2026-09-21")"#,
        None,
        "CQL_TIMESTAMP_SECONDS",
        "@ingesttimestamp holds epoch milliseconds",
    );
    for query in [
        "@ingesttimestamp > 1790000000000",
        "@ingesttimestamp := @ingesttimestamp / 1000 | @ingesttimestamp > 1790000000",
    ] {
        ready(query, None);
    }
}

fn pack(shapes: &[&str]) -> Pack {
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic-view".into(),
        },
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources: vec![json!({
                "id": "env:repo:synthetic",
                "kind": "repo",
                "name": "synthetic_repo",
                "selectors": {"repo": "synthetic_repo"},
                "inventory_status": "observed-only",
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            })],
            fields: vec![json!({
                "id": "env:field:synthetic:ProcessStartTime",
                "source_id": "env:repo:synthetic",
                "path": "ProcessStartTime",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic"],
                "value_shapes": shapes
            })],
            provenance: vec![json!({
                "id": "prov:synthetic",
                "source_type": "mcp-observation",
                "canonical_source": "synthetic timestamp shapes",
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
fn measured_time_shapes_override_the_sensor_defaults() {
    let comparison = "#repo=synthetic_repo | test(ProcessStartTime >= now() - 3600000)";
    for shapes in [&["epoch_ms"][..], &["epoch_ms", "epoch_s"], &["text"]] {
        let pack = pack(shapes);
        ready(comparison, Some(&pack));
        ready(FORMATTING, Some(&pack));
    }
    let seconds = pack(&["epoch_s"]);
    ready(FORMATTING, Some(&seconds));
    warns(
        comparison,
        Some(&seconds),
        SENSOR_TIME,
        "ProcessStartTime * 1000",
    );
    warns(
        r#"formatTime("%F", field=ProcessStartTime, unit=milliseconds, as=shown)"#,
        Some(&seconds),
        SENSOR_TIME,
        "ProcessStartTime * 1000",
    );
    warns(
        FORMATTING,
        Some(&pack(&["decimal"])),
        SENSOR_TIME,
        "ProcessStartTime * 1000",
    );
}

#[test]
fn timestamp_writes_in_one_arm_do_not_change_the_input_of_another() {
    warns(
        "case { category=scaled | ProcessStartTime := ProcessStartTime * 1000; * | test(ProcessStartTime > now()) }",
        None,
        SENSOR_TIME,
        "ProcessStartTime * 1000",
    );
}
