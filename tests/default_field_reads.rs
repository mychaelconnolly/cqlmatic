use cqlmatic::{app, contracts::*};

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
fn omitted_sort_key_has_the_same_lifetime_as_an_explicit_key() {
    for key in ["", "field=_count,"] {
        let query =
            format!("groupBy(user, function=count(as=events), limit=max) | sort({key}limit=10)");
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
                .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("_count")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "groupBy(user, function=count(as=events), limit=max) | sort(events,limit=10)",
        "groupBy(user, limit=max) | sort(limit=10)",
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
fn omitted_required_inputs_follow_projections_and_explicit_overrides() {
    for (call, field, retained) in [
        (
            "timeChart(span=1h)",
            "@timestamp",
            "groupBy(@timestamp, limit=max)",
        ),
        ("bucket(span=1h)", "@timestamp", "select([@timestamp])"),
        ("session()", "@timestamp", "select([@timestamp])"),
        (
            "series(collect=[user])",
            "@timestamp",
            "select([user,@timestamp])",
        ),
        ("time:hour()", "@timestamp", "select([@timestamp])"),
        (
            "formatTime(format=\"%H\", as=hour)",
            "@timestamp",
            "select([@timestamp])",
        ),
        ("parseJson()", "@rawstring", "select([@rawstring])"),
        (r#"regex("alpha")"#, "@rawstring", "select([@rawstring])"),
        ("parseUrl()", "url", "select([url])"),
    ] {
        let query = format!("groupBy(user, limit=max) | {call}");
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
                .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains(field)),
            "{query}: {:?}",
            result.diagnostics
        );
        let query = format!("{retained} | {call}");
        let result = check(&query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "select(user) | time:hour(field=user, timezone=\"UTC\")",
        "select(user) | parseJson(field=user)",
        "select(ts) | parseTimestamp(field=ts, format=\"millis\")",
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
fn literal_get_field_follows_projection_rename_and_rewrite() {
    for query in [
        r#"select([source.ip]) | test(getField("network.bytes") > 200)"#,
        r#"groupBy([source.ip], limit=max) | copies := getField("network.bytes")"#,
        r#"drop(network.bytes) | test(getField("network.bytes") > 200)"#,
        r#"rename(field=network.bytes,as=bytes) | test(getField("network.bytes") > 200)"#,
    ] {
        let result = check(query);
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
                .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("network.bytes")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        r#"select([source.ip, network.bytes]) | test(getField("network.bytes") > 200)"#,
        r#"select(source.ip) | network.bytes := 500 | test(getField("network.bytes") > 200)"#,
        r#"select(["network.?????"]) | test(getField("network.bytes") > 200)"#,
        r#"select([name]) | test(getField(name) > 200)"#,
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
fn split_prefix_can_be_satisfied_by_one_retained_array_member() {
    for call in ["split()", "split(field=_events)"] {
        let query = format!("select(user) | {call}");
        let result = check(&query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        let query = format!("select([_events[1]]) | {call}");
        let result = check(&query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn missing_default_inputs_name_the_call_and_the_available_fields() {
    for (call, field, remedy) in [
        ("sort(limit=10)", "_count", "Name the field to sort by."),
        ("time:hour()", "@timestamp", "Name the timestamp field."),
        ("parseJson()", "@rawstring", "Name the input field."),
        ("asn()", "ip", "Name the IP address field."),
        ("parseUrl()", "url", "Name the URL field."),
        ("split()", "_events[]", "Name the array field to split."),
    ] {
        let query = format!("select([host, source]) | {call}");
        let result = check(&query);
        let message = &result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_DROPPED_FIELD")
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics))
            .message;
        let function = call.split_once('(').unwrap().0;
        for text in [
            format!("{function}()").as_str(),
            field,
            "not available here",
            remedy,
            "host",
            "source",
        ] {
            assert!(message.contains(text), "{query}: {message}");
        }
    }
    let dropped = check("drop(_count) | sort(limit=10)");
    assert!(
        dropped.diagnostics.iter().any(|d| {
            d.code == "CQL_DROPPED_FIELD"
                && d.message.contains("sort() without a field sorts by _count")
        }),
        "{:?}",
        dropped.diagnostics
    );
}

#[test]
fn reduce_all_preserves_row_fields_only_when_its_function_retains_them() {
    for function in [
        "tail(1)",
        "[head(1)]",
        "[groupBy(key, function=tail(limit=max), limit=max)]",
    ] {
        for next in ["timeChart(span=1h)", "@timestamp > 5"] {
            let query = format!(
                r#"array:reduceAll(array="items[]", function={function}, var="key") | {next}"#
            );
            let result = check(&query);
            assert_eq!(
                result.outcome,
                Outcome::Ready,
                "{query}: {:?}",
                result.diagnostics
            );
        }
    }
    for query in [
        r#"array:reduceAll(array="items[]", function=count(), var="key") | timeChart(span=1h)"#,
        r#"select(["items[0]"]) | array:reduceAll(array="items[]", function=head(1), var="key") | timeChart(span=1h)"#,
    ] {
        let result = check(query);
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
                .any(|d| { d.code == "CQL_DROPPED_FIELD" && d.message.contains("@timestamp") }),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}
