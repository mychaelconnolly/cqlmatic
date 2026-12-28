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
        let query = format!("drop(@timestamp) | select([host, source]) | {call}");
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
        r#"drop(@timestamp) | select(["items[0]"]) | array:reduceAll(array="items[]", function=head(1), var="key") | timeChart(span=1h)"#,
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

#[test]
fn select_keeps_event_time_for_later_steps_but_does_not_create_it() {
    for query in [
        "select(user) | @timestamp=*",
        "select(user) | select(user) | t := @timestamp",
        r#"createEvents(["synthetic"]) | select(@rawstring) | tail(1)"#,
        "groupBy(@timestamp, limit=max) | select(_count) | bucket(span=1h)",
        "case { x=* | select(x); * | select(y) } | tail(1)",
        "groupBy(user, limit=max, function={select(user) | tail(1)}) | tail(1)",
        "join({team=*}, field=user, max=10) | select(user) | tail(1)",
    ] {
        assert_eq!(
            check(query).outcome,
            Outcome::Ready,
            "{query}: {:?}",
            check(query).diagnostics
        );
    }
    for field in [
        "@id",
        "@ingesttimestamp",
        "@timestamp.nanos",
        "@rawstring",
        "#type",
    ] {
        let query = format!("select(user) | {field}=*");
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
                .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains(field))
        );
    }
}

#[test]
fn event_time_reads_report_missing_time_and_honor_repairs() {
    for (call, code) in [
        ("tail(2)", "CQL_TAIL_WITHOUT_TIMESTAMP"),
        ("bucket(span=1h)", "CQL_DROPPED_FIELD"),
        ("timeChart(span=1h)", "CQL_DROPPED_FIELD"),
        (
            "slidingTimeWindow(span=1h, function=count())",
            "CQL_DROPPED_FIELD",
        ),
        (
            "groupBy(user, limit=max, function=tail(1))",
            "CQL_TAIL_WITHOUT_TIMESTAMP",
        ),
    ] {
        for prefix in [
            "head(2) | drop(@timestamp)",
            "head(2) | rename(@timestamp, as=t) | select(user)",
            "table(user, limit=2)",
            r#"readFile("events.csv", include=[user])"#,
            r#"readFile("events.csv") | select(user)"#,
        ] {
            let query = format!("{prefix} | {call}");
            let result = check(&query);
            assert_eq!(
                result.outcome,
                Outcome::NeedsFix,
                "{query}: {:?}",
                result.diagnostics
            );
            assert_eq!(
                result
                    .diagnostics
                    .iter()
                    .filter(|d| d.code == code && d.message.contains("@timestamp"))
                    .count(),
                1,
                "{query}: {:?}",
                result.diagnostics
            );
        }
        for prefix in [
            r#"readFile("events.csv")"#,
            r#"readFile("events.csv") | (@timestamp=* or user=*)"#,
            r#"readFile("events.csv") | case { kind=a | @timestamp=*; * }"#,
            r#"@timestamp=* | readFile("events.csv")"#,
        ] {
            let query = format!("{prefix} | {call}");
            let result = check(&query);
            assert_eq!(
                result.outcome,
                Outcome::NeedsFix,
                "{query}: {:?}",
                result.diagnostics
            );
            assert!(
                result.diagnostics.iter().any(|d| d.code == code
                    && d.message.contains("file")
                    && d.message.contains("column")),
                "{query}: {:?}",
                result.diagnostics
            );
        }
        for prefix in [
            "head(2) | select(user)",
            "table([user, @timestamp], limit=2)",
            r#"readFile("events.csv", include=[user, @timestamp])"#,
            r#"readFile("events.csv") | @timestamp := 1700000000000"#,
            r#"readFile("events.csv") | rename(t, as=@timestamp) | select(user)"#,
            r#"readFile("events.csv") | parseTimestamp(field=t, format=millis)"#,
            r#"readFile("events.csv") | @timestamp=*"#,
            r#"readFile("events.csv") | user=a @timestamp>1700000000000 | select(user)"#,
            r#"readFile("events.csv") | case { kind=a | @timestamp=*; * | @timestamp := now() }"#,
        ] {
            let query = format!("{prefix} | {call}");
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
        r#"readFile("events.csv") | @timestamp=*"#,
        r#"readFile("events.csv") | select(user) | @timestamp=*"#,
        r#"readFile("events.csv") | slidingTimeWindow(span=1h, timestampField=t, function=count())"#,
        "head(2) | rename(@timestamp, as=t) | slidingTimeWindow(span=1h, timestampField=t, function=count())",
        "drop(@timestamp) | head(3)",
        "count() | slidingTimeWindow(span=1h, function=count())",
        "selectLast(user) | slidingTimeWindow(span=1h, function=count())",
        "drop(@timestamp) | session()",
        "drop(@timestamp) | series(user)",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let result = check(
        "table(user, limit=max) | slidingTimeWindow(span=1h, timestampField=t, function=count())",
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("'t'")),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn tables_export_implicit_time_only_when_named() {
    for (include, outcome) in [
        ("*", Outcome::NeedsFix),
        ("[user, @timestamp]", Outcome::Ready),
    ] {
        let query = format!(
            "defineTable(name=users, query={{user=* | select(user) | head(5)}}, include={include}) | readFile(users) | tail(2)"
        );
        let result = check(&query);
        assert_eq!(result.outcome, outcome, "{query}: {:?}", result.diagnostics);
    }
}

#[test]
fn a_projection_cannot_retain_events_with_no_available_listed_field() {
    for projection in ["select", "table"] {
        let query = format!(r#"createEvents(["sample"]) | {projection}(missing) | count()"#);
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
                .any(|d| d.code == "CQL_SYNTHETIC_FIELD_BEFORE_PARSE"),
            "{query}: {:?}",
            result.diagnostics
        );
        for field in ["@timestamp", "@rawstring", "present"] {
            let query =
                format!(r#"createEvents(["sample"]) | present := "" | {projection}([{field}])"#);
            let result = check(&query);
            assert_eq!(
                result.outcome,
                Outcome::Ready,
                "{query}: {:?}",
                result.diagnostics
            );
        }
    }
}

#[test]
fn lookup_columns_distinguish_visible_and_carried_time() {
    for query in [
        "defineTable(name=users, query={user=*}, include=*) | readFile(users) | tail(2)",
        "defineTable(name=users, query={user=* | head(5)}, include=*) | readFile(users) | tail(2)",
        "defineTable(name=users, query={user=* | tail(5)}, include=*) | readFile(users) | bucket()",
        "defineTable(name=users, query={user=* | sort(user, limit=9)}, include=*) | readFile(users) | tail(2)",
        "defineTable(name=users, query={groupBy(user, function=tail(1))}, include=*) | readFile(users) | tail(2)",
        r#"defineTable(name=users, query={readFile("a.csv") | @timestamp := now()}, include=*) | readFile(users) | tail(2)"#,
        r#"defineTable(name=users, query={readFile("a.csv") | @timestamp=*}, include=*) | readFile(users) | tail(2)"#,
        r#"defineTable(name=users, query={createEvents(["user=a"]) | kvParse()}, include=*) | readFile(users) | tail(2)"#,
        "drop(@timestamp) | join({user=* | select(user)}, field=user, include=[@timestamp], max=10) | tail(2)",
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
        "drop(@timestamp) | join({user=* | select(user)}, field=user, max=10) | tail(2)",
        "defineTable(name=users, query={drop(@timestamp) | head(5)}, include=*) | readFile(users) | tail(2)",
        "defineTable(name=users, query={user=* | groupBy(user)}, include=*) | readFile(users) | tail(2)",
        r#"defineTable(name=users, query={readFile("a.csv")}, include=*) | readFile(users) | tail(2)"#,
        r#"defineTable(name=a, query={readFile("a.csv")}, include=*) | defineTable(name=users, query={readFile(a)}, include=*) | readFile(users) | tail(2)"#,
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
                .any(|d| d.code == "CQL_TAIL_WITHOUT_TIMESTAMP"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}
