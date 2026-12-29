use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Outcome},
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

fn has(result: &Analysis, code: &str) -> bool {
    result.diagnostics.iter().any(|d| d.code == code)
}

#[test]
fn sequence_results_export_duration_and_preserve_fields_where_applicable() {
    for query in [
        "session(function=[count(), max(sample)]) | _duration >= 0",
        "groupBy(sensor, function=session(function=count())) | _duration >= 0",
        "groupBy(sensor, function=session(function=count())) | select([@timestamp, _duration, sensor])",
        "session(function=count()) | tail(5)",
        "series(collect=[sample, label]) | _duration >= 0",
        "groupBy(sensor) | sort(sensor, limit=max) | neighbor(include=[sensor], prefix=prior) | prior.sensor=*",
        "table(sample, limit=max) | accumulate(function=count()) | sample=* | _count > 0",
        "table(sample, limit=max) | slidingWindow(events=2, function=count()) | sample=* | _count > 0",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    assert!(has(
        &check("session(function=count()) | @timestamp>=1735084800"),
        "CQL_TIMESTAMP_SECONDS"
    ));
    assert!(has(
        &check("session(function=count()) | sample=*"),
        "CQL_DROPPED_FIELD"
    ));
}

#[test]
fn match_as_array_defaults_to_row() {
    let lookup = r#"groupBy(sensor) | matchAsArray(file="zones.csv", field=sensor, include=[label], nrows=2)"#;
    let result = check(&format!("{lookup} | _row[0].label=*"));
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert!(has(
        &check(&format!("{lookup} | _now[0].label=*")),
        "CQL_DROPPED_FIELD"
    ));
}

#[test]
fn time_parsing_reports_failures_in_error_fields() {
    let formats = [
        r#"parseTimestamp("yyyy-MM-dd", field=due, timezone="UTC", as=day"#,
        "findTimestamp(field=due, as=day",
    ];
    for source in ["select(due)", r#"createEvents(["due=2031-04-19"])"#] {
        for call in formats {
            let source = if source.starts_with("select") {
                source.to_string()
            } else {
                format!("{source} | due := @rawstring")
            };
            for read in [
                "@error=true",
                "@error_msg[0]=*",
                "table([day, day.nanos, @error, @error_msg])",
            ] {
                let result = check(&format!("{source} | {call}) | {read}"));
                assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
            }
            let result = check(&format!(
                "{source} | {call}, addErrors=false) | @error=true"
            ));
            assert_eq!(
                result.outcome,
                Outcome::NeedsFix,
                "{:?}",
                result.diagnostics
            );
        }
    }
}

#[test]
fn a_prefix_covers_the_parsed_names_but_not_the_error_fields() {
    for parser in [
        r#"parseJson(note, prefix="n.")"#,
        r#"parseXml(note, prefix="n")"#,
    ] {
        let query = |read: &str| check(&format!("select(note) | {parser} | {read}"));
        for read in [
            "n.host=*",
            "@error=true",
            "@error_msg[0]=*",
            r#"array:contains("@error_msg[]", value="x")"#,
        ] {
            let result = query(read);
            assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        }
        assert!(has(&query("host=*"), "CQL_DROPPED_FIELD"), "{parser}");
    }
}

#[test]
fn parsers_join_their_prefix_and_the_name_with_or_without_a_dot() {
    for (parser, written, absent) in [
        ("kvParse(note, as=n)", "n.host", "nhost"),
        ("parseXml(note, prefix=n)", "n.host", "nhost"),
        ("parseJson(note, prefix=n)", "nhost", "host"),
        ("parseJson(note, prefix=n.)", "n.host", "nhost"),
    ] {
        let query = |field: &str| check(&format!("select(note) | {parser} | {field}=*"));
        let result = query(written);
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        assert!(has(&query(absent), "CQL_DROPPED_FIELD"), "{parser}");
    }
    for (parser, written) in [
        ("kvParse(as=p)", "Read p.host,"),
        ("parseJson(prefix=p_)", "Read p_host,"),
        (
            "kvParse(as=p) | parseJson(prefix=q.)",
            "Read p.host or q.host,",
        ),
    ] {
        let query = format!(r#"createEvents(["host=x"]) | {parser} | host=x"#);
        let text = message(&query, "CQL_SYNTHETIC_FIELD_BEFORE_PARSE");
        assert!(text.contains(written), "{query}: {text}");
    }
}

#[test]
fn functions_without_an_output_name_write_their_own() {
    for (step, field, missing) in [
        (r#"callFunction("max", field=bytes)"#, "_max", "_function"),
        (r#"callFunction("sum", field=bytes)"#, "_sum", "_function"),
        (
            r#"callFunction("sum", field=bytes, as=total)"#,
            "total",
            "_sum",
        ),
        (
            r#"total := callFunction("sum", field=bytes)"#,
            "total",
            "_sum",
        ),
        (
            r#"groupBy(host, function=callFunction("avg", field=bytes))"#,
            "_avg",
            "_function",
        ),
        (
            "groupBy(host) | text:substring(host, end=3)",
            "_substring",
            "_string",
        ),
        (
            "groupBy(host) | text:substring(host, end=3, as=short)",
            "short",
            "_substring",
        ),
    ] {
        let known = check(&format!("{step} | {field}=* | count()"));
        assert_eq!(
            known.outcome,
            Outcome::Ready,
            "{step}: {:?}",
            known.diagnostics
        );
        let unknown = check(&format!("{step} | {missing}=* | count()"));
        assert!(
            has(&unknown, "CQL_DROPPED_FIELD"),
            "{step} does not write {missing}: {:?}",
            unknown.diagnostics
        );
    }
}

#[test]
fn ip_location_can_return_state_with_either_prefix() {
    for query in [
        "groupBy(address) | ipLocation(address) | address.state=*",
        "groupBy(address) | ipLocation(address, as=geo) | geo.state=*",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    assert!(has(
        &check("groupBy(address) | ipLocation(address, as=geo) | geo.unrelated=*"),
        "CQL_UNWRITTEN_MEMBER"
    ));
}

#[test]
fn filtered_grouped_lookup_still_has_one_row_per_exact_key() {
    for (tail, expect) in [
        (" | peak > 4", false),
        (" | test(peak > 4) | sort(peak, limit=50)", false),
        (" | sensor := \"combined\"", true),
        (" | sensor=/(?<sensor>^.)/", true),
        (
            " | regex(\"(?<value>.)\", field=sensor, repeat=true) | peak > 4",
            true,
        ),
    ] {
        let query = format!(
            r#"defineTable(name="zones", query={{groupBy(sensor, function=max(sample, as=peak), limit=max){tail}}}, include=[sensor,peak]) | match(file="zones", field=sensor) | peak > 9"#
        );
        let result = check(&query);
        assert_eq!(
            has(&result, "CQL_MATCH_NROWS"),
            expect,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn default_row_cap_is_an_advisory_before_row_preserving_transforms() {
    for tail in [
        r#"formatTime("%F", field=@timestamp, as=day)"#,
        "formatDuration(elapsed, as=label)",
        "lower(sensor, as=lowered)",
        r#"day := formatTime("%F", field=@timestamp)"#,
    ] {
        let result = check(&format!("table([sensor,@timestamp,elapsed]) | {tail}"));
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{tail}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DEFAULT_ROW_LIMIT"
                    && d.severity == cqlmatic::contracts::Severity::Info)
        );
    }
    for tail in [
        "elapsed>0",
        "count()",
        r#"join({kind=station}, field=elapsed, include=[label], max=2)"#,
        r#"array:filter("items[]", asArray="out[]", var=x, function=test(x>0))"#,
    ] {
        let result = check(&format!("sort(elapsed) | {tail}"));
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{tail}: {:?}",
            result.diagnostics
        );
        assert!(has(&result, "CQL_DEFAULT_ROW_LIMIT"));
    }
}

#[test]
fn time_series_cap_depends_on_later_use_and_possible_series_values() {
    use cqlmatic::contracts::Severity::{Info, Warning};
    for (query, expected) in [
        ("timeChart(series=sensor, span=1h)", Some(Info)),
        (
            "timeChart(series=sensor, span=1h) | select([sensor, _count])",
            Some(Info),
        ),
        (
            "timeChart(series=sensor, span=1h) | _count > 4",
            Some(Warning),
        ),
        ("bucket(field=sensor, span=1h) | count()", Some(Warning)),
        (
            r#"case { mode=warm | curve:="rising"; * | curve:="falling" } | timeChart(series=curve, span=1h)"#,
            None,
        ),
        (
            r#"curve:="pulse" | mode=warm | timeChart(series=curve, span=1h) | _count>4"#,
            None,
        ),
        (
            r#"case { mode=warm | curve:="rising"; * | curve:=sensor } | timeChart(series=curve, span=1h) | _count>4"#,
            Some(Warning),
        ),
        (
            r#"curve:="pulse" | select([sensor, @timestamp]) | timeChart(series=sensor, span=1h)"#,
            Some(Info),
        ),
    ] {
        let result = check(query);
        let actual = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_TIME_BUCKET_SERIES_LIMIT")
            .map(|d| &d.severity);
        assert_eq!(
            actual,
            expected.as_ref(),
            "{query}: {:?}",
            result.diagnostics
        );
        if expected != Some(Warning) {
            assert_eq!(
                result.outcome,
                Outcome::Ready,
                "{query}: {:?}",
                result.diagnostics
            );
        }
    }
    for total in [10, 11] {
        let branches = (0..total)
            .map(|i| format!("kind={i} | curve:=\"sensor-{i}\""))
            .collect::<Vec<_>>()
            .join("; ");
        let result = check(&format!(
            "case {{ {branches} }} | timeChart(series=curve, span=1h) | _count>4"
        ));
        assert_eq!(
            has(&result, "CQL_TIME_BUCKET_SERIES_LIMIT"),
            total > 10,
            "{:?}",
            result.diagnostics
        );
    }
}

#[test]
fn source_dispatch_does_not_need_a_default_branch() {
    let dispatch = r#"case { #Vendor=north #type=entry | site:="north"; #event.module=south | site:="south" }"#;
    assert!(!has(&check(dispatch), "CQL_CASE_NO_DEFAULT"));
    let membership = dispatch.replace(
        "#event.module=south",
        "in(#event.module, values=[south,west])",
    );
    assert!(!has(&check(&membership), "CQL_CASE_NO_DEFAULT"));
    let nested = format!(
        r#"defineTable(name="sources", query={{{dispatch}}}, include=[site]) | match(file="sources", field=site)"#
    );
    assert!(has(&check(&nested), "CQL_CASE_NO_DEFAULT"));
    let labels_first = r#"case { site:="north" | #Vendor=north; site:="south" | #Vendor=south }"#;
    assert!(!has(&check(labels_first), "CQL_CASE_NO_DEFAULT"));
    let after_source_filter = format!("#repo=example | {dispatch}");
    assert!(!has(&check(&after_source_filter), "CQL_CASE_NO_DEFAULT"));
    for query in [
        format!(r#"case {{ rank=1 | status:="first"; * }} | {dispatch}"#),
        dispatch.replace("#type", "kind"),
        dispatch.replace("#event.module=south", "(#event.module=south OR kind=entry)"),
    ] {
        assert!(has(&check(&query), "CQL_CASE_NO_DEFAULT"), "{query}");
    }
}

#[test]
fn array_mapping_keeps_unfiltered_case_and_allows_an_explicit_guard() {
    let mapping =
        r#"objectArray:eval("paths[]", asArray="clean[]", var=x, function={clean:=x.name})"#;
    let query = format!("case {{ {mapping}; kind=fallback }}");
    let result = check(&query);
    let unreachable = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_UNREACHABLE_BRANCH")
        .unwrap();
    assert!(unreachable.message.contains("even when"), "{unreachable:?}");
    assert!(
        unreachable.message.contains("paths[0].member"),
        "{unreachable:?}"
    );
    let guarded = format!(r#"case {{ "paths[0].name"=* | {mapping}; kind=fallback }}"#);
    assert!(!has(&check(&guarded), "CQL_UNREACHABLE_BRANCH"));
    let may_drop = r#"case { array:filter("paths[]", asArray="filtered[]", var=x, function=test(x>0)); kind=fallback }"#;
    assert!(!has(&check(may_drop), "CQL_UNREACHABLE_BRANCH"));
}

fn message(query: &str, code: &str) -> String {
    let result = check(query);
    assert_eq!(result.outcome, Outcome::NeedsFix, "{query}");
    let found = result.diagnostics.iter().find(|d| d.code == code);
    found
        .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics))
        .message
        .clone()
}

#[test]
fn an_array_name_with_brackets_joins_and_splits_nothing() {
    for (query, repair) in [
        (
            r#"concatArray("tags[]", separator=",", as=joined)"#,
            r#"Write concatArray(tags, separator=",", as=joined)."#,
        ),
        (
            r#"joined := concatArray(separator=",", field="tags[]")"#,
            r#"Write concatArray(separator=",", field=tags, as="joined")."#,
        ),
        (r#"split("tags[]")"#, "Write split(tags)."),
        (r#"split("my tags[]")"#, r#"Write split("my tags")."#),
        (
            r#"split("items[0].tags[]")"#,
            r#"Write split("items[0].tags")."#,
        ),
        (
            r#"split("items[].name")"#,
            "Use split(items), then read items.name in each row.",
        ),
        (
            r#"concatArray("items[].name", as=names)"#,
            "Use split(items), then read items.name in each row.",
        ),
        (r#"split("a[][0][]")"#, "it changes nothing."),
    ] {
        let message = message(query, "CQL_ARRAY_NO_OUTPUT");
        assert!(message.ends_with(repair), "{query}: {message}");
    }
    for query in [
        r#"concatArray(tags, separator=",", as=joined) | joined=*"#,
        r#"concatArray("items[0].tags", as=joined)"#,
        r#"split("items[0].tags")"#,
        "split(items) | items.name=main",
        r#"array:length("tags[]", as=n)"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    }
}

#[test]
fn collected_values_are_one_text_and_no_array() {
    let collected = "groupBy(host, function=collect(user))";
    let array = r#"splitString(field=user, by="\n", as=user)"#;
    for step in [
        r#"concatArray(user, separator=",", as=users)"#,
        "split(user)",
        r#"array:length("user[]", as=n)"#,
        r#"array:contains("user[]", value=main)"#,
    ] {
        let message = message(&format!("{collected} | {step}"), "CQL_DROPPED_FIELD");
        assert!(
            message.contains("user is one field, not an array") && message.contains(array),
            "{step}: {message}"
        );
        let result = check(&format!("{collected} | {array} | {step}"));
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    }
    let gone = message(
        r#"groupBy(host) | array:length("user[]", as=n)"#,
        "CQL_DROPPED_FIELD",
    );
    assert!(!gone.contains("collect()"), "{gone}");
}

#[test]
fn object_array_filter_or_capture_without_mapping_has_no_output() {
    for callback in [
        "x.name=main",
        "x.name=/(?<selected>[a-z]+)/",
        r#"x.name match { "main" => *; * => false }"#,
        r#"regex("(?<selected>[a-z]+)", field=x.name)"#,
    ] {
        let query = format!(
            r#"select(["paths[0].name"]) | objectArray:eval("paths[]", asArray="clean[]", var=x, function={{{callback}}})"#
        );
        let result = check(&query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(has(&result, "CQL_ARRAY_NO_OUTPUT"));
        assert!(has(
            &check(&format!("{query} | selected=*")),
            "CQL_DROPPED_FIELD"
        ));
    }

    let mapped = r#"select(["paths[0].name"]) | objectArray:eval("paths[]", asArray="paths.clean[]", function={paths.clean:=lower(paths.name)}) | paths.clean[0]=*"#;
    let result = check(mapped);
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);

    let changed_input = mapped.replace("paths.clean:=", "paths.name:=\"other\" | paths.clean:=");
    assert!(has(&check(&changed_input), "CQL_UNSUPPORTED_PSEUDO_WRITE"));
}

#[test]
fn inline_array_functions_need_a_value_for_their_output() {
    // The value of the output field after the function is the new element. Elements without one
    // are left out, and the rest close up.
    for query in [
        r#"array:eval("tags[]", function={tags := lower(tags)})"#,
        r#"array:eval("tags[]", function={case {tags="old" | tags := "new"; *}})"#,
        r#"array:eval("tags[]", function={tags match {"old" => tags := "new"; * => *}})"#,
        r#"array:eval("tags[]", function={tags=* | tags := lower(tags)})"#,
        r#"array:eval("tags[]", function={x := lower(tags) | drop(tags) | tags := x})"#,
        r#"array:eval("tags[]", var=x, function={tags := lower(x)})"#,
        r#"array:eval("tags[]", asArray="tags[]", function={tags := lower(tags)})"#,
        r#"array:eval("tags[]", asArray="low[]", function={low := lower(tags)})"#,
        r#"array:eval("tags[]", asArray="low[]", function={tags!="old" | low := lower(tags)})"#,
        r#"array:eval("tags[]", asArray="low[]", var=x, function={case {x="old" | low := "new"; *}})"#,
        r#"array:eval("tags[]", asArray="low[]", var=x, function=lower(x, as=low))"#,
        r#"objectArray:eval("items[]", asArray="low[]", var=x, function={case {x.a=2 | low := x.a; *}})"#,
        r#"array:filter("tags[]", function={tags!="old"})"#,
        // A test of another field keeps all the elements, or the array stays as it is.
        r#"array:eval("tags[]", function={team=* | tags := lower(tags)})"#,
        r#"array:eval("tags[]", var=x, function={team="red" | tags := lower(x)})"#,
        r#"array:eval("tags[]", function={t := lower(team) | t="red" | tags := lower(tags)})"#,
        r#"array:eval("tags[]", function={kvParse(@rawstring) | kind="a" | tags := lower(tags)})"#,
        // Without a match, the element keeps its value.
        r#"array:eval("tags[]", function={regex("(?<tags>[a-z]+)", field=tags, strict=false)})"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(!has(&result, "CQL_ARRAY_OUTPUT_REUSE"), "{query}");
    }
    for query in [
        r#"array:eval("tags[]", function={x := lower(tags)})"#,
        r#"array:eval("tags[]", function={drop(tags)})"#,
        r#"array:eval("tags[]", function={rename(tags, as=x)})"#,
        r#"array:eval("tags[]", var=x, function={x := lower(x)})"#,
        r#"array:eval("tags[]", asArray="low[]", function={tags := lower(tags)})"#,
        r#"array:eval("tags[]", asArray="low[]", var=x, function={x := lower(x)})"#,
        r#"objectArray:eval("items[]", asArray="low[]", var=x, function={low.b := x.a})"#,
        r#"objectArray:eval("items[]", asArray="low[]", var=x, function={other := x.a})"#,
    ] {
        let message = message(query, "CQL_ARRAY_NO_OUTPUT");
        assert!(
            message.contains("assigns nothing to it"),
            "{query}: {message}"
        );
        assert_eq!(check(query).outcome, Outcome::NeedsFix, "{query}");
    }
    // The elements that stay go to the start of the same array, before the old ones.
    for query in [
        r#"array:eval("tags[]", function={tags!="old"})"#,
        r#"array:eval("tags[]", function={tags!="old" | tags := lower(tags)})"#,
        r#"array:eval("tags[]", function={in(tags, values=["a", "b"]) | tags := lower(tags)})"#,
        r#"array:eval("tags[]", function={regex("^[a-z]+$", field=tags) | tags := upper(tags)})"#,
        r#"array:eval("tags[]", function=in(tags, values=["a", "b"]))"#,
        r#"array:eval("tags[]", function={test(tags>5) | tags := tags*2})"#,
        r#"array:eval("tags[]", function={size := length(tags) | size>5 | tags := lower(tags)})"#,
        r#"array:eval("tags[]", function={eval(low=lower(tags)) | size := length(low) | size>5 | tags := low})"#,
        r#"array:eval("tags[]", function={kvParse(tags) | kind="a" | tags := name})"#,
        r#"array:eval("tags[]", function={case {tags="a" | n := 1; * | n := 2} | n=1 | tags := "b"})"#,
        r#"array:eval("tags[]", var=x, function={x!="old" | tags := lower(x)})"#,
        r#"array:eval("tags[]", asArray="tags[]", var=x, function={case {x="old" | tags := "new"; *}})"#,
    ] {
        let message = message(query, "CQL_ARRAY_OLD_ELEMENTS");
        assert!(message.contains("array:filter()"), "{query}: {message}");
        assert_eq!(check(query).outcome, Outcome::NeedsFix, "{query}");
    }
    // An extraction is right when every element matches, so these get a warning.
    for query in [
        r#"function={regex("@(?<tags>.+)$", field=tags)}"#,
        r#"function=regex("@(?<tags>.+)$", field=tags)"#,
        "function={tags=/@(?<tags>.+)$/}",
        r#"function={regex("@(?<domain>.+)$", field=tags) | tags := domain}"#,
        "var=x, function={x=/@(?<tags>.+)$/}",
        r#"var=x, function={regex("@(?<tags>.+)$", field=x, strict=false)}"#,
        r#"var=x, function={match("names.csv", field=x, column=id, include=name) | tags := name}"#,
    ] {
        let query = format!(r#"array:eval("tags[]", {query})"#);
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        assert!(
            result.diagnostics.iter().any(
                |d| d.code == "CQL_ARRAY_OUTPUT_REUSE" && d.message.contains("without a match")
            ),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    // The data decides whether an element matches no branch, so these get a warning.
    for (query, warned) in [
        (
            r#"case { tags="a" | tags := "x"; tags="b" | tags := "y" }"#,
            true,
        ),
        (r#"case { tags="a" | tags := "x" }"#, true),
        (r#"case { tags="a" | tags := "x"; * | tags="b" }"#, true),
        (
            r#"case { tags="a" | tags := "x"; * | tags!="b" | tags := "y" }"#,
            true,
        ),
        (
            r#"tags match { "a" => tags := "x"; "b" => tags := "y" }"#,
            true,
        ),
        // An arm that drops the element does not pass it on.
        (
            r#"tags match { "a" => team=red | tags := "x"; * => * }"#,
            true,
        ),
        (
            r#"case { tags="a" | case { tags="a" | tags := "x" } }"#,
            true,
        ),
        // A branch that drops the element does.
        (r#"case { tags="a" | team=red | tags := "x"; * }"#, false),
        (
            r#"case { tags="a" | case { tags="b" | tags := "x" }; * }"#,
            false,
        ),
        (
            r#"case { tags="a" | tags := "x"; * | tags := lower(tags) }"#,
            false,
        ),
        (
            r#"tags match { "a" => tags := "x"; * => tags := lower(tags) }"#,
            false,
        ),
    ] {
        let in_place = check(&format!(r#"array:eval("tags[]", function={{{query}}})"#));
        assert_eq!(in_place.outcome, Outcome::Ready, "{query}");
        assert_eq!(has(&in_place, "CQL_ARRAY_OUTPUT_REUSE"), warned, "{query}");
        // A new array has no old elements.
        let new = check(&format!(
            r#"array:eval("tags[]", asArray="low[]", function={{{query} | low := tags}})"#
        ));
        assert_eq!(new.outcome, Outcome::Ready, "{query}");
        assert!(!has(&new, "CQL_ARRAY_OUTPUT_REUSE"), "{query}");
    }
}

#[test]
fn array_reuse_warns_for_a_previous_output() {
    let transform = r#"array:filter("samples[]", asArray="picked[]", var=x, function=test(x>0))"#;
    for (query, expected) in [
        (transform.to_owned(), false),
        (format!("picked[0]=blue | {transform}"), true),
        (format!("{transform} | {transform}"), true),
        (format!("picked[1]:=optional | {transform}"), true),
        (
            format!(r#"{transform} | array:drop("picked[]") | {transform}"#),
            false,
        ),
        (
            format!(r#"select(["samples[0]", "picked[1]"]) | {transform}"#),
            true,
        ),
        // array:filter() clears the elements of its input.
        (transform.replace("picked[]", "samples[]"), false),
        (
            format!(r#"case {{ kind=a | {transform}; kind=b | {transform} }}"#),
            false,
        ),
    ] {
        let result = check(&query);
        assert_eq!(
            has(&result, "CQL_ARRAY_OUTPUT_REUSE"),
            expected,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn set_field_accepts_computed_targets_and_tracks_a_literal_target() {
    let timestamp =
        check(r#"setField(target="@timestamp", value=1735084800) | @timestamp>=1735084800"#);
    assert_eq!(
        timestamp.outcome,
        Outcome::Ready,
        "{:?}",
        timestamp.diagnostics
    );
    assert!(!has(&timestamp, "CQL_TIMESTAMP_SECONDS"));
    let prefix = r#"select(sample) | name:="score" | setField(target=name, value=sample+1)"#;
    for (query, expected) in [
        (format!("{prefix} | score>4"), Outcome::Ready),
        (
            format!("{prefix} | other_possible_target=*"),
            Outcome::Ready,
        ),
        (
            r#"select(sample) | setField(target="score", value=sample+1) | unrelated>4"#.into(),
            Outcome::NeedsFix,
        ),
        (
            r#"select(sample) | setField(target="score", value=sample+1) | score>4"#.into(),
            Outcome::Ready,
        ),
        (
            r#"select(sample) | setField(target=format("metric_%s", field=sample), value=0) | metric_a=*"#.to_owned(),
            Outcome::Ready,
        ),
    ] {
        let result = check(&query);
        assert_eq!(
            result.outcome, expected,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn self_join_clause_assignments_need_prefilter_to_reach_later_reads() {
    let clauses = "where=[{label:=lower(sample) | label=*}, {mode=warm}]";
    let builtin =
        check("selfJoin(sensor, where=[{@timestamp:=sample}], select=[@timestamp]) | @timestamp=*");
    assert_eq!(builtin.outcome, Outcome::Ready, "{:?}", builtin.diagnostics);
    assert!(!has(&builtin, "CQL_WHERE_CLAUSE_FIELD"));
    for (call, options) in [
        ("selfJoin", ", collect=[label], limit=5"),
        ("selfJoin", ", select=[label], limit=5"),
        ("selfJoinFilter", ""),
    ] {
        for prefilter in ["", ", prefilter=false"] {
            let query = format!("{call}(sensor, {clauses}{options}{prefilter}) | label=*");
            let result = check(&query);
            assert_eq!(
                result.outcome,
                Outcome::NeedsFix,
                "{query}: {:?}",
                result.diagnostics
            );
            assert!(
                has(&result, "CQL_WHERE_CLAUSE_FIELD"),
                "{query}: {:?}",
                result.diagnostics
            );
        }

        for query in [
            format!("{call}(sensor, {clauses}{options}, prefilter=true) | label=*"),
            format!(
                "select([sensor,sample,mode]) | {call}(sensor, {clauses}{options}, prefilter=true) | label=*"
            ),
            format!("label:=lower(sample) | {call}(sensor, {clauses}{options}) | label=*"),
        ] {
            let result = check(&query);
            assert_eq!(
                result.outcome,
                Outcome::Ready,
                "{query}: {:?}",
                result.diagnostics
            );
            assert!(!has(&result, "CQL_WHERE_CLAUSE_FIELD"));
        }
    }
}

#[test]
fn chart_caps_follow_consumers_outside_the_chart_pipeline() {
    use cqlmatic::contracts::Severity::{Info, Warning};
    for (query, severity) in [
        (
            r#"defineTable(name="zones", query={kind=a | bucket(field=sensor, span=1h)}, include=[sensor]) | kind=b | !match(file="zones", field=sensor) | groupBy(sensor)"#,
            Warning,
        ),
        (
            r#"kind=b | join({kind=a | timeChart(series=sensor, span=1h)}, field=sensor)"#,
            Warning,
        ),
        (
            "groupBy(site, function=bucket(field=sensor, span=1h)) | sensor=lab",
            Warning,
        ),
        (
            "groupBy(site, function={bucket(field=sensor, span=1h)}) | sensor=lab",
            Warning,
        ),
        (
            "timeChart(series=sensor, span=1h) | sort(_count, order=asc, limit=5)",
            Warning,
        ),
        (
            "timeChart(series=sensor, span=1h) | table([sensor, _count], sortby=_count, limit=5)",
            Warning,
        ),
        (
            "timeChart(series=sensor, span=1h) | sort(_count, order=asc)",
            Info,
        ),
        (
            "timeChart(series=sensor, span=1h) | case { _count>5 | marker:=1; * }",
            Info,
        ),
        (
            "timeChart(series=sensor, span=1h) | case { _count>5 | marker:=1; _count<2 | marker:=2 }",
            Warning,
        ),
        (
            r#"timeChart(series=sensor, span=1h) | match(file="zones.csv", field=sensor, nrows=3, strict=false)"#,
            Warning,
        ),
    ] {
        let result = check(query);
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_TIME_BUCKET_SERIES_LIMIT");
        assert_eq!(
            diagnostic.map(|d| &d.severity),
            Some(&severity),
            "{query}: {:?}",
            result.diagnostics
        );
        let expected = if severity == Warning {
            Outcome::NeedsFix
        } else {
            Outcome::Ready
        };
        assert_eq!(
            result.outcome, expected,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn different_series_fields_each_contribute_to_the_cap_bound() {
    for (total, warns) in [(5, false), (10, true)] {
        let branches = (0..total)
            .map(|i| format!(r#"kind={i} | sensor:="line-{i}" | site:="site-{}""#, i % 2))
            .collect::<Vec<_>>()
            .join("; ");
        let result = check(&format!(
            "case {{ {branches} }} | bucket(field=[sensor,site], span=1h) | _count>4"
        ));
        assert_eq!(
            has(&result, "CQL_TIME_BUCKET_SERIES_LIMIT"),
            warns,
            "{:?}",
            result.diagnostics
        );
    }
}

#[test]
fn fixed_chart_span_notes_and_known_window_mismatches() {
    use cqlmatic::contracts::Severity::{Info, Warning};
    let plain = check("timeChart(span=1m)");
    let note = plain
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_TIME_BUCKET_LIMIT")
        .unwrap();
    assert_eq!(note.severity, Info);
    assert!(note.message.contains("1 minute to 25 hours"), "{note:?}");

    for (query, outcome, code, recommendation) in [
        (
            "setTimeInterval(start=25h) | timeChart(span=1m) | count()",
            Outcome::Ready,
            "CQL_TIME_BUCKET_LIMIT",
            None,
        ),
        (
            "setTimeInterval(start=3d) | timeChart(span=1m)",
            Outcome::Ready,
            "CQL_TIME_BUCKET_LIMIT",
            Some("3m"),
        ),
        (
            "setTimeInterval(start=3d) | timeChart(span=1m) | count()",
            Outcome::NeedsFix,
            "CQL_TIME_BUCKET_SPAN_CHANGED",
            Some("3m"),
        ),
        (
            "setTimeInterval(start=2h,end=90m) | bucket(span=1h) | _count>1",
            Outcome::NeedsFix,
            "CQL_TIME_BUCKET_SPAN_CHANGED",
            Some("2s"),
        ),
        (
            "setTimeInterval(start=0,end=3600000) | bucket(span=1d)",
            Outcome::Ready,
            "CQL_TIME_BUCKET_LIMIT",
            Some("3s"),
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, outcome, "{query}: {:?}", result.diagnostics);
        let note = result
            .diagnostics
            .iter()
            .find(|d| d.code == code)
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics));
        if let Some(span) = recommendation {
            assert_eq!(note.severity, Warning, "{note:?}");
            assert!(note.message.contains(&format!("span={span}")), "{note:?}");
            if query.contains("span=1m") {
                assert!(
                    note.message.contains("groupBy([minute], limit=max)"),
                    "{note:?}"
                );
            }
        } else {
            assert_eq!(note.severity, Info, "{note:?}");
        }
    }
}

#[test]
fn fixed_chart_spans_override_the_bucket_count() {
    use cqlmatic::contracts::Severity::{Info, Warning};
    for (query, outcome, code, severity, notes) in [
        (
            "setTimeInterval(start=1d) | timeChart(span=10m, buckets=24) | count()",
            Outcome::Ready,
            "CQL_TIME_BUCKET_LIMIT",
            Info,
            &["buckets has no effect", "10 minutes to 250 hours"][..],
        ),
        (
            "setTimeInterval(start=3d) | bucket(span=1m, buckets=1500) | _count>2",
            Outcome::NeedsFix,
            "CQL_TIME_BUCKET_SPAN_CHANGED",
            Warning,
            &["buckets has no effect", "Use span=3m"],
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, outcome, "{query}: {:?}", result.diagnostics);
        let note = result
            .diagnostics
            .iter()
            .find(|d| d.code == code)
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics));
        assert_eq!(note.severity, severity, "{query}: {note:?}");
        for text in notes {
            assert!(note.message.contains(text), "{query}: {note:?}");
        }
    }
    for query in ["bucket(buckets=24)", "bucket(buckets=24, span=auto)"] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("buckets has no effect")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn minimum_chart_spans_change_a_smaller_requested_width() {
    use cqlmatic::contracts::Severity::{Info, Warning};
    for (query, outcome, code, severity, notes) in [
        (
            "setTimeInterval(start=1d) | timeChart(span=10m, minSpan=2h)",
            Outcome::Ready,
            "CQL_TIME_BUCKET_LIMIT",
            Warning,
            &["minSpan=2h", "raises span=10m to 2h"][..],
        ),
        (
            "bucket(span=10m, buckets=24, minSpan=2h) | count()",
            Outcome::NeedsFix,
            "CQL_TIME_BUCKET_SPAN_CHANGED",
            Warning,
            &["buckets has no effect", "minSpan=2h", "raises span=10m"],
        ),
        (
            "setTimeInterval(start=40d) | timeChart(span=10m, minSpan=12h) | count()",
            Outcome::NeedsFix,
            "CQL_TIME_BUCKET_SPAN_CHANGED",
            Warning,
            &[
                "minSpan=12h",
                "raises span=10m to 12h",
                "Use span=12h to request that width explicitly",
            ],
        ),
        (
            "setTimeInterval(start=180d) | bucket(span=1m, minSpan=2h) | count()",
            Outcome::NeedsFix,
            "CQL_TIME_BUCKET_SPAN_CHANGED",
            Warning,
            &["minSpan=2h", "180 days", "Use span=3h"],
        ),
        (
            "setTimeInterval(start=20m) | timeChart(span=2h, minSpan=1h)",
            Outcome::Ready,
            "CQL_TIME_BUCKET_LIMIT",
            Warning,
            &["Use span=1s", "lower minSpan"],
        ),
        (
            "bucket(span=2h, minSpan=2h) | count()",
            Outcome::Ready,
            "CQL_TIME_BUCKET_LIMIT",
            Info,
            &["2 hours to 125 days"],
        ),
        (
            "timeChart(span=2h, minSpan=1h) | count()",
            Outcome::Ready,
            "CQL_TIME_BUCKET_LIMIT",
            Info,
            &["2 hours to 125 days"],
        ),
        (
            "timeChart(minSpan=2h, buckets=1000) | count()",
            Outcome::Ready,
            "CQL_TIME_BUCKET_LIMIT",
            Info,
            &["depend on the query window"],
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, outcome, "{query}: {:?}", result.diagnostics);
        let note = result
            .diagnostics
            .iter()
            .find(|d| d.code == code)
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics));
        assert_eq!(note.severity, severity, "{query}: {note:?}");
        for text in notes {
            assert!(note.message.contains(text), "{query}: {note:?}");
        }
        if severity == Info {
            assert!(!note.message.contains("minSpan"), "{query}: {note:?}");
        }
    }
}

#[test]
fn self_join_advice_preserves_conditions_and_explains_removed_rows() {
    let result = check(
        "selfJoinFilter(sensor, where=[{kind=urgent | flag:=1}, {kind=normal}]) | count(flag)",
    );
    let diagnostic = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_WHERE_CLAUSE_FIELD")
        .unwrap();
    assert!(
        diagnostic.message.contains("same condition"),
        "{diagnostic:?}"
    );
    assert!(
        diagnostic.message.contains("removes events"),
        "{diagnostic:?}"
    );
}

#[test]
fn a_missing_field_names_the_fields_that_are_there() {
    let message = |query: &str| {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}");
        result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_DROPPED_FIELD")
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics))
            .message
            .clone()
    };
    for (query, says) in [
        (
            "groupBy(site, limit=max) | count > 5",
            "Available fields are _count, site. Write _count.",
        ),
        (
            "groupBy(site, limit=max) | sort(count, limit=5)",
            "Available fields are _count, site. Write _count.",
        ),
        (
            "groupBy(site, function=avg(size), limit=max) | Avg > 5",
            "Available fields are _avg, site. Write _avg.",
        ),
        (
            "groupBy(site, function=count(as=count), limit=max) | _count > 5",
            "Available fields are count, site. Write count.",
        ),
        (
            "groupBy(site, function=max(size, as=First), limit=max) | first > 5",
            "Available fields are First, site. Write First.",
        ),
        (
            "percentile(latency, percentiles=[95], as=slow) | slow > 100",
            "Available fields are slow_95. Write slow_95.",
        ),
        (
            "percentile(latency, percentiles=[50, 95]) | p95 > 100",
            "Available fields are _50, _95. Write _95.",
        ),
        (
            "bucket(span=1h, function=count()) | sort(@timestamp, limit=max)",
            "Available fields are _bucket, _count. Write _bucket.",
        ),
        (
            "groupBy(site, function=count(as=n), limit=max) | _count > 5",
            "Available fields are n, site. count(as=n) writes its result to n, so write n.",
        ),
        (
            "groupBy(site, limit=max) | user=ann",
            "Available fields are _count, site. Put the filter on user before groupBy(). To keep user in the result, write function=[count(), collect(user)] in groupBy(). A further key changes the groups.",
        ),
        (
            r#"groupBy(site, limit=max) | "user name"=ann"#,
            r#"write function=[count(), collect("user name")] in groupBy()"#,
        ),
        (
            "groupBy(site, limit=max) | @timestamp > 5",
            "write function=[count(), max(@timestamp, as=last_time)] in groupBy() and read last_time",
        ),
    ] {
        let message = message(query);
        assert!(message.contains(says), "{query}: {message}");
    }
    // Two outputs could be meant, or a name only looks like a percentile.
    for query in [
        "percentile(latency, percentiles=[50, 95], as=slow) | slow > 100",
        "groupBy(site, function={status=50 | count(as=status_50)}, limit=max) | status > 5",
    ] {
        let message = message(query);
        assert!(!message.contains(" Write "), "{query}: {message}");
    }
    // A long list of fields is left out.
    let message = message("select([a, b, c, d, e, f, g, h, i]) | user=ann");
    assert!(!message.contains("Available"), "{message}");
}
