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

fn repair(query: &str, wrong: &str, replacement: &str) {
    let result = check(query);
    assert!(
        matches!(result.outcome, Outcome::Invalid | Outcome::Unsupported),
        "{query}: {result:?}"
    );
    let error = result.diagnostics.first().unwrap();
    assert_eq!(error.severity, Severity::Error, "{query}: {error:?}");
    let at = error
        .message
        .find(replacement)
        .unwrap_or_else(|| panic!("{query}: {}", error.message));
    let extracted = &error.message[at..at + replacement.len()];
    assert!(query.contains(wrong), "{query}");
    let repaired = query.replacen(wrong, extracted, 1);
    assert_eq!(check(&repaired).outcome, Outcome::Ready, "{repaired}");
}

#[test]
fn conditional_aggregate_advice() {
    for (call, replacement) in [
        (
            "count(result=7, as=misses)",
            "{result=7 | count(as=misses)}",
        ),
        ("sum(cost>4, as=total)", "{cost>4 | count(as=total)}"),
        ("countIf(result=7)", "{result=7 | count()}"),
        ("countIf()", "{depth>5 | count()}"),
    ] {
        let query = format!("groupBy(route, function=[count(as=all), {call}])");
        repair(&query, call, replacement);
    }
}

#[test]
fn an_output_name_moves_into_its_aggregate() {
    for (query, replacement) in [
        ("stats(n=count())", "stats(count(as=n))"),
        (
            "stats(n=count(), s=sum(depth))",
            "stats([count(as=n), sum(depth, as=s)])",
        ),
        (
            "groupBy(dock, n=count())",
            "groupBy(dock, function=count(as=n))",
        ),
        (
            "groupBy(by=[dock, tide], n=count(), s=sum(depth))",
            "groupBy(field=[dock, tide], function=[count(as=n), sum(depth, as=s)])",
        ),
        (
            "groupBy(dock, total:=count())",
            "groupBy(dock, function=count(as=total))",
        ),
        (
            "groupBy([dock, tide], total:=sum(depth), limit=max)",
            "groupBy([dock, tide], function=sum(depth, as=total), limit=max)",
        ),
        (
            "bucket(span=1h, n=count())",
            "bucket(span=1h, function=count(as=n))",
        ),
    ] {
        repair(query, query, replacement);
        let named = check(query);
        let errors = named.diagnostics.iter();
        assert_eq!(
            errors.filter(|d| d.severity == Severity::Error).count(),
            1,
            "{query}: {named:?}"
        );
    }
    for (query, form) in [
        (
            "groupBy(dock, function=count(), n=sum(depth))",
            "a form such as groupBy(user, function=count(as=n))",
        ),
        (
            "groupBy(dock, k:=lower(tide))",
            "k := lower(tide) as a step",
        ),
    ] {
        let message = &check(query).diagnostics[0].message;
        assert!(message.contains(form), "{query}: {message}");
    }
}

#[test]
fn joined_text_in_an_argument_becomes_a_format_call() {
    for (query, replacement) in [
        (
            r#"groupBy(dock + "@" + tide)"#,
            r#"calculated_value := format("%s@%s", field=[dock, tide]) | groupBy(calculated_value)"#,
        ),
        (
            r#"label := lower(dock + " 100% " + tide)"#,
            r#"calculated_value := format("%s 100%% %s", field=[dock, tide]) | label := lower(calculated_value)"#,
        ),
        (
            "groupBy(depth + draft)",
            "calculated_value := depth + draft | groupBy(calculated_value)",
        ),
    ] {
        repair(query, query, replacement);
    }
    let result = check(r#"groupBy(dock + "@" + (depth * 2))"#);
    assert!(
        !result.diagnostics[0].message.contains("calculated_value"),
        "{result:?}"
    );
}

#[test]
fn a_size_becomes_a_plain_number() {
    for (query, replacement) in [
        ("cargo > 10MB", "cargo>10000000"),
        ("cargo >= 1.5GB", "cargo>=1500000000"),
        ("cargo < 2KiB", "cargo<2048"),
    ] {
        repair(query, query, replacement);
    }
    for (query, form) in [
        ("cargo > 5kbps", "test(cargo > 5kbps)"),
        ("delay > 5m", "test(delay > 300000)"),
        ("depth > draft", "test(depth > draft)"),
    ] {
        let message = &check(query).diagnostics[0].message;
        assert!(message.contains(form), "{query}: {message}");
    }
}

#[test]
fn a_comma_between_two_values_of_one_field_becomes_or() {
    for (query, replacement) in [
        ("dock=east, dock=west", "dock=east or dock=west"),
        ("dock=east, tide=low", "dock=east tide=low"),
        ("dock!=east, dock!=west", "dock!=east dock!=west"),
    ] {
        repair(query, query, replacement);
    }
}

#[test]
fn parts_of_a_text_come_from_format_or_from_positions_after_its_start() {
    for (wrong, replacement) in [
        ("left(route, 5)", r#"format("%.5s", field=route)"#),
        ("substr(route, 1, 5)", r#"format("%.5s", field=route)"#),
        ("substring(route, 0, 5)", r#"format("%.5s", field=route)"#),
        (
            "right(route, 3)",
            "text:substring(route, begin=text:length(route) - 3)",
        ),
        (
            "substr(route, -3)",
            "text:substring(route, begin=text:length(route) - 3)",
        ),
        (
            "substr(route, 3, 4)",
            "text:substring(route, begin=2, end=6)",
        ),
        ("mid(route, 3)", "text:substring(route, begin=2)"),
    ] {
        repair(&format!("part := {wrong}"), wrong, replacement);
        repair(wrong, wrong, replacement);
    }
    for (wrong, replacement) in [
        ("left(route, 2)", "text:substring(route, end=2)"),
        (
            "left(lower(route), 2)",
            "text:substring(lower(route), end=2)",
        ),
        (
            "right(route, 4)",
            "text:substring(route, begin=text:length(route) - 4)",
        ),
    ] {
        repair(&format!(r#"test({wrong} == "ab")"#), wrong, replacement);
    }
    for query in ["part := right(route, 3)", "part := substr(route, -3)"] {
        let message = &check(query).diagnostics[0].message;
        assert!(
            message.contains("gives no result for a text with fewer characters"),
            "{message}"
        );
    }
    for query in ["part := left(route, 0)", "part := right(route, 0)"] {
        let message = &check(query).diagnostics[0].message;
        assert!(
            message.contains("text:substring(a, begin=2, end=5)"),
            "{message}"
        );
    }
}

#[test]
fn a_date_pattern_names_the_time_zone_of_the_text() {
    for (wrong, replacement) in [
        (
            r#"strptime(due, "%Y-%m-%d")"#,
            r#"parseTimestamp("yyyy-MM-dd", field=due, timezone="UTC")"#,
        ),
        (
            r#"to_datetime(due, "yyyy-MM-dd HH:mm:ss")"#,
            r#"parseTimestamp("yyyy-MM-dd HH:mm:ss", field=due, timezone="UTC")"#,
        ),
    ] {
        repair(&format!("day := {wrong}"), wrong, replacement);
    }
}

#[test]
fn decimals_of_a_calculation_need_a_step_of_their_own() {
    let message = &check("share := round(part / whole, 2)").diagnostics[0].message;
    let form = r#"x := a / b | x := format("%.2f", field=x)"#;
    assert!(message.contains(form), "{message}");
    assert_eq!(check(form).outcome, Outcome::Ready);
}

#[test]
fn a_comment_behind_a_mistake_changes_no_message() {
    let messages = |query: &str| -> Vec<String> {
        let diagnostics = check(query).diagnostics;
        diagnostics.into_iter().map(|d| d.message).collect()
    };
    for query in [
        "fillnull value=0",
        "rex field=dock \"(?<tide>[0-9]+)\"",
        "stats count() by dock",
        "!label := 1",
        "berth-name=east",
        "(cidr(dock, subnet=\"10.0.0.0/8\") OR tide=1)",
        "dock=east, dock=west",
        "cargo > 10MB",
        "groupBy(dock, n=count())",
    ] {
        let plain = messages(&format!("kind=a\n| {query}\n| count()"));
        for comment in ["// for // the report  ", "/* for the report */"] {
            let commented = format!("kind=a {comment}\n| {query} {comment}\n| count() {comment}");
            assert_eq!(messages(&commented), plain, "{commented}");
        }
    }
}

#[test]
fn quoted_regex_flag_advice() {
    for (text, replacement) in [
        (r#""night ferry"/i"#, "/night ferry/i"),
        (r#"detail="boat/ship"/i"#, r#"/boat\/ship/i"#),
    ] {
        let query = format!("#type=harbor | {text} | count()");
        let wrong = text.split_once('=').map_or(text, |(_, value)| value);
        repair(&query, wrong, replacement);
    }
}

#[test]
fn foreign_calls_show_the_cql_counterpart() {
    for (wrong, correct) in [
        ("floor(depth)", "math:floor(depth)"),
        ("sqrt(depth)", "math:sqrt(depth)"),
        ("pow(depth, 3)", "math:pow(depth, exponent=3)"),
        ("md5(route)", "crypto:md5(route)"),
        ("sha256(route)", "crypto:sha256(route)"),
        ("trim(route)", "text:trim(route)"),
        ("hour(@timestamp)", "time:hour(@timestamp)"),
        ("dayOfWeek(@timestamp)", "time:dayOfWeek(@timestamp)"),
    ] {
        repair(&format!("measure := {wrong}"), wrong, correct);
    }
    for (wrong, correct) in [
        ("median(depth)", "percentile(depth, percentiles=[50])"),
        ("countDistinct(depth)", "count(depth, distinct=true)"),
        ("distinctCount(depth)", "count(depth, distinct=true)"),
        ("values(depth)", "collect(depth)"),
        ("list(depth)", "collect(depth)"),
        ("mean(depth)", "avg(depth)"),
    ] {
        repair(&format!("groupBy(route, function={wrong})"), wrong, correct);
    }
    for (wrong, correct) in [
        (
            "variance(depth)",
            "stdDev(depth, as=depth_variance) | depth_variance := depth_variance * depth_variance",
        ),
        (r#"contains(route, "port")"#, r#"route="*port*""#),
        (r#"startsWith(route, "north")"#, r#"route="north*""#),
        (
            "dedup(route)",
            "groupBy(route, function=tail(1), limit=max)",
        ),
        (
            r#"array:map("routes[]", var=v, asArray="stops[]", function={stops := upper(v)})"#,
            r#"array:eval("routes[]", var=v, asArray="stops[]", function={stops := upper(v)})"#,
        ),
        (
            r#"array:reduce("routes[]", var=v, function=count(v))"#,
            r#"array:reduceAll("routes[]", var=v, function=count(v))"#,
        ),
    ] {
        repair(wrong, wrong, correct);
    }
    repair(
        r#"label := concatWs("/", route, dock)"#,
        r#"concatWs("/", route, dock)"#,
        r#"format("%s/%s", field=[route, dock])"#,
    );
    repair(
        "label := coalesceEmpty(route, dock)",
        "coalesceEmpty(route, dock)",
        "coalesce([route, dock], ignoreEmpty=true)",
    );
    repair(
        "score := iif(depth > 2, 7, 1)",
        "iif(depth > 2, 7, 1)",
        "if(depth > 2, then=7, else=1)",
    );
    let pow = check("measure := pow(depth, 3)");
    assert_eq!(
        pow.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count(),
        1
    );
}

#[test]
fn named_argument_advice_replaces_only_the_wrong_argument() {
    for (query, wrong, replacement) in [
        (
            "defineTable(name=stops, query={#type=dock}, include=[route]) | match(file=stops, field=route, col=route)",
            "col=",
            "column=",
        ),
        (
            r#"array:eval("routes[]", as="ports[]", var=v, function={ports := upper(v)})"#,
            "as=",
            "asArray=",
        ),
        (
            "#type=harbor | join({#type=dock}, on=route)",
            "on=",
            "field=",
        ),
        (
            "#type=harbor | join({#type=dock}, field=route, type=left)",
            "type=left",
            "mode=left",
        ),
    ] {
        repair(query, wrong, replacement);
    }
    let unknown = check("head(limt=2)");
    assert!(
        unknown.diagnostics[0]
            .message
            .contains("this release's reference")
    );
    let join = check("join({#type=dock}, on=route)");
    assert_eq!(
        join.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count(),
        1
    );
    let array =
        check(r#"array:eval("routes[]", as="ports[]", var=v, function={ports := upper(v)})"#);
    assert!(
        !array
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_ARRAY_NO_OUTPUT")
    );
}

#[test]
fn combined_function_filters_show_a_pipeline_or_case() {
    for (wrong, correct) in [
        (
            r#"(cidr(address, subnet="192.0.2.0/24") OR reading=5)"#,
            r#"case { cidr(address, subnet="192.0.2.0/24"); reading = "5" }"#,
        ),
        (
            r#"reading<3 or in(route, values=["east"])"#,
            r#"case { reading < "3"; in(route, values=["east"]) }"#,
        ),
        (
            r#"reading>2 and in(route, values=["east"])"#,
            r#"reading > "2" | in(route, values=["east"])"#,
        ),
        ("reading=4 split(route)", r#"reading = "4" | split(route)"#),
    ] {
        repair(wrong, wrong, correct);
    }
    let result = check("reading=4 split(route)");
    assert_eq!(
        result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count(),
        1
    );
}

#[test]
fn correlation_advice_displays_shared_fields_without_the_missing_link_followup() {
    for (wrong, replacement) in [
        ("field=dock", "globalConstraints=[dock]"),
        ("field=[dock, route]", "globalConstraints=[dock, route]"),
    ] {
        let query = format!(
            "correlate(approach: {{#type=arrival}}, depart: {{#type=departure}}, {wrong}, within=5m)"
        );
        repair(&query, wrong, replacement);
        assert!(
            !check(&query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_CORRELATION_UNLINKED")
        );
    }
}

#[test]
fn sequence_list_refuses_two_multirow_results_and_suggests_one_pipeline() {
    let pair = "[sort(@timestamp), neighbor(reading, prefix=prior)]";
    let replacement = "{sort(@timestamp, order=asc, limit=max) | neighbor(reading, prefix=prior)}";
    for before in ["", "sort(@timestamp, limit=max) | "] {
        let query = format!("{before}groupBy(route, function={pair})");
        repair(&query, pair, replacement);
    }
    for step in [
        "neighbor(reading)",
        "accumulate(sum(reading))",
        "slidingWindow(sum(reading), events=2)",
        "slidingTimeWindow(sum(reading), span=2m)",
        "partition(count(as=partition_rows), condition=test(reading>2))",
    ] {
        for multi in ["head(2)", "{sort(reading) | head(2)}"] {
            for (a, b) in [(step, multi), (multi, step)] {
                let query = format!("sort(@timestamp, limit=max) | stats([{a}, {b}])");
                assert_eq!(check(&query).outcome, Outcome::Invalid, "{query}");
            }
        }
        for single in [
            "count(as=total)",
            "head(1)",
            "{reading>2 | count(as=selected)}",
        ] {
            let query = format!("sort(@timestamp, limit=max) | stats([{step}, {single}])");
            assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
        }
    }
}

#[test]
fn sequence_order_advice_uses_the_users_call_and_neighbor_output_prefix() {
    let order = "sort(@timestamp, order=asc, limit=max)";
    for seq in [
        "neighbor(reading, prefix=prior)",
        "accumulate(sum(reading))",
        "slidingTimeWindow(count(as=observations), span=2m)",
    ] {
        repair(seq, seq, &format!("{order} | {seq}"));
        let query = format!("groupBy(route, function={seq})");
        repair(&query, seq, &format!("{{{order} | {seq}}}"));
    }
    let wrong = "neighbor(field=reading, as=prior, direction=previous)";
    repair(
        wrong,
        wrong,
        &format!("{order} | neighbor(reading, prefix=prior, direction=preceding)"),
    );
    let result = check(wrong);
    let errors: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].message.contains("prior.reading"));
}

#[test]
fn types_are_explained_in_words() {
    repair(
        "lower([route, dock])",
        "lower([route, dock])",
        "lower(route, as=route_lower) | lower(dock, as=dock_lower)",
    );
    let result = check("max(7)");
    assert!(
        result.diagnostics[0]
            .message
            .contains("names a field that holds the value"),
        "{result:?}"
    );
    for query in [
        "groupBy(bucket(2h), function=count())",
        "groupBy([bin(@timestamp, 2h)])",
    ] {
        repair(query, query, "bucket(span=2h, function=count())");
    }
}

#[test]
fn array_name_advice_uses_the_output_prefix() {
    repair(
        r#"splitString(route, by=",", as=stops) | array:length(stops)"#,
        "array:length(stops)",
        r#"array:length("stops[]")"#,
    );
}

#[test]
fn mistaken_if_condition_gets_one_comparison_repair() {
    let query = "score := if(checkpoint=7, then=2, else=1)";
    repair(
        query,
        "if(checkpoint=7, then=2, else=1)",
        "if(checkpoint == 7, then=2, else=1)",
    );
    let result = check(query);
    let errors: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(!errors[0].message.contains("Known arguments"));
}

#[test]
fn existing_membership_repairs_still_work() {
    repair(
        r#"route in ["east","west"]"#,
        r#"route in ["east","west"]"#,
        r#"in(route, values=["east", "west"])"#,
    );
    repair(
        r#"not in(route, ["east"])"#,
        r#"in(route, ["east"])"#,
        r#"in(route, values=["east"])"#,
    );
}

#[test]
fn calculated_inputs_are_assigned_before_calling_functions_that_read_fields() {
    for (query, correct) in [
        (
            "speed := math:abs(finish - start)",
            "calculated_value := finish - start | speed := math:abs(calculated_value)",
        ),
        (
            "round(distance / duration_ms)",
            "calculated_value := distance / duration_ms | round(calculated_value)",
        ),
        (
            "length(concat([route, dock]))",
            "calculated_value := concat([route, dock]) | length(calculated_value)",
        ),
    ] {
        repair(query, query, correct);
    }
}

#[test]
fn foreign_call_argument_layouts_get_working_examples() {
    for (query, correct) in [
        (
            r#"indexOf(route, "a")"#,
            r#"text:positionOf(route, character="a", as=at)"#,
        ),
        (
            r#"array:join("routes[]", separator="/")"#,
            r#"concatArray("routes", separator="/", as=joined)"#,
        ),
        (
            r#"join(routes, "/")"#,
            r#"concatArray("routes", separator="/", as=joined)"#,
        ),
        (
            r#"levenshtein(route, "dock")"#,
            r#"text:editDistance(target=route, reference="dock", maxDistance=3, allowTranspositions=false, as=d)"#,
        ),
        (
            "geoDistance(north_lat, east_lon, south_lat, west_lon)",
            "geography:distance(lat1=north_lat, lon1=east_lon, lat2=south_lat, lon2=west_lon, as=metres)",
        ),
        ("entropy(route)", "shannonEntropy(route, as=e)"),
        (
            "max(depth, height)",
            "if(depth > height, then=depth, else=height)",
        ),
        (
            "least(depth, height)",
            "if(depth < height, then=depth, else=height)",
        ),
        (
            "antiJoin(query={#type=dock}, field=route)",
            "!join({#type=dock}, field=route)",
        ),
    ] {
        repair(query, query, correct);
    }
}

#[test]
fn arguments_from_other_languages_get_a_complete_form() {
    for (query, correct) in [
        (
            r#"concat([route, dock], separator="-")"#,
            r#"format("%s-%s", field=[route, dock])"#,
        ),
        (
            "partition(by=route, sortby=event_time, order=asc, function=count())",
            "groupBy(route, function={sort(event_time, order=asc, limit=max) | count()})",
        ),
        (
            "accumulate(sum(depth), groupBy=route)",
            "groupBy(route, function={sort(@timestamp, order=asc, limit=max) | accumulate(sum(depth))})",
        ),
        (
            "transpose(header=route, function=sum(depth))",
            "groupBy(route, function=sum(depth)) | transpose(header=route)",
        ),
    ] {
        repair(query, query, correct);
    }
    repair(
        "groupBy([route, dock]) | sankey(source=route, target=dock, weight=_count)",
        "weight=_count",
        "weight=sum(_count)",
    );
    repair("bucket(span=2h, limit=max)", "limit=max", "limit=500");
    for query in [
        "bucket(span=2h, field=route, limit=1000)",
        "timeChart(span=2h, series=route, limit=1000)",
    ] {
        repair(query, "limit=1000", "limit=500");
        let error = check(query)
            .diagnostics
            .into_iter()
            .find(|d| d.severity == Severity::Error)
            .unwrap();
        assert!(error.message.contains("limit counts series"));
        assert!(error.message.contains("time bucket width"));
    }
    repair(r#"regex("ferry.dock", flags=s)"#, "flags=s", "flags=d");
}

#[test]
fn conditional_aggregates_count_matches_and_keep_the_output_name() {
    for (wrong, valid) in [
        (
            "sum(status>=500, as=errors)",
            "{status>=500 | count(as=errors)}",
        ),
        (
            "count(started>ended, as=n)",
            "{test((started > ended)) | count(as=n)}",
        ),
        ("count(5 < status)", "{status>5 | count()}"),
    ] {
        repair(&format!("groupBy(dock, function={wrong})"), wrong, valid);
    }
    repair(
        "n := count(status=500)",
        "n := count(status=500)",
        "status=500 | n := count()",
    );
    for query in ["avg(status>=500)", "max(started>ended)"] {
        assert!(
            !check(query).diagnostics[0]
                .message
                .contains("calculated_value"),
            "{query}"
        );
    }
}

#[test]
fn known_counterparts_keep_output_names_and_the_rest_of_the_result() {
    for (wrong, valid) in [
        ("dedup(dock)", "groupBy(dock, function=tail(1), limit=max)"),
        (
            "median(depth, as=middle)",
            "percentile(depth, percentiles=[50], as=middle)",
        ),
        (
            "values(dock, as=ports)",
            "collect(dock) | rename(field=dock, as=ports)",
        ),
        ("mean(depth, as=average)", "avg(depth, as=average)"),
        (
            "countDistinct(dock, as=total)",
            "count(dock, distinct=true, as=total)",
        ),
        (
            "indexOf(dock, \"m\", as=position)",
            "text:positionOf(dock, character=\"m\", as=position)",
        ),
        (
            "contains(\"ports[]\", \"dock\")",
            "array:contains(\"ports[]\", value=\"dock\")",
        ),
    ] {
        repair(wrong, wrong, valid);
    }
    for (wrong, valid) in [
        ("array:length(ports)", "array:length(\"ports[]\")"),
        (
            "concat([dock, pier], separator=\"-\")",
            "format(\"%s-%s\", field=[dock, pier])",
        ),
        (
            "indexOf(dock, \"m\")",
            "text:positionOf(dock, character=\"m\")",
        ),
        (
            "max(depth, height)",
            "if(depth > height, then=depth, else=height)",
        ),
        (
            "array:join(\"ports[]\", separator=\",\")",
            "concatArray(\"ports\", separator=\",\")",
        ),
        (
            "join(\"ports[]\", \",\")",
            "concatArray(\"ports\", separator=\",\")",
        ),
        ("entropy(dock)", "shannonEntropy(dock)"),
    ] {
        repair(&format!("result := {wrong}"), wrong, valid);
    }
    for (wrong, valid) in [
        (
            "variance(depth, as=spread)",
            "{stdDev(depth, as=spread) | spread := spread * spread}",
        ),
        (
            "variance(height)",
            "{stdDev(height, as=height_variance) | height_variance := height_variance * height_variance}",
        ),
    ] {
        repair(&format!("stats([{wrong}, count()])"), wrong, valid);
    }
    repair(
        "spread := variance(depth)",
        "spread := variance(depth)",
        "stdDev(depth, as=spread) | spread := spread * spread",
    );
    let twice = "stats([{stdDev(depth, as=lower_spread) | lower_spread := lower_spread * lower_spread}, {stdDev(depth, as=upper_spread) | upper_spread := upper_spread * upper_spread}])";
    let result = check(twice);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_ALIAS_COLLISION")
    );
    let weighted = "eventstats(sum(depth, as=total), by=dock)";
    repair(
        weighted,
        weighted,
        "groupBy(dock, function=[sum(depth, as=total), sort(depth, limit=max)], limit=max)",
    );
    let overall = "eventstats(function=sum(depth))";
    repair(
        overall,
        overall,
        "[sum(depth, as=total), sort(depth, limit=max)]",
    );
    for (query, form) in [
        ("eventstats(count())", "[sum(value"),
        ("eventstats(count(), by=dock)", "groupBy(key"),
    ] {
        let message = &check(query).diagnostics[0].message;
        assert!(
            message.contains(&format!("Write a form such as {form}")),
            "{message}"
        );
        assert_eq!(
            message.contains("none of the group fields are left out"),
            query.contains("by="),
            "{message}"
        );
    }
}

#[test]
fn argument_repairs_preserve_other_faults_and_values() {
    for (query, wrong, valid) in [
        (
            "join({#type=pier}, on=dock, type=left)",
            "on=dock, type=left",
            "field=dock, mode=left",
        ),
        (
            r#"in(dock, values=["east"], case=false)"#,
            "case=false",
            "ignoreCase=true",
        ),
        (
            "if(depth=1, 2, 3)",
            "if(depth=1, 2, 3)",
            "if(depth == 1, then=2, else=3)",
        ),
        (
            r#"if(path="*.txt", then=2, else=3)"#,
            r#"if(path="*.txt", then=2, else=3)"#,
            r#"case { wildcard(field=path, pattern="*.txt") | _if := 2; * | _if := 3 }"#,
        ),
        (
            r#"score := if(path="*.txt", then=2, else=3)"#,
            r#"score := if(path="*.txt", then=2, else=3)"#,
            r#"case { wildcard(field=path, pattern="*.txt") | score := 2; * | score := 3 }"#,
        ),
    ] {
        repair(query, wrong, valid);
    }
    for (query, forbidden) in [
        ("parseCsv(limit=5)", "delimiter=5"),
        ("series([dock], limit=5)", "memlimit=5"),
    ] {
        assert!(
            !check(query).diagnostics[0].message.contains(forbidden),
            "{query}"
        );
    }
    for query in ["if(depth=1, then=2)", "if(depth=1, tide=2, then=2, else=3)"] {
        let result = check(query);
        assert!(
            result.diagnostics[0]
                .message
                .contains("write == instead of ="),
            "{result:?}"
        );
        assert!(
            result.diagnostics[0].message.contains("example"),
            "{result:?}"
        );
    }
}

#[test]
fn repairs_keep_order_and_stage_boundaries() {
    let expression = r#"#type=pier (cidr(address, subnet="192.0.2.0/24") OR code=7)"#;
    repair(
        &format!("{expression} | groupBy(dock)"),
        expression,
        r#"#type = "pier" | case { cidr(address, subnet="192.0.2.0/24"); code = "7" }"#,
    );
    for function in ["count()", "groupBy(dock)"] {
        let wrong = format!("#type=pier code=7 {function}");
        repair(
            &wrong,
            &wrong,
            &format!("#type = \"pier\" | code = \"7\" | {function}"),
        );
    }
    repair(
        "partition(by=dock, orderby=seen, function=count())",
        "partition(by=dock, orderby=seen, function=count())",
        "groupBy(dock, function={sort(seen, order=asc, limit=max) | count()})",
    );
    for query in [
        "partition(by=dock, orderby=seen, limit=5, function=count())",
        "sort(seen, limit=max) | accumulate(sum(depth), groupBy=dock)",
        "groupBy(dock) | neighbor(field=depth, as=prior)",
    ] {
        let message = &check(query).diagnostics[0].message;
        assert!(
            !message.contains("Write sort(@timestamp") && !message.contains("Write groupBy("),
            "{query}: {message}"
        );
    }
    repair(
        "groupBy(dock, function=[sort(seen), accumulate(sum(depth))])",
        "[sort(seen), accumulate(sum(depth))]",
        "{sort(seen, order=asc, limit=max) | accumulate(sum(depth))}",
    );
    let split =
        "head(5) | groupBy(dock, function=[{split(ports) | count(as=total)}, neighbor(depth)])";
    assert_eq!(check(split).outcome, Outcome::Invalid);
    let matched = r#"head(5) | groupBy(dock, function=[{match(file="ports.csv", field=dock, nrows=2) | count(as=total)}, neighbor(depth)])"#;
    assert_eq!(check(matched).outcome, Outcome::Invalid);
    let result = check("timeChart(dock, limit=0)");
    assert!(result.diagnostics[0].message.contains("between 1 and 500"));
    assert!(!result.diagnostics[0].message.contains("Write limit=1"));
}

#[test]
fn quoted_regex_repairs_keep_the_literal_path_and_drop_outer_stars() {
    for (query, old, new) in [
        (r#"label="*vessel*"/i"#, r#""*vessel*"/i"#, r#"/vessel/i"#),
        (
            r#"path="D:\Harbor"/i"#,
            r#""D:\Harbor"/i"#,
            r#"/D:\\Harbor/i"#,
        ),
    ] {
        repair(query, old, new);
    }
}

#[test]
fn foreign_names_cover_query_operations() {
    for (query, wrong, replacement) in [
        (
            "distinct(route)",
            "distinct(route)",
            "groupBy(route, function=[], limit=max)",
        ),
        (
            "stats(function=dedup(route))",
            "dedup(route)",
            "collect(route)",
        ),
        (
            "count_if(depth>7, as=total)",
            "count_if(depth>7, as=total)",
            "depth>7 | count(as=total)",
        ),
        (
            "stats(function=avg_if(depth, tide>1))",
            "avg_if(depth, tide>1)",
            "{tide>1 | avg(depth)}",
        ),
        (
            "count(depth=7 and tide=1)",
            "count(depth=7 and tide=1)",
            "depth=7 tide=1 | count()",
        ),
        (
            "last_value(route)",
            "last_value(route)",
            "selectLast(route)",
        ),
        (
            "arg_max(tide, route)",
            "arg_max(tide, route)",
            "selectFromMax(field=tide, include=[route])",
        ),
        ("make_set(route)", "make_set(route)", "collect(route)"),
        (
            "quantile(depth, 0.95)",
            "quantile(depth, 0.95)",
            "percentile(depth, percentiles=[95])",
        ),
        (
            r#"nvl(route, "none")"#,
            r#"nvl(route, "none")"#,
            r#"default(field=route, value="none")"#,
        ),
        (
            "result := ifnull(route, dock)",
            "ifnull(route, dock)",
            "coalesce([route, dock])",
        ),
        (
            "result := to_lower(route)",
            "to_lower(route)",
            "lower(route)",
        ),
        (
            "result := char_length(route)",
            "char_length(route)",
            "length(route)",
        ),
        (
            r#"ends_with(route, "quay")"#,
            r#"ends_with(route, "quay")"#,
            r#"route="*quay""#,
        ),
        (
            r#"split(route, ",")"#,
            r#"split(route, ",")"#,
            r#"splitString(route, by=",")"#,
        ),
        ("unnest(route)", "unnest(route)", "split(route)"),
        (
            "running_sum(depth)",
            "running_sum(depth)",
            "sort(@timestamp, order=asc, limit=max) | accumulate(sum(depth))",
        ),
        ("topk(3, dock)", "topk(3, dock)", "top(dock, limit=3)"),
        (
            "rounded := round(depth, 2)",
            "round(depth, 2)",
            r#"format("%.2f", field=depth)"#,
        ),
    ] {
        repair(query, wrong, replacement);
    }
}

#[test]
fn unsupported_time_conversions_name_what_works() {
    for (format, written, advice) in [
        ("%u", "%u", "time:dayOfWeek()"),
        ("%A %w", "%w", "time:dayOfWeek()"),
        ("%Y-W%V", "%V", "time:weekOfYear()"),
        ("%U", "%U", "time:weekOfYear()"),
        ("%H:%M:%S.%f", "%f", "%L"),
        ("%H:%M:%S.%3N", "%3N", "%L"),
        ("%I:%M %P", "%P", "%p"),
        ("%x", "%x", "%D"),
        ("100%% %X", "%X", "%T"),
        ("%Y/%-m/%-d", "%-m", "time:month()"),
        ("%-d.%m.%Y", "%-d", "%e"),
        ("%_H:%M", "%_H", "%k"),
        ("%#I %p", "%#I", "%l"),
    ] {
        let result = check(&format!(
            r#"label := formatTime("{format}", field=@timestamp)"#
        ));
        assert_eq!(result.outcome, Outcome::Invalid, "{format}");
        let message = &result.diagnostics[0].message;
        assert!(
            message.contains(&format!("does not support {written}.")) && message.contains(advice),
            "{format}: {message}"
        );
        if advice.starts_with('%') {
            let format = format.replace(written, advice);
            let repaired = check(&format!(
                r#"label := formatTime("{format}", field=@timestamp)"#
            ));
            assert_eq!(repaired.outcome, Outcome::Ready, "{format}: {repaired:?}");
        }
    }
    for format in ["%G", "%n", "%", "%-", "%é", "%1$tY"] {
        let result = check(&format!(
            r#"label := formatTime("{format}", field=@timestamp)"#
        ));
        assert_eq!(result.outcome, Outcome::Invalid, "{format}");
        assert!(
            result.diagnostics[0]
                .message
                .starts_with("Invalid time format specifier."),
            "{format}: {:?}",
            result.diagnostics
        );
    }
}
