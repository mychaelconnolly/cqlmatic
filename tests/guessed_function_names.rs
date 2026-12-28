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
            context: Context::default(),
            parameters: Default::default(),
        },
        None,
    )
}

#[test]
fn guessed_names_show_checked_forms() {
    let cases = [
        ("answer := ABS(total)", "math:abs(total)"),
        ("answer := numeric:ABS(total)", "math:abs(total)"),
        ("angle := a_rc_sin(ratio)", "math:arcsin(ratio)"),
        ("angle := numeric:ARC_COS(ratio)", "math:arccos(ratio)"),
        ("angle := numeric:arc_tan(ratio)", "math:arctan(ratio)"),
        ("angle := angles:atan(ratio)", "math:arctan(ratio)"),
        ("angle := asin(ratio)", "math:arcsin(ratio)"),
        ("angle := acos(ratio)", "math:arccos(ratio)"),
        ("wave := trig:sin(angle)", "math:sin(angle)"),
        ("wave := trig:cos(angle)", "math:cos(angle)"),
        ("wave := trig:tan(angle)", "math:tan(angle)"),
        ("wave := trig:sin_h(angle)", "math:sinh(angle)"),
        ("wave := trig:cos_h(angle)", "math:cosh(angle)"),
        ("wave := trig:tan_h(angle)", "math:tanh(angle)"),
        ("amount := numeric:fl_oor(total)", "math:floor(total)"),
        ("amount := numeric:ceil(total)", "math:ceil(total)"),
        ("amount := numeric:LOG_10(total)", "math:log10(total)"),
        ("amount := numeric:log_2(total)", "math:log2(total)"),
        ("amount := numeric:log_1p(total)", "math:log1p(total)"),
        ("amount := numeric:expm_1(total)", "math:expm1(total)"),
        ("amount := numeric:EXP(total)", "math:exp(total)"),
        ("amount := math:sq_rt(total)", "math:sqrt(total)"),
        (
            "angle := radians(degrees_value)",
            "math:deg2rad(degrees_value)",
        ),
        (
            "angle := degrees(radian_value)",
            "math:rad2deg(radian_value)",
        ),
        ("hour_value := calendar:hour(stamp)", "time:hour(stamp)"),
        ("year_value := date:year(stamp)", "time:year(stamp)"),
        ("minute_value := date:mi_nute(stamp)", "time:minute(stamp)"),
        ("second_value := date:sec_ond(stamp)", "time:second(stamp)"),
        (
            "milli := clock:millisec_ond(stamp)",
            "time:millisecond(stamp)",
        ),
        (
            "day_value := calendar:DAY_OF_YEAR(stamp)",
            "time:dayOfYear(stamp)",
        ),
        (
            "weekday_value := calendar:DAY_OF_WEEK_NAME(stamp)",
            "time:dayOfWeekName(stamp)",
        ),
        (
            "month_value := clock:MONTH_NAME(stamp)",
            "time:monthName(stamp)",
        ),
        (
            "week_value := calendar:WEEK_OF_YEAR(stamp)",
            "time:weekOfYear(stamp)",
        ),
        ("today := clock:current_timestamp()", "now()"),
        ("value := string:to_lower(label)", "lower(label)"),
        ("value := string:to_upper(label)", "upper(label)"),
        ("value := lower_case(label)", "lower(label)"),
        ("value := upper_case(label)", "upper(label)"),
        ("value := string:char_length(label)", "length(label)"),
        (
            "value := string:ltrim(label)",
            "text:trim(label, mode=start)",
        ),
        ("value := string:rtrim(label)", "text:trim(label, mode=end)"),
        ("value := strip_ansi_codes(label)", "stripAnsiCodes(label)"),
        (
            "value := position_of(label, character=\"x\")",
            "text:positionOf(label, character=\"x\")",
        ),
        (
            "value := string:sub_string(label, begin=2, end=4)",
            "text:substring(label, begin=2, end=4)",
        ),
        (
            "value := string:split_string(label, by=\":\", index=2)",
            "splitString(label, by=\":\", index=2)",
        ),
        ("value := url:ENC_ODE(address)", "urlEncode(address)"),
        ("value := decode:url(address)", "urlDecode(address)"),
        ("value := BASE_64:ENCODE(blob)", "base64Encode(blob)"),
        ("value := DECODE:BASE_64(blob)", "base64Decode(blob)"),
        (
            "value := format_duration(elapsed, from=ms)",
            "formatDuration(elapsed, from=ms)",
        ),
        (
            "value := numeric:parse_int(digits, radix=16)",
            "parseInt(digits, radix=16)",
        ),
        (
            "value := hex:parse_hex_string(blob)",
            "parseHexString(blob)",
        ),
        ("value := JSON:pretty_print(blob)", "json:prettyPrint(blob)"),
        ("value := XML:pretty_print(blob)", "xml:prettyPrint(blob)"),
        ("network:ip_location(address)", "ipLocation(address)"),
        ("dns:sub_net(address, bits=24)", "subnet(address, bits=24)"),
        ("input:parse_xml(blob)", "parseXml(blob)"),
        (
            "input:parse_csv(blob, columns=[one, two])",
            "parseCsv(blob, columns=[one, two])",
        ),
        ("kv:parse(blob)", "kvParse(blob)"),
        ("array:ded_up(\"items[]\")", "array:dedup(\"items[]\")"),
        ("vector:length(\"items[]\")", "array:length(\"items[]\")"),
        ("math:std_dev(total)", "stdDev(total)"),
        ("aggregate:MEAN(total)", "avg(total"),
        (
            "n := meas:count_distinct(port)",
            "n := count(port, distinct=true)",
        ),
        ("value := node.label.to_uppercase()", "upper(node.label)"),
        ("value := node.label.length()", "length(node.label)"),
    ];
    assert!(cases.len() >= 60);
    for (written, expected) in cases {
        let query = format!("#kind=parcel | {written}");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_FUNCTION"
                    && d.message.contains("Write ")
                    && d.message.contains(expected)),
            "{query}\nwanted {expected}\n{:?}",
            result.diagnostics
        );
    }
}

fn form(query: &str, expected: &str) {
    let result = check(query);
    assert_ne!(result.outcome, Outcome::Ready, "{query}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains(expected)
                && d.message.to_ascii_lowercase().contains("write ")),
        "{query}\nwanted {expected}\n{:?}",
        result.diagnostics
    );
}

fn no_form(query: &str, unwanted: &str) {
    let result = check(query);
    assert_ne!(result.outcome, Outcome::Ready, "{query}");
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains(unwanted)),
        "{query}\n{:?}",
        result.diagnostics
    );
}

#[test]
fn placements_and_calculated_inputs() {
    form(
        "x := powers:power(heat + haze, 3)",
        "calculated_value := heat + haze | x := math:pow(calculated_value, exponent=3)",
    );
    form(
        "x := format:time(\"%H\", field=stamp)",
        "formatTime(\"%H\", field=stamp)",
    );
    form("x := text:to_lower_case(person)", "lower(person)");
    form("x := LOWERCASE(person)", "lower(person)");
    form("x := normalize.wrap.length()", "length(normalize.wrap)");
    form(
        "x := name.parts.split(\".\")[2]",
        r#"splitString(name.parts, by="\\.", index=2)"#,
    );
    no_form("x := name.parts.split(\".\")[-2]", "splitString(");
    no_form(
        "select([heat]) | x := numeric:ceiling(haze)",
        "math:ceil(haze)",
    );
    no_form(
        "select([heat]) | x := dcount(heat) | select([heat])",
        "Write x := count(heat, distinct=true)",
    );
    form(
        "x := floor(heat / 2) | y := floor(x / 2)",
        "calculated_value := heat / 2 | x := math:floor(calculated_value)",
    );
}

#[test]
fn grouping_preserves_the_keys_and_the_aggregate() {
    for (query, expected) in [
        (
            "count(group_by=station)",
            "groupBy([station], function=count())",
        ),
        ("sum(load, by=dock)", "groupBy([dock], function=sum(load))"),
        (
            "stats([sum(load), count()], keys=[port, crane])",
            "groupBy([port, crane], function=[sum(load), count()])",
        ),
        (
            "aggregate([dcount(port), sum(load)], groupBy=crane)",
            "groupBy([crane], function=[count(port, distinct=true), sum(load)])",
        ),
        (
            "group_by(crane, count())",
            "groupBy([crane], function=count())",
        ),
        (
            "collect(port, by=crane)",
            "groupBy([crane], function=collect(port))",
        ),
        (
            "head(5, by=station)",
            "groupBy([station], function=head(5))",
        ),
        ("top(port, by=dock)", "groupBy([dock], function=top(port))"),
        (
            "n := count(keys=dock)",
            "groupBy([dock], function=count(as=n))",
        ),
        (
            "timechart(count(), by=dock)",
            "timeChart(dock, function=count(), limit=500)",
        ),
        (
            "timechart(count(), by=[dock])",
            "timeChart(dock, function=count(), limit=500)",
        ),
        (
            "bucket(span=10m, by=dock, count())",
            "bucket(span=10m, field=dock, function=count(), limit=500)",
        ),
        ("n := count(distinct=port)", "count(port, distinct=true)"),
    ] {
        form(query, expected);
    }
    no_form("count(by=dock)", "count(field=dock)");
    no_form("count(by=dock, keys=port)", "Write ");
    no_form("select([port]) | count(by=dock)", "Write ");
}

#[test]
fn replacements_and_captures_respect_literal_text() {
    form(
        r#"out := address.replace(".bin", "")"#,
        r#"replace("\\.bin", with="", field=address)"#,
    );
    form(
        r#"out := text:replace_string(address, "x.y", "z")"#,
        r#"replace("x\\.y", with="z", field=address)"#,
    );
    form(
        r#"out := replace_regex(address, "x.y", "z")"#,
        r#"replace("x.y", with="z", field=address)"#,
    );
    form(
        r#"out := extract("n=(\\d+)", 1, address)"#,
        r#"regex("n=(?<out>\\d+)", field=address, strict=false)"#,
    );
    form(
        r#"out := regex_extract(address, "\\((\\d+)")"#,
        r#"regex("\\((?<out>\\d+)", field=address, strict=false)"#,
    );
    no_form(
        r#"out := replace_string(address, "x", "$1")"#,
        "Write replace(",
    );
    no_form(
        r#"out := regexp_extract(address, "(x)(y)", 1)"#,
        "Write regex(",
    );
    no_form(r#"out := extract("(x)", 2, address)"#, "Write regex(");
}

#[test]
fn arithmetic_keeps_units_and_rounding_direction() {
    form("x := truncate(amount)", "x := amount - amount % 1");
    form(
        "x := bin(amount, 25)",
        "x := amount / 25 | x := math:floor(x) * 25",
    );
    form(
        "x := date_trunc(\"hour\", stamp)",
        "x := stamp - stamp % 3600000",
    );
    form("x := bin(stamp, 2h)", "x := stamp - stamp % 7200000");
    form(
        "x := date_trunc(\"month\", stamp)",
        r#"formatTime("%Y-%m", field=stamp)"#,
    );
    form(
        "x := datetime_diff(\"second\", right, left)",
        "x := (right - left) / 1000",
    );
    form("x := ago(2h)", "x := now() - 7200000");
    form(
        r#"x := relative_time(now(), "-10m")"#,
        "x := now() - 600000",
    );
    form(
        "x := 2000 / from_unixtime(seconds_value)",
        "(seconds_value * 1000)",
    );
    no_form("x := date_trunc(\"week\", stamp)", "Write ");
    no_form(r#"x := relative_time(now(), "-1d@d")"#, "Write ");
}

#[test]
fn expansions_keep_the_output_name() {
    form(
        "parts := json:parse(payload)",
        r#"parseJson(payload, prefix="parts.")"#,
    );
    form("parts := parse_url(address)", "parseUrl(address, as=parts)");
    form(
        "median(amount, as=center)",
        "percentile(amount, percentiles=[50], as=center) | rename(center_50, as=center)",
    );
    form(
        "n := p90(amount)",
        "percentile(amount, percentiles=[90], as=n) | rename(n_90, as=n)",
    );
    form(
        "groupBy([dock], function=p95(amount, as=high))",
        "{percentile(amount, percentiles=[95], as=high) | rename(high_95, as=high)}",
    );
    form(
        "n := percentile_cont(amount, 0.99)",
        "percentile(amount, percentiles=[99], as=n) | rename(n_99, as=n)",
    );
    form(
        "n := row_number()",
        "sort(@timestamp, order=asc, limit=max) | accumulate(count(as=n))",
    );
    form(
        "n := running_total(amount)",
        "sort(@timestamp, order=asc, limit=max) | accumulate(sum(amount, as=n))",
    );
    form("n := stddev_pop(amount)", "n := stdDev(amount)");
    form("stddev_pop(amount, as=spread)", "stdDev(amount, as=spread)");
    form(
        "n := dcount(heat + haze)",
        "calculated_value := heat + haze | n := count(calculated_value, distinct=true)",
    );
    no_form("n := stdev(amount)", "Write stdDev(");
    assert!(
        check("n := stddev_samp(amount)").diagnostics[0]
            .message
            .contains("n - 1")
    );
}

#[test]
fn case_uses_ordered_arms_and_keeps_unmatched_rows() {
    let expected =
        r#"case { load >= 9 | stage := "high"; load >= 5 | stage := "mid"; * | stage := "low" }"#;
    for fallback in [r#""low""#, r#"true(), "low""#, r#"1==1, "low""#] {
        form(
            &format!(r#"stage := case(load >= 9, "high", load >= 5, "mid", {fallback})"#),
            expected,
        );
    }
    form(
        r#"stage := case(load >= 9, "high", load >= 5, "mid")"#,
        r#"case { load >= 9 | stage := "high"; load >= 5 | stage := "mid"; * }"#,
    );
}

#[test]
fn event_filters_and_array_operations_stay_separate() {
    form("filter(load > 7)", "load > 7");
    form(
        "selected := exists(parcel)",
        "filter the event stream. Write parcel=*",
    );
    form(
        r#"selected := rlike(parcel, "fragile.*")"#,
        r#"Write regex("fragile.*", field=parcel)"#,
    );
    no_form("filter(count())", "Write count()");
    no_form(
        "select([parcel]) | selected := exists(parcel) | select([selected])",
        "Write parcel=*",
    );
    no_form("x := 1 + exists(parcel)", "Write parcel=*");
    form("array:count(\"cargo[]\")", "array:length(\"cargo[]\")");
    form("x := array:get(\"cargo[]\", 3)", "x := cargo[3]");
    no_form("x := array:get(\"cargo[]\", -1)", "cargo[-1]");
    no_form("array:count(cargo, distinct=true)", "count(cargo");
    no_form("filter(load > 7)", "array:filter()");
    no_form("item=high | append({item=low})", "array:append()");
    form(
        "item=high | union({item=low})",
        r#"(item = "high" or item = "low")"#,
    );
    form(
        "union({item=high}, {item=low})",
        r#"(item = "high" or item = "low")"#,
    );
    form(
        "item=high | append({count()})",
        "when both branches only filter events",
    );
    no_form("select([port]) | union({item=low})", "item=low or");
    no_form("x := unheard_of_call(load)", "Write ");
}

#[test]
fn the_literal_decides_which_argument_is_the_field() {
    let regex = r#"Write regex("^late", field=route)."#;
    for name in ["matches", "regex_match", "regexp_like", "rlike"] {
        form(&format!(r#"{name}(route, "^late")"#), regex);
        form(&format!(r#"{name}("^late", route)"#), regex);
        no_form(&format!("{name}(route, wanted)"), "Write regex(");
    }
    let subnet = r#"rite cidr(pier_ip, subnet="198.51.100.0/24")."#;
    for name in ["cidrMatch", "cidr_match", "ipv4_is_in_range"] {
        form(&format!(r#"{name}(pier_ip, "198.51.100.0/24")"#), subnet);
        form(&format!(r#"{name}("198.51.100.0/24", pier_ip)"#), subnet);
    }
    let list = r#"Write in(route, values=["north", "south"])."#;
    form(r#"in_list(route, ["north", "south"])"#, list);
    form(r#"in_list(["north", "south"], route)"#, list);
}

#[test]
fn the_row_with_the_extreme_value() {
    form(
        "arg_max(tide, route)",
        "Write selectFromMax(field=tide, include=[route]).",
    );
    form(
        "groupBy(pier, function=arg_min(tide, route), limit=max)",
        "Write selectFromMin(field=tide, include=[route]).",
    );
    form(
        "max_by(route, tide)",
        "Write selectFromMax(field=tide, include=[route]).",
    );
    // Without the underscore the same two arguments are also written the other way round.
    for query in ["argMax(route, tide)", "x := argMin(tide, route)"] {
        no_form(query, "field=tide");
        no_form(query, "field=route");
        form(query, "keeps the event with the ");
    }
}

#[test]
fn an_order_names_its_direction_and_its_limit() {
    for name in ["order_by", "orderBy", "sortBy", "sort_by"] {
        form(
            &format!("{name}(tide, desc)"),
            "Write sort(tide, order=desc, limit=max).",
        );
        form(
            &format!("{name}(tide)"),
            "Write sort(tide, order=asc, limit=max).",
        );
    }
}

/// A filter function cannot stand between other filters, so the form names its place and negation.
#[test]
fn guessed_filters_beside_other_filters_get_a_step_of_their_own() {
    for (query, advice) in [
        (
            r#"#type=dock cidrmatch("10.0.0.0/8", address) | count()"#,
            r#"Write cidr(address, subnet="10.0.0.0/8") as a step of its own, between pipes."#,
        ),
        (
            r#"#type=dock not cidrmatch("10.0.0.0/8", address) | count()"#,
            r#"Write !cidr(address, subnet="10.0.0.0/8") as a step of its own, between pipes."#,
        ),
        (
            r#"#type=dock state=open regexp_like(route, "south") | count()"#,
            r#"Write regex("south", field=route) as a step of its own, between pipes."#,
        ),
        (
            r#"#type=dock state=open or in_list(pier, ["a", "b"]) | count()"#,
            r#"Write a branch of case for each, as in case { a=1; in(pier, values=["a", "b"]) }."#,
        ),
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_FUNCTION" && d.message.ends_with(advice)),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}
