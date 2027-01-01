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

fn diagnosed(query: &str, code: &str, outcome: Outcome) {
    let result = check(query);
    assert_eq!(result.outcome, outcome, "{query}: {:?}", result.diagnostics);
    assert!(
        result.diagnostics.iter().any(|d| d.code == code),
        "{query}: {:?}",
        result.diagnostics
    );
}

#[test]
fn explicit_field_names_override_literal_intent_advice() {
    for query in [
        r#"parseJson(include=["1h"]) | test(1h > 2)"#,
        r#"parseJson(include=["null"]) | test(route == null)"#,
        r#"parseJson(include=["2025"]) | "2025"=closed"#,
        r#""2025"=* | "2025"=closed"#,
        r#"rename([[year, "2025"]]) | "2025"=closed"#,
    ] {
        let report = check(query);
        assert_eq!(
            report.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            report.diagnostics
        );
    }
    for query in [
        "parseJson() | test(1h > 2)",
        r#"parseJson(include=["2h"]) | test(1h > 2)"#,
        r#"parseJson(include=["1h"]) | drop("1h") | test(1h > 2)"#,
    ] {
        diagnosed(query, "CQL_EXPRESSION_UNIT", Outcome::NeedsFix);
    }
    diagnosed(
        r#"("2025"=* or route=ok) | "2025"=closed"#,
        "CQL_REVERSED_FILTER",
        Outcome::NeedsFix,
    );
}

#[test]
fn quoted_timestamp_inputs_are_field_names() {
    for query in [
        r#"t := parseTimestamp("yyyy-MM-dd", field="2031-04-19", timezone="UTC")"#,
        r#"parseTimestamp("yyyy-MM-dd'T'HH:mm:ssX", field="2031-04-19T08:15:00Z")"#,
        r#"parseTimestamp("MM/dd/yyyy HH:mm", field="4/19/2031 08:15")"#,
        r#"formatTime("%Y-%m-%d", field="1934582400000", as=stamp)"#,
    ] {
        diagnosed(query, "CQL_FIELD_LITERAL", Outcome::NeedsFix);
    }
    for query in [
        r#"t := "2031-04-19" | parseTimestamp("yyyy-MM-dd", field=t)"#,
        r#""2031-04-19"=* | parseTimestamp("yyyy-MM-dd", field="2031-04-19")"#,
        r#""2031-04-19" := "2030-11-07" | parseTimestamp("yyyy-MM-dd", field="2031-04-19")"#,
        r#"parseTimestamp("yyyy-MM-dd", field="2031-02-29")"#,
        r#"formatTime("%Y-%m-%d", field=1934582400000, as=stamp)"#,
    ] {
        let report = check(query);
        assert_eq!(
            report.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            report.diagnostics
        );
    }
}

#[test]
fn case_only_field_spellings_get_a_note() {
    let report = check("Status=ERROR | groupBy(status)");
    assert_eq!(report.outcome, Outcome::Ready);
    assert!(report.diagnostics.iter().any(|d| d.code == "CQL_FIELD_CASE"
        && d.severity == Severity::Info
        && d.message.contains("Status")
        && d.message.contains("status")));
}

#[test]
fn protocol_argument_names_a_field() {
    for value in ["tcp", r#""TCP""#, r#""udp""#, "6", r#""6""#] {
        let query = format!("communityId(sourceip=client, destinationip=server, proto={value})");
        diagnosed(&query, "CQL_FIELD_LITERAL", Outcome::NeedsFix);
    }
    for query in [
        r#"p := "tcp" | communityId(sourceip=client, destinationip=server, proto=p)"#,
        r#""6" := "tcp" | communityId(sourceip=client, destinationip=server, proto=6)"#,
    ] {
        let report = check(query);
        assert_eq!(
            report.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            report.diagnostics
        );
    }
}

#[test]
fn sparse_append_can_replace_an_existing_element() {
    let preamble = r#""items[0]" := 10 | "items[2]" := 30"#;
    let risky = format!(r#"{preamble} | array:append("items[]", values=[20, 40])"#);
    diagnosed(&risky, "CQL_ARRAY_APPEND_GAP", Outcome::Ready);
    for query in [
        format!(r#"{preamble} | array:append("items[]", values=[20])"#),
        format!(r#"{preamble} | "items[1]" := 20 | array:append("items[]", values=[40, 50])"#),
    ] {
        assert!(
            !check(&query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARRAY_APPEND_GAP"),
            "{query}"
        );
    }
}

#[test]
fn empty_group_keys_suggest_the_requested_aggregates() {
    for (query, replacement) in [
        ("groupBy([])", "count()"),
        ("groupBy([], function=sum(n, as=total))", "sum(n, as=total)"),
        (
            "groupBy([], function=[sum(n, as=total), collect(k)])",
            "stats([sum(n, as=total), collect(k)])",
        ),
    ] {
        diagnosed(query, "CQL_EMPTY_GROUP_KEYS", Outcome::NeedsFix);
        let report = check(query);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_EMPTY_GROUP_KEYS"
                    && d.message.ends_with(&format!("write {replacement}.")))
        );
        assert_eq!(check(replacement).outcome, Outcome::Ready, "{replacement}");
    }
}

#[test]
fn bare_units_need_explicit_conversion_in_expressions() {
    for query in [
        "test(@timestamp >= now() - 2h)",
        "test(payloadSize >= 12MB)",
        "retention := 6d",
        "eval(age = 6d)",
        "grade := if(queueTime > 15m, then=1, else=0)",
    ] {
        diagnosed(query, "CQL_EXPRESSION_UNIT", Outcome::NeedsFix);
    }
    for query in [
        r#"test(@timestamp >= now() - duration("2h"))"#,
        "test(payloadSize >= 12582912)",
        r#""6d" := 3 | retention := 6d"#,
        r#"setTimeInterval(start="6d") | count()"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn duration_advice_explains_the_suffix_used_in_the_expression() {
    for query in ["x := 5d", "test(a > 5d)"] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "CQL_EXPRESSION_UNIT"
                && diagnostic.message == "The expression reads \"5d\" as the number 5, not as five days. For a duration, write duration(\"5d\") or use the number of milliseconds."
        }));
    }
    for value in ["5m", "1h", "5ms", "30s"] {
        let result = check(&format!("x := {value}"));
        assert_eq!(result.outcome, Outcome::NeedsFix, "{value}: {result:?}");
        assert!(result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "CQL_EXPRESSION_UNIT"
                && diagnostic.message.starts_with(&format!(
                    "The expression reads \"{value}\" as a field name."
                ))
        }));
    }
    for query in ["x := 5f", "test(a > 5f)", r#"x := duration("5d")"#] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn expression_literals_need_quoting_or_numeric_spelling() {
    for (query, raw, replacement) in [
        ("test(ip == 10.0.0.1)", "10.0.0.1", r#""10.0.0.1""#),
        ("x := coalesce([candidate, 1.2.3])", "1.2.3", r#""1.2.3""#),
        ("x := if(TRUE, then=1, else=2)", "TRUE", "true"),
        ("eval(x = FALSE)", "FALSE", "false"),
        ("x := 0xC0000234", "0xC0000234", "3221226036"),
        ("x := 0b101", "0b101", "5"),
        ("x := 0o17", "0o17", "15"),
        ("test(n == 5_000)", "5_000", "5000"),
        ("x := 5k", "5k", "5000"),
        ("x := 5M", "5M", "5000000"),
        ("x := 5%", "5%", "0.05"),
        ("x := 5000L", "5000L", "5000"),
        ("x := 1.5E-3*a", "1.5E-3", "0.0015"),
        ("x := 1e+3", "1e+3", "1000"),
        ("test(day == 2026-01-01)", "2026-01-01", r#""2026-01-01""#),
        ("x := 2026/01/01", "2026/01/01", r#""2026/01/01""#),
    ] {
        diagnosed(query, "CQL_FIELD_LITERAL", Outcome::NeedsFix);
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FIELD_LITERAL" && d.message.contains(replacement)),
            "{query}: {result:?}"
        );
        let fixed = query.replace(raw, replacement);
        assert_eq!(check(&fixed).outcome, Outcome::Ready, "{fixed}");
    }
    for query in [
        r#""5xx" := 1 | "2fa_enabled" := 2 | "3pi_name" := 3 | x := 5xx + 2fa_enabled + 3pi_name"#,
        "ip = 10.0.0.1",
        "a > 1e-3",
        "x := 1.5e3",
        "x := -1e-3",
        "x := 2026 - 01 - 01",
        r#"x := "0x10" | count(as=TRUE)"#,
        r#""TRUE" := true | test(t == TRUE)"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn hashes_and_digit_leading_text_need_quotes_in_expressions() {
    let hashes = [32, 40, 56, 64, 96, 128].map(|len| "aB2d".repeat(len / 4));
    for token in hashes
        .iter()
        .map(String::as_str)
        .chain(["7kernel", "6d696e74"])
    {
        for expression in [
            format!("result := {token}"),
            format!("test(checksum == {token})"),
            format!("text:contains(message, substring={token})"),
        ] {
            let result = check(&expression);
            assert_eq!(
                result.outcome,
                Outcome::NeedsFix,
                "{expression}: {result:?}"
            );
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_FIELD_LITERAL"
                        && d.message.contains(&format!("double quotes: \"{token}\""))),
                "{expression}: {result:?}"
            );
            let corrected = expression.replace(token, &format!("\"{token}\""));
            let result = check(&corrected);
            assert_eq!(result.outcome, Outcome::Ready, "{corrected}: {result:?}");
        }
        for query in [
            format!("checksum={token}"),
            format!("result := length({token})"),
            format!("default(field=checksum, value={token})"),
            format!("\"{token}\" := 12 | result := {token}"),
        ] {
            let result = check(&query);
            assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        }
    }
    for query in [
        "result := 12345678901234567890123456789012",
        "result := abcdef",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn null_comparisons_read_a_field() {
    for query in [
        "test(route == null)",
        r#"eval(known=if(null != route, then="known", else="missing"))"#,
        "known := route != null",
        "test(route == None)",
        "test(NULL != route)",
        "test(route == nil)",
    ] {
        diagnosed(query, "CQL_NULL_TEXT", Outcome::NeedsFix);
    }
    for query in [
        r#"test(route == "null")"#,
        r#"result := if(!wildcard(field=route, pattern="*"), then="missing", else="present")"#,
        r#"test(wildcard(field=route, pattern="*"))"#,
        "route=*",
        "route!=*",
        "null := 3 | test(route != null)",
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn null_filters_suggest_the_final_presence_filter() {
    let mut incorrect = Vec::new();
    for (query, replacement) in [
        ("status = null", "status!=*"),
        ("null = status", "status!=*"),
        ("status == null", "status!=*"),
        ("null == status", "status!=*"),
        ("status != null", "status=*"),
        ("null != status", "status=*"),
        ("status <> null", "status=*"),
        ("null <> status", "status=*"),
        ("status is null", "status!=*"),
        ("status is not null", "status=*"),
        ("null is status", "status!=*"),
        ("null is not status", "status=*"),
        (r#""Response Status" == null"#, r#""Response Status"!=*"#),
    ] {
        let report = check(query);
        if !report.diagnostics.iter().any(|d| {
            d.message.contains(&format!("write {replacement}."))
                || d.message.contains(&format!("Write {replacement}."))
        }) {
            incorrect.push((query, report.diagnostics));
        }
        assert_eq!(check(replacement).outcome, Outcome::Ready, "{replacement}");
    }
    assert!(incorrect.is_empty(), "{incorrect:?}");
    for query in [
        r#""null"=status"#,
        r#"status="null""#,
        r#"null := "ok" | null=ok"#,
    ] {
        let report = check(query);
        assert_eq!(
            report.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            report.diagnostics
        );
        assert!(!report.diagnostics.iter().any(|d| d.code == "CQL_NULL_TEXT"));
    }
}

#[test]
fn null_comparison_advice_uses_the_compared_field_and_keeps_the_branches() {
    let mut incorrect = Vec::new();
    for (query, replacement) in [
        ("#type=a | test(status == null)", "status!=*"),
        ("test(null != status)", "status=*"),
        (
            r#"test(getField("user name") == null)"#,
            r#""user name"!=*"#,
        ),
        (
            "x := if(owner == null, then=1, else=0)",
            r#"x := if(!wildcard(field=owner, pattern="*"), then=1, else=0)"#,
        ),
        (
            r#"x := if(null != getField("user name"), then="known", else="missing")"#,
            r#"x := if(wildcard(field="user name", pattern="*"), then="known", else="missing")"#,
        ),
        ("test(owner + 1 == null)", "FIELD"),
    ] {
        let report = check(query);
        let message = &report
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_NULL_TEXT")
            .unwrap()
            .message;
        if !message.contains(replacement) || message.contains("field=route") {
            incorrect.push((query, message.clone()));
        }
        if replacement != "FIELD" {
            assert_eq!(check(replacement).outcome, Outcome::Ready, "{replacement}");
        }
    }
    assert!(incorrect.is_empty(), "{incorrect:?}");

    let nested = check("x := if(owner == null, then=1, else=if(team == null, then=2, else=3))");
    let hints: Vec<_> = nested
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_NULL_TEXT")
        .collect();
    assert_eq!(hints.len(), 2, "{:?}", nested.diagnostics);
    for field in ["owner", "team"] {
        assert!(
            hints
                .iter()
                .any(|d| d.message.contains(&format!("Use !wildcard(field={field}")))
        );
    }

    let long_field = "record.".repeat(24) + "status";
    let long_test = check(&format!("test({long_field} == null)"));
    assert!(
        long_test
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_NULL_TEXT" && d.message.contains(&format!("{long_field}!=*")))
    );
}

#[test]
fn literal_star_in_expression_equality_is_advisory() {
    for query in [
        r#"test(account == "ops*")"#,
        r#"found := if("ops*" != account, then=0, else=1)"#,
    ] {
        diagnosed(query, "CQL_EXPRESSION_WILDCARD", Outcome::Ready);
    }
    let filter = check(r#"account="ops*""#);
    assert!(
        !filter
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_EXPRESSION_WILDCARD")
    );
}

#[test]
fn constant_time_pattern_and_conversion() {
    for format in ["dd/MM/yyyy", "yyyy", "YYYY-MM-DD", "HH:mm"] {
        diagnosed(
            &format!(r#"stamp := formatTime("{format}", field=@timestamp)"#),
            "CQL_TIME_FORMAT_LITERAL",
            Outcome::NeedsFix,
        );
    }
    for format in ["%d/%m/%Y", "yyyy means %Y", "yyyy %% MM", "'yyyy-MM-dd'"] {
        let query = format!(r#"stamp := formatTime("{format}", field=@timestamp)"#);
        assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn quoted_arguments_are_field_reads() {
    for query in [
        r#"concat(["north", "south"], as=ends)"#,
        r#"format("%s:%s", field=["city", "country"], as=location)"#,
    ] {
        let report = check(query);
        assert_eq!(
            report.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            report.diagnostics
        );
        let notes: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_QUOTED_FIELD" && d.severity == Severity::Info)
            .collect();
        assert_eq!(notes.len(), 1, "{query}: {notes:?}");
        assert!(
            notes[0].message.contains(r#"" and ""#),
            "{}",
            notes[0].message
        );
    }
    let projected = check(r#"select(city) | concat(["city", "country"], as=place)"#);
    assert!(
        projected
            .diagnostics
            .iter()
            .any(|d| { d.code == "CQL_QUOTED_FIELD" && d.severity == Severity::Info })
    );
    let query = r#"city := "Pine" | country := "US" | format("%s:%s", field=["city", "country"], as=location)"#;
    assert!(
        !check(query)
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_QUOTED_FIELD")
    );
}

#[test]
fn quoted_field_notes_use_filter_and_write_evidence() {
    let mut unnecessary = Vec::new();
    for query in [
        r#""First Name"=a | c := concat(["First Name", last])"#,
        r#"c := concat(["First Name", last]) | "First Name"=a"#,
        r#""First Name" := "Ada" | c := concat(["First Name", last])"#,
    ] {
        let report = check(query);
        assert_eq!(
            report.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            report.diagnostics
        );
        if report
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_QUOTED_FIELD")
        {
            unnecessary.push(query);
        }
    }
    let mixed = check(r#""First Name"=a | c := concat(["First Name", "separator", last])"#);
    assert!(
        mixed
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_QUOTED_FIELD"
                && d.message.contains("separator")
                && !d.message.contains("First Name"))
    );
    assert!(unnecessary.is_empty(), "{unnecessary:?}");
}

#[test]
fn backwards_filter_and_quoted_numeric_field() {
    for query in ["503 = responseCode", r#""503" = responseCode"#] {
        diagnosed(query, "CQL_REVERSED_FILTER", Outcome::NeedsFix);
    }
    for query in [
        "responseCode = 503",
        r#""503" := "warn" | "503" = warn"#,
        r#"readFile("annual.csv", include=["2025"]) | "2025" = closed"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn dropped_fields_do_not_get_a_reversed_filter_suggestion() {
    let mut conflicting = Vec::new();
    for query in [
        r#"parseJson() | drop("tags[0]") | "tags[0]"=x | count()"#,
        r#"drop("sign in") | "sign in"=x"#,
    ] {
        let report = check(query);
        assert_eq!(
            report.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            report.diagnostics
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD"),
            "{query}: {:?}",
            report.diagnostics
        );
        if report
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_REVERSED_FILTER")
        {
            conflicting.push(query);
        }
    }
    assert!(
        conflicting.is_empty(),
        "Reversed-filter advice for dropped fields: {conflicting:?}"
    );
}

#[test]
fn special_array_names_need_backticks() {
    for query in [
        r#"array:contains("sample-tags[]", value="gold")"#,
        r#"array:length("sample-tags[]")"#,
    ] {
        diagnosed(query, "CQL_ARGUMENT_TYPE", Outcome::Invalid);
    }
    for query in [
        r#"array:contains("`sample-tags`[]", value="gold")"#,
        r#"array:length("sample.tags[]")"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn free_text_after_writes_is_advisory() {
    diagnosed(
        r#"scope := "local-sentinel" | "local-sentinel" | count()"#,
        "CQL_FREE_TEXT_AFTER_WRITE",
        Outcome::Ready,
    );
    let report = check(r#"scope := "local-sentinel" | different-sentinel | count()"#);
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_FREE_TEXT_AFTER_WRITE")
    );
}

#[test]
fn top_level_pipeline_step_limit_excludes_branch_steps() {
    let steps = |n| vec!["*"; n].join(" | ");
    assert_eq!(check(&steps(200)).outcome, Outcome::Ready);
    diagnosed(&steps(201), "CQL_STEP_LIMIT", Outcome::Invalid);
    let branches = vec!["code=404 | missing:=1"; 105].join("; ");
    let query = format!("* | case {{ {branches}; * }} | count()");
    assert_ne!(check(&query).outcome, Outcome::Invalid);
}

#[test]
fn comparison_arithmetic_is_already_reported() {
    diagnosed(
        "payloadSize > 64 * 1024",
        "CQL_FILTER_GLUED_TEXT",
        Outcome::NeedsFix,
    );
}

#[test]
fn lookup_array_column_limits_use_known_inputs() {
    let preamble = r#"select(device) | matchAsArray(file="assets.csv", field=device, include=[division], nrows=2, asArray="lookup[]")"#;
    diagnosed(
        &format!(r#"{preamble} | lookup[0].divison=*"#),
        "CQL_DROPPED_FIELD",
        Outcome::NeedsFix,
    );
    diagnosed(
        &format!(r#"{preamble} | lookup[2].division=*"#),
        "CQL_DROPPED_FIELD",
        Outcome::NeedsFix,
    );
    let branched = r#"select(device) | matchAsArray(file="assets.csv", field=device, include=[division], nrows=1) | case { device=desktop | seen:=1 ; * | seen:=0 }"#;
    for field in ["_row[0].divison", "_row[1].division"] {
        diagnosed(
            &format!("{branched} | {field}=*"),
            "CQL_DROPPED_FIELD",
            Outcome::NeedsFix,
        );
    }
    assert_eq!(
        check(&format!("{branched} | _row[0].division=*")).outcome,
        Outcome::Ready
    );
    for query in [
        format!(r#"{preamble} | lookup[1].division=*"#),
        r#"select(device) | matchAsArray(file="assets.csv", field=device, include=[division], nrows=2) | _row[0].division=*"#.into(),
        r#"matchAsArray(file="assets.csv", field=device, include=[division], nrows=2, asArray="lookup[]") | lookup[0].localColumn=*"#.into(),
        r#"select([device, lookup[0].localColumn]) | matchAsArray(file="assets.csv", field=device, include=[division], nrows=2, asArray="lookup[]") | lookup[0].localColumn=*"#.into(),
    ] {
        assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn defining_a_table_rejects_duplicate_included_columns() {
    let query = |columns| {
        format!(
            r#"defineTable(name="atlas", query={{select([depot, address, Depot])}}, include=[{columns}]) | match(atlas, field=depot)"#
        )
    };
    diagnosed(
        &query("depot, address, address"),
        "CQL_ARGUMENT_VALUE",
        Outcome::Invalid,
    );
    assert_eq!(check(&query("depot, address")).outcome, Outcome::Ready);
    assert_eq!(check(&query("depot, Depot")).outcome, Outcome::Ready);
}

#[test]
fn read_file_accepts_only_file_uri_schemes() {
    for query in [
        r#"readFile("other://assets.csv")"#,
        r#"readFile(["assets.csv", "other://depots.csv"])"#,
        r#"readFile("assets.csv", "other://depots.csv")"#,
    ] {
        diagnosed(query, "CQL_ARGUMENT_VALUE", Outcome::Invalid);
    }
    for query in [
        r#"readFile("assets.csv")"#,
        r#"readFile("file://assets.csv")"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn reverse_dns_limit_has_a_maximum() {
    diagnosed(
        "groupBy(address) | reverseDns(address, limit=20001)",
        "CQL_ARGUMENT_RANGE",
        Outcome::Invalid,
    );
    assert_eq!(
        check("groupBy(address) | reverseDns(address, limit=20000)").outcome,
        Outcome::Ready
    );
}

#[test]
fn single_chart_aggregate_uses_an_implicit_output_name() {
    for query in [
        "sankey(source=entry, target=exit, weight={sum(bytes)})",
        "worldMap(lat=latitude, lon=longitude, magnitude={sum(visits)})",
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn composite_chart_aggregate_needs_a_named_output() {
    for query in [
        "sankey(source=entry, target=exit, weight={count() | total := _count * 3})",
        "sankey(source=entry, target=exit, weight={visits>7 | count()})",
        "worldMap(lat=latitude, lon=longitude, magnitude={sum(visits) | size := _sum * 3})",
        "worldMap(lat=latitude, lon=longitude, magnitude={visits>7 | count()})",
    ] {
        diagnosed(query, "CQL_CHART_OUTPUT", Outcome::Invalid);
        let message = check(query)
            .diagnostics
            .into_iter()
            .find(|d| d.code == "CQL_CHART_OUTPUT")
            .unwrap()
            .message;
        assert_eq!(message.contains("as="), !query.contains(":="), "{message}");
    }
    for query in [
        "sankey(source=entry, target=exit, weight={sum(bytes, as=total)})",
        "sankey(source=entry, target=exit, weight=sum(bytes))",
        "sankey(source=entry, target=exit, weight={count() | weight := _count * 3})",
        "sankey(source=entry, target=exit, weight={visits>7 | count(as=weight)})",
        "worldMap(lat=latitude, lon=longitude, magnitude={sum(visits) | magnitude := _sum * 3})",
        "worldMap(lat=latitude, lon=longitude, magnitude={visits>7 | count(as=magnitude)})",
        "worldMap(lat=latitude, lon=longitude, magnitude={collect(details) | kvParse(details)})",
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn each_independent_pipeline_has_its_own_step_limit() {
    let run = |inside, outside| {
        let input = vec!["*"; inside].join(" | ");
        let top = " | *".repeat(outside);
        format!(
            r#"defineTable(name="atlas", query={{{input}}}, include=[depot]) | match(atlas, field=depot){top}"#
        )
    };
    diagnosed(&run(201, 0), "CQL_STEP_LIMIT", Outcome::Invalid);
    assert_eq!(check(&run(200, 104)).outcome, Outcome::Ready);
}

#[test]
fn trim_accepts_string_as_the_input_name() {
    diagnosed(
        "clean := text:trim(field=label)",
        "CQL_ARGUMENT_UNKNOWN",
        Outcome::Invalid,
    );
    for query in [
        "clean := text:trim(string=label)",
        "clean := text:trim(label)",
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn timestamp_parsing_uses_date_patterns() {
    for (pattern, expected) in [
        ("%Y/%m/%d", "yyyy/MM/dd"),
        ("YYYY-MM-DD", "yyyy-MM-dd"),
        ("%H:%M:%S", "HH:mm:ss"),
    ] {
        let query = format!(r#"parseTimestamp("{pattern}", field=receivedAt)"#);
        diagnosed(&query, "CQL_TIME_FORMAT_LITERAL", Outcome::NeedsFix);
        assert!(
            check(&query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TIME_FORMAT_LITERAL" && d.message.contains(expected))
        );
    }
    for pattern in ["yyyy/MM/dd'%Y'", "yyyy-MM-dd", "seconds", "milliseconds"] {
        let query = format!(r#"parseTimestamp("{pattern}", field=receivedAt)"#);
        assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn a_date_pattern_without_a_zone_needs_the_time_zone_of_the_event() {
    let day = r#"parseTimestamp("yyyy-MM-dd", field=due, as=day)"#;
    for query in [
        format!("groupBy(due) | {day}"),
        format!("select([due]) | {day}"),
        format!(r#"createEvents(["2031-04-19"]) | due := @rawstring | {day}"#),
        r#"select(due) | day := parseTimestamp("yyyy-MM-dd", field=due)"#.into(),
        r#"select(due) | parseTimestamp("yyyy-MM-dd'T'HH:mm:ss'Z'", field=due, as=day)"#.into(),
    ] {
        diagnosed(&query, "CQL_TIMESTAMP_ZONE_MISSING", Outcome::NeedsFix);
        assert!(
            check(&query)
                .diagnostics
                .iter()
                .any(|d| d.message.contains("@timezone")
                    && d.message.contains(r#"Add timezone="UTC""#)),
            "{query}"
        );
    }
    let result = check(r#"select(due) | parseTimestamp("%Y-%m-%d", field=due, as=day)"#);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TIME_FORMAT_LITERAL")
    );
    assert!(!result.diagnostics.iter().any(|d| matches!(
        d.code.as_str(),
        "CQL_DROPPED_FIELD" | "CQL_TIMESTAMP_ZONE_MISSING"
    )));

    for query in [
        format!("#type=example | {day}"),
        format!("select([due, @timezone]) | {day}"),
        format!(r#"select(due) | @timezone := "UTC" | {day}"#),
        r#"select(due) | parseTimestamp("yyyy-MM-dd", field=due, timezone="UTC")"#.into(),
        r#"select([due, zone]) | parseTimestamp("yyyy-MM-dd", field=due, timezoneField=zone)"#
            .into(),
        "select(due) | parseTimestamp(field=due)".into(),
        r#"select(due) | parseTimestamp("seconds", field=due)"#.into(),
        r#"select(due) | parseTimestamp("yyyy-MM-dd'T'HH:mm:ssX", field=due)"#.into(),
        r#"select(due) | parseTimestamp("yyyy-MM-dd HH:mm:ss VV", field=due)"#.into(),
        r#"select(due) | parseTimestamp("yyyy-MM-dd HH:mm:ss z", field=due)"#.into(),
        r#"select(due) | parseTimestamp("yyyy-MM-dd HH:mm:ss O", field=due)"#.into(),
        r#"select(due) | parseTimestamp("dd/MMM/yyyy:HH:mm:ss Z", field=due)"#.into(),
    ] {
        assert_eq!(
            check(&query).outcome,
            Outcome::Ready,
            "{query}: {:?}",
            check(&query).diagnostics
        );
    }
}

#[test]
fn substring_positions_count_from_the_start() {
    for (query, rewrite) in [
        (
            "tail := text:substring(name, begin=-3)",
            "For the last 3 characters, write begin=text:length(name) - 3.",
        ),
        (
            "text:substring(string=name, begin=-1, as=last)",
            "For the last character, write begin=text:length(name) - 1.",
        ),
        (
            "head := text:substring(name, begin=0, end=-2)",
            "To leave out the last 2 characters, write end=text:length(name) - 2.",
        ),
        (
            "test(text:substring(lower(name), begin=-4) == \".exe\")",
            "write begin=text:length(lower(name)) - 4.",
        ),
        (
            "part := text:substring(name, begin=5, end=3)",
            "For a length of 3, write end=8.",
        ),
        (
            "part := text:substring(name, begin=2, end=2)",
            "For a length of 2, write end=4.",
        ),
        (
            "part := text:substring(name, begin=0, end=0)",
            "end is a position, not a length.",
        ),
    ] {
        diagnosed(query, "CQL_SUBSTRING_POSITION", Outcome::NeedsFix);
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SUBSTRING_POSITION" && d.message.ends_with(rewrite)),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "short := text:substring(name, end=40)",
        "text:substring(name, begin=0, end=40, as=short)",
        "case { kind=a | short := text:substring(name, end=40); * }",
    ] {
        diagnosed(query, "CQL_SUBSTRING_LENGTH", Outcome::Ready);
        assert!(
            check(query)
                .diagnostics
                .iter()
                .any(|d| d.message.contains(r#"format("%.40s", field=name)"#)),
            "{query}"
        );
    }
    for query in [
        "part := text:substring(name, begin=2, end=8)",
        "groupBy(name) | part := text:substring(name, begin=2, end=8) | groupBy(part)",
        "groupBy(name) | text:substring(name, begin=2, as=part) | part=* | count()",
        "tail := text:substring(name, begin=text:length(name) - 3)",
        "short := if(text:length(name) > 40, then=text:substring(name, end=40), else=name)",
        "test(text:substring(name, end=2) == \"ab\")",
        r#"short := format("%.40s", field=name)"#,
    ] {
        let result = check(query);
        assert!(
            result.outcome == Outcome::Ready
                && !result
                    .diagnostics
                    .iter()
                    .any(|d| d.code.starts_with("CQL_SUBSTRING_")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

/// The one report of `code`, or None if the query is ready without it.
fn reported(query: &str, code: &str) -> Option<String> {
    let result = check(query);
    let mut messages = result
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .map(|d| d.message.clone())
        .collect::<Vec<_>>();
    assert!(messages.len() < 2, "{query}: {messages:?}");
    let expected = if messages.is_empty() {
        Outcome::Ready
    } else {
        Outcome::NeedsFix
    };
    assert_eq!(
        result.outcome, expected,
        "{query}: {:?}",
        result.diagnostics
    );
    messages.pop()
}

#[test]
fn conversion_units_need_the_prefixes_that_the_function_reads() {
    for (arguments, advice) in [
        ("from=B, to=KB", "Write to=\"kB\"."),
        ("from=bytes, to=gb", "Write to=\"GB\"."),
        ("from=\"Kb\", to=\"mb\"", "Write from=\"kb\" and to=\"MB\"."),
        ("from=B, to=Kilobytes", "Write to=\"kB\"."),
        ("from=B, to=\"mib\"", "Write to=\"MiB\"."),
        ("from=ms, to=min", "as in minutes := size / 60000."),
        ("from=s, to=hours", "as in hours := size / 3600."),
        ("from=m, to=s", "as in seconds := size * 60."),
        ("to=days", "as in minutes := seconds / 60."),
        (
            "from=packets, to=k",
            "Add unit=\"packets\" and write to=\"kpackets\".",
        ),
    ] {
        let query = format!("unit:convert(size, {arguments})");
        let message = reported(&query, "CQL_UNIT_PREFIX");
        assert!(
            message.as_ref().is_some_and(|m| m.ends_with(advice)),
            "{query}: {message:?}"
        );
    }
    for arguments in [
        "from=B, to=kB",
        "from=B, to=kilobytes",
        "from=B, to=\"GiB\"",
        "from=\"KiB\", to=\"MiB\"",
        "from=\"Mbit\", to=\"Gbit\"",
        "from=ms, to=s",
        "from=us, to=ms",
        "from=kB, to=B, binary=true",
        "to=k",
        "to=\"M\"",
        "from=packets, to=kpackets, unit=\"packets\"",
    ] {
        let query = format!("unit:convert(size, {arguments})");
        assert_eq!(reported(&query, "CQL_UNIT_PREFIX"), None, "{query}");
    }
    let note = check("unit:convert(size, from=B, to=MB, binary=true)");
    assert_eq!(note.outcome, Outcome::Ready);
    assert!(
        note.diagnostics.iter().any(|d| d.code == "CQL_UNIT_PREFIX"
            && d.severity == Severity::Info
            && d.message.ends_with("write to=\"MiB\".")),
        "{note:?}"
    );
}

#[test]
fn a_prefix_needs_no_dot_where_the_function_adds_one() {
    for (query, form) in [
        (r#"kvParse(note, as="kv.")"#, r#"as="kv""#),
        (r#"kvParse(note, prefix="kv.")"#, r#"as="kv""#),
        (r#"parseUrl(link, as="part.")"#, r#"as="part""#),
        (r#"parseUri(link, prefix="part.")"#, r#"prefix="part""#),
        (r#"parseXml(note, prefix="xml.")"#, r#"prefix="xml""#),
        (r#"asn(src, as="net.") | net.org=*"#, r#"as="net""#),
        (r#"ipLocation(src, as="place.")"#, r#"as="place""#),
        (
            r#"sort(tide, limit=max) | neighbor([dock], prefix="before.")"#,
            r#"prefix="before""#,
        ),
        (r#"kvParse(note, as="app.kv.")"#, r#"as="app.kv""#),
    ] {
        diagnosed(query, "CQL_PREFIX_DOT", Outcome::NeedsFix);
        let message = reported(query, "CQL_PREFIX_DOT").unwrap();
        assert!(message.contains(&format!("Write {form}.")), "{message}");
        let plain = query.replace(".\")", "\")");
        assert_eq!(reported(&plain, "CQL_PREFIX_DOT"), None, "{plain}");
    }
    for query in [
        r#"kvParse(note, as="kv.") | groupBy(kv..user, limit=max)"#,
        r#"parseJson(note, prefix="user.")"#,
        r#"parseCEF(note, prefix="ext.", headerprefix="head.", labelprefix="label.")"#,
        r#"parseLEEF(note, prefix="ext.")"#,
    ] {
        assert_eq!(reported(query, "CQL_PREFIX_DOT"), None, "{query}");
    }
}

#[test]
fn percentiles_count_to_one_hundred() {
    for (values, corrected) in [("0.95", "[95]"), ("0.5, 0.999", "[50, 99.9]")] {
        let query = format!("percentile(wait, percentiles=[{values}])");
        let message = reported(&query, "CQL_PERCENTILE_FRACTION");
        assert!(
            message.as_ref().is_some_and(|m| m.contains(corrected)),
            "{query}: {message:?}"
        );
    }
    for values in ["95", "0.5, 50, 99.5", "0, 100", "1"] {
        let query = format!("percentile(wait, percentiles=[{values}])");
        assert_eq!(reported(&query, "CQL_PERCENTILE_FRACTION"), None, "{query}");
    }
}

#[test]
fn chart_units_convert_values() {
    for (unit, effect) in [
        ("ms", "multiplies every value by 1000000."),
        ("milliseconds", "multiplies every value by 1048576."),
        ("percent", "multiplies every value by 1000000000000."),
        ("GB", "multiplies every value by 1000000000."),
        ("bytes to MB", "multiplies every value by 1000000."),
        (
            "B/bucket to MB/bucket",
            "multiplies every value by 1000000.",
        ),
        ("/span to K/span", "multiplies every value by 1000."),
        (
            "events/bucket to 1000 events/bucket",
            "multiplies every value by 1000.",
        ),
        ("MB/bucket to KB/bucket", "divides every value by 1000."),
        ("ms to s", "divides every value by 1000000."),
        ("messages to messages/s", "Use a name such as events"),
        (
            "events/bucket to messages/s",
            "divides every value by 1000000.",
        ),
        ("bytes to kilobytes/day", "divides every value by 1024."),
        ("bytes to TB/day", "does not read the prefix T"),
    ] {
        for function in ["timeChart", "bucket"] {
            let query = format!("{function}(span=1h, function=sum(size), unit=\"{unit}\")");
            let message = reported(&query, "CQL_CHART_UNIT");
            if unit == "messages to messages/s" {
                // The factor stands on both sides, so the values stay right.
                assert_eq!(message, None, "{query}");
                continue;
            }
            assert!(
                message
                    .as_ref()
                    .is_some_and(|m| m.starts_with(function) && m.contains(effect)),
                "{query}: {message:?}"
            );
        }
    }
    for unit in [
        "events",
        "count",
        "%",
        "s",
        "TB",
        "MB/s",
        "events/minute",
        "bytes to MB/day",
        "bytes/bucket to Mbytes/hour",
        "bytes/span to Mi bytes/day",
        "bytes/bucket to megabytes/day",
        "events/sec to Ki/day",
        "1/sec to 1/min",
    ] {
        let query = format!("timeChart(span=1h, function=sum(size), unit=\"{unit}\")");
        assert_eq!(reported(&query, "CQL_CHART_UNIT"), None, "{query}");
    }
    let query = "timeChart(span=1h, function=[count(), avg(wait)], unit=[\"events/s\", \"ms\"])";
    assert!(reported(query, "CQL_CHART_UNIT").is_some());
    let query = "timeChart(span=1h, function=sum(size, as=total)) | total := total / 1000000";
    assert_eq!(reported(query, "CQL_CHART_UNIT"), None);
}

#[test]
fn filters_need_a_text_that_the_function_writes() {
    let hour = "hour := formatTime(\"%H\", field=@timestamp) | ";
    let day = "day := time:dayOfWeek(@timestamp) | ";
    let lower = "lower(user, as=name) | ";
    for (before, filter, advice) in [
        (hour, "hour = 9", "Write 09 here."),
        (hour, "hour != 9", "Write 09 here."),
        (
            hour,
            "hour = 24",
            "from 0 to 23, so this filter never matches 24.",
        ),
        (
            hour,
            "in(hour, values=[22, 23, 0, 1])",
            "Write 22, 23, 00, 01 here.",
        ),
        (hour, "hour = 7 or hour = 8", "Write 07, 08 here."),
        (
            hour,
            "hour match { 9 => part := \"early\"; * => part := \"late\" }",
            "Write 09 here.",
        ),
        (
            hour,
            "case { hour = 9 | part := \"early\"; * | part := \"late\" }",
            "Write 09 here.",
        ),
        (
            "time:hour(@timestamp) | host=* | n := 1 | ",
            "_hour = \"09\"",
            "Write 9 here.",
        ),
        (
            "formatTime(\"%d\", field=@timestamp, as=date) | ",
            "date = 1",
            "Write 01 here.",
        ),
        (
            day,
            "day = 0",
            "to 7 (Sunday), so this filter never matches 0.",
        ),
        (day, "not in(day, values=[0, 6])", "never matches 0."),
        (lower, "name = \"Kim\"", "Write kim here."),
        (
            lower,
            "in(name, values=[\"Kim\", \"root\"])",
            "Write kim, root here.",
        ),
        (
            "name := upper(user) | ",
            "name = \"kim\"",
            "Write KIM here.",
        ),
    ] {
        let query = format!("{before}{filter}");
        let message = reported(&query, "CQL_TEXT_NEVER_WRITTEN");
        assert!(
            message.as_ref().is_some_and(|m| m.ends_with(advice)),
            "{query}: {message:?}"
        );
    }
    for (before, filter) in [
        (hour, "hour = \"09\""),
        (hour, "in(hour, values=[22, 23, 00, 01])"),
        (hour, "hour < 6"),
        (hour, "hour = 1*"),
        (hour, "hour = \"\""),
        (hour, "hour := 9 | hour = 9"),
        (
            hour,
            "default(field=hour, value=\"none\") | hour = \"none\"",
        ),
        ("hour := time:hour(@timestamp) | ", "hour = 9"),
        ("time:hour(@timestamp, as=other) | ", "hour = \"09\""),
        (day, "in(day, values=[6, 7])"),
        (
            "day := time:dayOfWeekName(@timestamp) | ",
            "in(day, values=[\"Saturday\", \"Sunday\"])",
        ),
        (lower, "name = kim"),
        (lower, "name = /Kim/i"),
        (lower, "in(name, values=[\"Kim\"], ignoreCase=true)"),
        (
            lower,
            "groupBy([host], function=max(size, as=name)) | name = \"Kim\"",
        ),
    ] {
        let query = format!("{before}{filter}");
        assert_eq!(reported(&query, "CQL_TEXT_NEVER_WRITTEN"), None, "{query}");
    }
}

#[test]
fn field_and_literal_advice_respects_a_selected_map() {
    use cqlmatic::{
        contracts::EnvironmentId,
        environment::{Pack, PackData},
    };
    use serde_json::json;

    let target: EnvironmentId = serde_json::from_value(json!({
        "cloud": "us1", "tenant": "0".repeat(32), "view": "all"
    }))
    .unwrap();
    let window = "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z";
    let mut data = PackData::default();
    data.provenance.push(json!({
        "id": "prov:example", "source_type": "ngsiem-api", "canonical_source": "synthetic",
        "retrieved_at": "2026-01-09T00:00:00Z", "redaction_status": "none",
        "coverage_status": "complete", "observation_window": window
    }));
    data.sources.push(json!({
        "id": "env:repo:example", "kind": "repo", "name": "example",
        "selectors": {"repo": "example"}, "inventory_status": "observed-only",
        "evidence": {"observed": true}, "provenance_ids": ["prov:example"]
    }));
    for name in [
        "6d",
        "null",
        "route",
        "depot",
        "503",
        "2031-04-19",
        "6",
        "CPU*",
    ] {
        data.fields.push(json!({
            "id": format!("env:field:example:{name}"), "source_id": "env:repo:example",
            "path": name, "data_type": "string", "is_tag": false,
            "evidence_kind": "observed", "coverage": {"observed": true},
            "observation_window": window, "provenance_ids": ["prov:example"]
        }));
    }
    let pack = Pack::new(target, "2026-01-10T00:00:00Z".into(), data).unwrap();
    let against_map = |query| {
        app::check(
            CheckRequest {
                schema_version: 1,
                id: None,
                query,
                parameters: Default::default(),
                context: Context::default(),
            },
            Some(&pack),
        )
    };
    let check = |stage| against_map(format!("#repo=example | {stage}"));
    for query in [
        "retention := 6d",
        "test(route == null)",
        "503 = warn",
        r#"parseTimestamp("yyyy-MM-dd", field="2031-04-19")"#,
        r#"communityId(sourceip=route, destinationip=depot, proto=6)"#,
        r#"concat(["depot"], as=depots)"#,
        r#"sum("CPU*")"#,
        r#"rename(field="CPU*", as=cpu) | sum(cpu)"#,
        r#"drop("CPU*") | count()"#,
    ] {
        let report = check(query);
        assert_eq!(
            report.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            report.diagnostics
        );
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_QUOTED_FIELD")
        );
    }
    let mixed = check(r#"select(["CPU*", "Memory*"])"#);
    assert_eq!(mixed.outcome, Outcome::NeedsFix, "{:?}", mixed.diagnostics);
    assert!(
        mixed
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_STAR_FIELD" && d.message.contains("Memory*"))
    );
    let outside = against_map(r#"#repo=elsewhere | sum("CPU*")"#.into());
    assert!(
        outside
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_STAR_FIELD")
    );
    let report = check(r#"concat(["depot", "missingName"], as=depots)"#);
    assert_eq!(report.outcome, Outcome::NeedsFix);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNMAPPED_FIELD"
                && d.severity == Severity::Warning
                && d.message.contains("reads")
                && d.message.contains("missingName"))
    );
}

#[test]
fn star_in_a_field_name_argument_is_not_an_all_fields_selector() {
    for query in [
        "select(*)",
        "select([*])",
        r#"select(["*"])"#,
        "table(*)",
        "table([*])",
        r#"select(["aisle*"])"#,
        r#"table(["aisle*", warehouse])"#,
        "selectLast(*)",
        "count(*)",
        "count(field=*)",
        "count(field=*, as=?{metric=n})",
        "select([?{projection=warehouse}, *])",
        r#"join(query={select(warehouse)}, field=warehouse, include=["aisle*"])"#,
        r#"join(query={"aisle*" := 1 | groupBy(warehouse)}, field=warehouse, include=["aisle*"])"#,
        r#""aisle*" := 1 | join(query={select(warehouse)}, field=warehouse, include=["aisle*"])"#,
        "groupBy(*)",
        "sort(*)",
        "stats(collect(*))",
        "drop(*)",
        r#"drop(["aisle*"])"#,
        r#"drop([*], mode=glob)"#,
        r#"writeJson("*", as=payload)"#,
        "hash(*)",
        "label := concat(*)",
        r#"format("%s", field=*)"#,
        "max(*)",
        "top(*)",
        "count(field=*, distinct=true)",
        "default(field=*, value=unknown)",
        "lower(*)",
        r#"replace("needle", field=*, with="replacement")"#,
        r#"readFile("assets.csv", include=*)"#,
        "join(query={select([warehouse, region])}, field=warehouse, include=*)",
        r#"defineTable(name="atlas", query={select([warehouse, region])}, include=*) | match(atlas, field=warehouse, include=*)"#,
        r#"defineTable(name="atlas", query={select([warehouse, region])}, include=*) | match(atlas, field=warehouse, include=[*])"#,
        "groupBy(warehouse, function=selectLast(*))",
        "groupBy(warehouse, function=collect(*))",
    ] {
        diagnosed(query, "CQL_STAR_FIELD", Outcome::NeedsFix);
    }
    let count = check("count(*)");
    assert!(
        count
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_STAR_FIELD" && d.message.contains("Use count()"))
    );
    for query in [
        "warehouse=*",
        "select(?{projection=*})",
        "select([warehouse, ?{projection=*}])",
        "select(warehouse, ?{projection=*})",
        r#"remoteTable(connection=remote, name=atlas, query={count()}, include=*) | readFile(atlas)"#,
        r#"join(query={"aisle*" := 1 | warehouse:=1}, field=warehouse, include=["aisle*"])"#,
        r#"join(query={"aisle*" := 1 | tail(5)}, field=warehouse, include=["aisle*"])"#,
        r#"wildcard(pattern="*", field=warehouse)"#,
        "count()",
        r#"writeJson(field=warehouse, as=payload)"#,
        r#"writeJson(field=["devices[*].label"], as=payload)"#,
        r#"parseJson(field=payload, exclude="devices[*].label")"#,
        r#"lowercase(field="*")"#,
        "selectFromMax(@timestamp, include=[warehouse])",
        r#"defineTable(name="atlas", query={select([warehouse, region])}, include=*) | match(atlas, field=warehouse, include=[region])"#,
        r#""*" := 1 | select("*")"#,
    ] {
        let report = check(query);
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_STAR_FIELD"),
            "{query}: {:?}",
            report.diagnostics
        );
    }
}

#[test]
fn a_list_with_two_multirow_functions_warns() {
    for query in [
        "[top(route), top(dock)]",
        "groupBy(route, function=[top(dock), top(tide, limit=3)], limit=max)",
        "[groupBy(route), groupBy(dock)]",
        "groupBy(route, function=[table([dock]), sort(depth), count()], limit=max)",
        "groupBy(route, function=session(maxpause=1h, function=[top(dock), top(tide)]), limit=max)",
        "[head(3), {dock=* | tail(5)}]",
        "[{bucket(span=1d)}, groupBy(dock, function=count(as=calls))]",
        "[{dock=* | bucket(span=1d)}, top(route)]",
        "[stats(bucket(span=1d)), top(route)]",
        "groupBy(route, function=[{state=open | hits := top(dock)}, {state=shut | misses := top(tide)}], limit=max)",
    ] {
        diagnosed(query, "CQL_PAIRED_ROWS", Outcome::NeedsFix);
    }
    for (query, shared) in [
        ("[top(route), top(dock)]", true),
        ("[top(route, as=calls), top(dock, as=visits)]", false),
    ] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| {
                d.code == "CQL_PAIRED_ROWS"
                    && d.message.contains("with another name for '_count'") == shared
            }),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    // A subquery is named after its last aggregate, wherever that stands.
    for (query, start) in [
        (
            "[{hits := top(dock)}, {top(tide) | rename(_count, as=misses)}]",
            "top() and top() each return several rows",
        ),
        (
            "[{groupBy(dock, limit=max) | sort(_count, limit=5)}, top(tide, as=hits)]",
            "sort() and top() each return several rows",
        ),
        (
            "[{tail(1) | rename(dock, as=last)}, {sort(tide, limit=1) | rename(dock, as=last)}]",
            "tail() and sort() each return every field of an event",
        ),
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.starts_with(start)),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "[top(route, limit=1, as=calls), top(dock, limit=1, as=visits)]",
        "groupBy(route, function=[{calls := top(dock, limit=1)}, {visits := top(tide, limit=1)}], limit=max)",
        "groupBy(route, function=[{calls := count()}, {visits := top(dock)}], limit=max)",
        "[count(as=total), groupBy(dock, limit=max)]",
        "groupBy(route, function=[top(dock), collect(tide)], limit=max)",
        "groupBy(route, function=[sum(depth, as=total), sort(depth, limit=max)], limit=max)",
        "groupBy(route, function=[{sort(depth, limit=2) | sum(depth, as=two)}, top(dock)], limit=max)",
        "[{bucket(span=1d) | count(as=days)}, top(dock)]",
        "[groupBy(route)]",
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
fn a_list_without_aggregates_is_not_called_a_list_of_rows() {
    let result = check("[lower(route), lower(dock)]");
    assert_eq!(result.outcome, Outcome::Invalid);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_PAIRED_ROWS"),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn two_values_for_one_field_empty_the_row_of_a_list() {
    for (query, form) in [
        (
            "groupBy(route, function=[count(), collect(dock), tail(1)], limit=max)",
            "{collect(dock) | dock_all := rename(dock)}",
        ),
        (
            "groupBy(route, function=[collect([dock, tide]), sort(depth, limit=1)], limit=max)",
            "{collect([dock, tide]) | rename([[dock, dock_all], [tide, tide_all]])}",
        ),
        (
            "groupBy(route, function=[selectLast([dock]), head(1)], limit=max)",
            "{selectLast([dock]) | dock_last := rename(dock)}",
        ),
        (
            "groupBy(route, function=[top(dock, limit=1), tail(1)], limit=max)",
            "{top(dock, limit=1) | dock_top := rename(dock)}",
        ),
        (
            "groupBy(route, function=[{tide=* | collect(dock)}, tail(1)], limit=max)",
            "| collect(dock) | dock_all := rename(dock)}",
        ),
        (
            r#"groupBy(route, function=[collect("pier name"), tail(1)], limit=max)"#,
            r#"rename([["pier name", "pier name_all"]])"#,
        ),
        (
            "groupBy(route, function=[max(depth, as=depth), sort(depth, limit=1)], limit=max)",
            "max(depth, as=depth_max)",
        ),
        (
            "[sum(depth, as=depth), sort(depth, limit=max)]",
            "sum(depth, as=depth_sum)",
        ),
        (
            "groupBy(route, limit=max) | [count(), sort(_count, limit=max)]",
            "count(as=total)",
        ),
        (
            "groupBy(route, function=sum(depth), limit=max) | [sum(_sum), sort(_sum, limit=max)]",
            "sum(_sum, as=total)",
        ),
        ("[head(1), tail(1)]", "last := rename(value)"),
        (
            "groupBy(route, function=[sort(depth, limit=1), tail(1)], limit=max)",
            "last := rename(value)",
        ),
        (
            "bucket(span=1h, function=[count(as=n), sum(depth, as=n)])",
            "'n'",
        ),
        (
            "timeChart(span=1h, function=[count(as=n), sum(depth, as=n)])",
            "'n'",
        ),
        (
            "groupBy(route, function=session(maxpause=1h, function=[collect(dock), tail(1)]), limit=max)",
            "{collect(dock) | dock_all := rename(dock)}",
        ),
    ] {
        diagnosed(query, "CQL_ALIAS_COLLISION", Outcome::NeedsFix);
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| {
                d.code == "CQL_ALIAS_COLLISION"
                    && d.message.contains(form)
                    && d.message.contains("comes back without values")
            }),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "groupBy(route, function=[count(), {collect(dock) | dock_all := rename(dock)}, tail(1)], limit=max)",
        "groupBy(route, function=[{collect([dock, tide]) | rename([[dock, dock_all], [tide, tide_all]])}, sort(depth, limit=1)], limit=max)",
        "[{selectFromMin(@timestamp, include=[dock]) | first := rename(dock)}, {selectFromMax(@timestamp, include=[dock]) | last := rename(dock)}]",
        // The copy of a grouping key and two copies of one event agree.
        "groupBy(route, function=[collect(route), tail(1)], limit=max)",
        "groupBy(route, function=[selectLast([dock]), tail(1)], limit=max)",
        "groupBy(route, function=[selectFromMax(@timestamp, include=[dock]), tail(1)], limit=max)",
        "groupBy(route, function=[selectFromMin(depth, include=[dock]), sort(depth, order=asc, limit=1)], limit=max)",
        "[min(@timestamp, as=first), max(@timestamp, as=last), tail(1)]",
        "groupBy(route, function=[{dock=* | count(as=docked)}, tail(1)], limit=max)",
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
fn a_copied_name_collides_when_the_events_hold_the_field() {
    let lists = [
        "groupBy(route, function=[collect([dock, calls]), calls := count()], limit=max)",
        "groupBy(route, function=[count(as=calls), selectLast([dock, calls])], limit=max)",
        "bucket(span=1h, field=route, function=[selectFromMax(tide, include=[dock, calls]), calls := count()], limit=500)",
        "[{dock=* | collect([dock, calls])}, count(as=calls)]",
        "groupBy(route, function=[collect([dock, calls]), {calls := tide * 2 | sum(calls, as=calls)}], limit=max)",
        "groupBy(route, function={dock=* | [collect([dock, calls]), calls := count()]}, limit=max)",
    ];
    for list in lists {
        // Nothing before the list shows the field, or an earlier step removed it.
        for query in [list, &format!("calls := 1 | drop([calls]) | {list}")] {
            let result = check(query);
            assert_eq!(
                result.outcome,
                Outcome::Ready,
                "{query}: {:?}",
                result.diagnostics
            );
            assert!(
                result.diagnostics.iter().any(|d| {
                    d.code == "CQL_COPIED_OUTPUT" && d.message.contains("Remove 'calls' from ")
                }),
                "{query}: {:?}",
                result.diagnostics
            );
        }
        for step in [
            "calls := 1",
            "eval(calls=1)",
            "calls > 5",
            "note = /(?<calls>\\d+)/",
            r#"regex("(?<calls>\\d+)", field=note)"#,
            r#"match(file="docks.csv", field=dock, include=[calls])"#,
        ] {
            diagnosed(
                &format!("{step} | {list}"),
                "CQL_ALIAS_COLLISION",
                Outcome::NeedsFix,
            );
        }
    }
    let after_groups =
        "groupBy([route, dock, tide], limit=max) | [count(as=calls), collect([route, calls])]";
    diagnosed(after_groups, "CQL_COPIED_OUTPUT", Outcome::Ready);
    for query in [
        "groupBy([route, calls], limit=max) | [count(as=calls), collect([route, calls])]",
        "[collect([dock, tide]), max(tide, as=peak), count(as=tide)]",
        "[collect(tide), sum(tide, as=tide)]",
        "tide > 5 | groupBy(route, function=[tail(1), count(as=tide)], limit=max)",
        "groupBy(route, function=[tail(1), max(tide, as=peak), count(as=tide)], limit=max)",
        // Every event holds a time.
        "[selectLast([tide, @timestamp]), min(tide, as=@timestamp)]",
    ] {
        diagnosed(query, "CQL_ALIAS_COLLISION", Outcome::NeedsFix);
    }
    // The name in the table belongs to another pipeline.
    for query in [
        r#"defineTable(query={#type=beta | groupBy(dock, function=count(as=calls), limit=max)}, name="seen", include=[dock, calls])
| #type=alpha | match(table="seen", field=dock, include=[dock]) | groupBy(route, function=[tail(1), count(as=calls)], limit=max)"#,
        "calls := 1 | join(query={#type=beta | groupBy(dock, function={tide=* | [collect([route, calls]), count(as=calls)]}, limit=max)}, field=dock, include=[route])",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    }
}

#[test]
fn the_only_field_that_a_function_copies_is_one_of_the_events() {
    for query in [
        "groupBy(route, function=[collect(calls), count(as=calls)], limit=max)",
        "[{dock=* | collect(calls)}, count(as=calls)]",
        "groupBy(route, function=[collect(calls), count(as=calls), tail(1)], limit=max)",
        "bucket(span=1h, field=route, function=[selectFromMax(tide, include=[calls]), calls := count()], limit=500)",
        "groupBy(route, function=[top(calls, limit=1, as=times), count(as=calls)], limit=max)",
    ] {
        diagnosed(query, "CQL_ALIAS_COLLISION", Outcome::NeedsFix);
        diagnosed(
            &format!("calls := 1 | drop([calls]) | {query}"),
            "CQL_DROPPED_FIELD",
            Outcome::NeedsFix,
        );
    }
}

#[test]
fn a_function_still_reads_the_fields_that_it_needs() {
    for query in [
        "groupBy(route, limit=max) | [count(as=total), selectFromMax(total, include=[route, total])]",
        "groupBy(route, limit=max) | [top(total, limit=1, as=times), count(as=total)]",
        "drop(total) | [collect([route, total]), {total=* | count(as=total)}]",
        "drop(total) | [collect([route, total]), {share := total / 2 | count(as=total)}]",
        "drop(total) | [collect([route, total]), {sort(total, limit=1) | count(as=total)}]",
        "drop(total) | [collect([route, total]), sum(total, as=total)]",
    ] {
        diagnosed(query, "CQL_DROPPED_FIELD", Outcome::NeedsFix);
    }
    // The first stage has no such field, and no function needs it.
    let query =
        "groupBy(route, limit=max) | [{route=* | collect([route, calls])}, count(as=calls)]";
    diagnosed(query, "CQL_COPIED_OUTPUT", Outcome::Ready);
}

#[test]
fn a_subquery_in_a_list_shows_which_fields_the_events_hold() {
    for query in [
        "groupBy(route, function=[collect([dock, tide]), {tide := sum(tide)}], limit=max)",
        "groupBy(route, function=[collect([dock, tide]), {tide > 1 | count(as=tide)}], limit=max)",
        "groupBy(route, function=[collect([dock, tide]), {twice := tide * 2 | count(as=tide)}], limit=max)",
        "groupBy(route, function=[collect([dock, tide]), {sort(tide, limit=3) | count(as=tide)}], limit=max)",
        "groupBy(route, function=[collect([dock, tide]), stats(max(tide, as=tide))], limit=max)",
        "calls := 5 | groupBy(route, function={dock=* | [collect([dock, calls]), calls := count()]}, limit=max)",
        // The value comes from the chosen event, whatever the later steps leave out.
        "[collect(dock), {sort(tide, limit=1) | select([dock, tide])}]",
        "dock=* | [collect(dock), {sort(tide, limit=1) | drop(tide)}]",
        "dock=* | [collect(dock), {sort(tide, limit=1) | rename(tide, as=height)}]",
        "[collect(dock), {tide=* | tail(1) | table([dock, tide])}]",
        "[collect(dock), {sort(tide, limit=1) | pier := dock | select([pier]) | rename(pier, as=dock)}]",
        "[collect(dock), {tail(1) | case { tide > 5 | rename(dock, as=high); * }}]",
        "[{sort(tide, limit=1) | tide := tide / 1024}, sort(tide, limit=1)]",
        "tide=* | [{tail(1) | drop(tide)}, tail(1), count(as=tide)]",
        "[{tail(1) | case { tide > 5 | last := dock; * | last := pier }}, {tail(1) | last := dock}]",
        "[{tail(1) | case { tide > 5 | last := dock; * | last := pier }}, {tail(1) | case { tide > 5 | last := dock; * | last := pier } | last := dock}]",
        "[collect(dock), {tail(1) | case { tide > 5 | select([tide]); * }}]",
        "groupBy(route, function=[collect([dock, tide]), {case { tide > 1; dock=north } | count(as=tide)}], limit=max)",
    ] {
        diagnosed(query, "CQL_ALIAS_COLLISION", Outcome::NeedsFix);
    }
    for query in [
        "groupBy(route, function=[collect([dock, tide]), {tide > 1 | count(as=above)}], limit=max)",
        "[collect(dock), {sort(tide, limit=1) | select([dock, tide]) | winner := rename(dock)}]",
        "[collect(dock), {sort(tide, limit=1) | select([tide])}]",
        "[collect(dock), {sort(tide, limit=1) | drop(dock)}]",
        "[collect(dock), {sort(tide, limit=1) | rename(dock, as=last)}]",
        "[collect(dock), {pier := dock | selectLast([pier])}]",
        "[collect(dock), {tail(1) | case { tide > 5 | rename(dock, as=high); * | rename(dock, as=low) }}]",
        "groupBy(route, function=[{tail(1) | state match { open => rename(dock, as=last_open); * => rename(dock, as=last_other) }}, collect(dock)], limit=max)",
        "[collect(dock), {tail(1) | case { tide > 5 | select([tide]); * | select([depth]) }}]",
        "calls := 5 | groupBy(route, function={drop(calls) | [tail(1), calls := count()]}, limit=max)",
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
fn a_filter_for_events_without_a_field_proves_that_nothing_collides() {
    for step in ["total!=*", "!total=*", "not total=*", "dock=* and total!=*"] {
        let list = "[count(as=total), sort(dock, limit=max)]";
        let result = check(&format!("{step} | {list}"));
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{step}: {:?}",
            result.diagnostics
        );
        for later in ["total := 5", "default(field=total, value=0)"] {
            diagnosed(
                &format!("{step} | {later} | {list}"),
                "CQL_ALIAS_COLLISION",
                Outcome::NeedsFix,
            );
        }
    }
}

#[test]
fn two_choices_of_one_event_need_the_same_order() {
    for query in [
        "[sort(depth, order=[asc], limit=1), sort(depth, order=[desc], limit=1)]",
        "[sort(depth, order=ascending, limit=1), sort(depth, order=desc, limit=1)]",
        "[sort(depth, reverse=false, limit=1), sort(depth, reverse=true, limit=1)]",
        "[sort(depth, type=number, limit=1), sort(depth, type=string, limit=1)]",
        "[selectFromMin(depth, include=[dock]), sort(depth, order=desc, limit=1)]",
        "[tail(1), sort(depth, limit=1)]",
    ] {
        diagnosed(query, "CQL_ALIAS_COLLISION", Outcome::NeedsFix);
    }
    for query in [
        "[selectLast([dock]), {tail(1)}]",
        "[selectFromMin(depth, include=[dock]), sort(depth, order=[asc], limit=1)]",
        "[selectFromMin(depth, include=[dock]), sort(depth, order=Ascending, limit=1)]",
        "[selectFromMax(depth, include=[dock]), sort(depth, reverse=true, limit=1)]",
        "[selectFromMin(depth, include=[dock]), sort(depth, reverse=false, limit=1)]",
        "[selectFromMax(depth, include=[dock]), sort(depth, type=number, limit=1)]",
        "[tail(1), sort(@timestamp, limit=1)]",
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
fn equal_values_for_one_field_keep_the_row() {
    for query in [
        "groupBy(route, function=[count(), count()], limit=max)",
        "[count(as=calls), calls := count()]",
        "groupBy(route, function=[collect([dock, tide]), collect([tide])], limit=max)",
        "groupBy(route, function=[selectLast([dock, tide]), selectLast(tide)], limit=max)",
        "groupBy(route, function=[session(maxpause=30m, function=count(as=calls)), max(wait, as=longest)], limit=max)",
        "[table([dock, depth], sortby=depth, limit=1), sort(depth, limit=1)]",
        "[{tail(1) | rename(dock, as=last)}, {tail(1) | select([dock]) | rename(dock, as=last)}]",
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
        "groupBy(route, function=[count(), count(dock)], limit=max)",
        "[count(as=calls), {tide > 5 | calls := count()}]",
        "groupBy(route, function=[collect([dock, tide]), collect([tide], limit=2)], limit=max)",
        "groupBy(route, function=[selectLast([dock, tide]), selectFromMax(tide, include=[tide])], limit=max)",
        "[max(depth, as=depth), sort(depth, limit=1)]",
        "groupBy(route, function=[session(maxpause=30m, function=count(as=calls)), max(wait, as=_duration)], limit=max)",
    ] {
        diagnosed(query, "CQL_ALIAS_COLLISION", Outcome::NeedsFix);
    }
}

#[test]
fn one_event_or_one_group_gives_one_row() {
    for query in [
        "top(dock, limit=1) | [table([dock]), table([_count])]",
        "head(1) | [collect(dock), tail(1)]",
        "head(1) | [sort(depth, limit=1), tail(1)]",
        "groupBy(route, function={sort(tide, limit=1) | [collect(dock), tail(1)]}, limit=max)",
        "groupBy(route, function=[groupBy(route, function=count(as=calls)), top(dock, as=hits)], limit=max)",
        "groupBy(route, function=[top(route, as=calls), top(dock, as=hits)], limit=max)",
        "groupBy(route, function=[{dock=* | groupBy(route, function=count(as=calls))}, top(dock, as=hits)], limit=max)",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for (query, code) in [
        (
            "top(dock) | [table([dock]), table([_count])]",
            "CQL_PAIRED_ROWS",
        ),
        ("head(2) | [collect(dock), tail(1)]", "CQL_ALIAS_COLLISION"),
        (
            "dock=* | head(1) | [count(as=dock), tail(1)]",
            "CQL_ALIAS_COLLISION",
        ),
        (
            "groupBy(route, function=[groupBy(route, function=table([tide])), top(dock)], limit=max)",
            "CQL_PAIRED_ROWS",
        ),
        (
            "groupBy(route, function=[{route := dock | groupBy(route, function=count(as=calls))}, top(tide, as=hits)], limit=max)",
            "CQL_PAIRED_ROWS",
        ),
    ] {
        diagnosed(query, code, Outcome::NeedsFix);
    }
}

#[test]
fn a_suggested_name_is_free() {
    for (query, old) in [
        (
            "[collect([#event.module, event.module]), tail(1)]",
            "collect([#event.module, event.module])",
        ),
        (
            "[collect([@timestamp, timestamp]), tail(1)]",
            "collect([@timestamp, timestamp])",
        ),
        ("dock_all=* | [collect(dock), tail(1)]", "collect(dock)"),
        (
            "[collect(dock), {tail(1) | case { tide > 5 | rename(dock, as=high); * }}]",
            "collect(dock)",
        ),
        (
            "[{sort(tide, limit=1) | tide := tide / 1024}, sort(tide, limit=1)]",
            "{sort(tide, limit=1) | tide := tide / 1024}",
        ),
        (
            "tide=* | [{dock=* | tide := count()}, tail(1)]",
            "{dock=* | tide := count()}",
        ),
        (
            "groupBy(route, function=[collect(dock), max(tide, as=dock_all), tail(1)], limit=max)",
            "collect(dock)",
        ),
        (
            "groupBy(route, limit=max) | [sum(_count, as=total), count(), sort(_count, limit=max)]",
            "count()",
        ),
        ("top(total, as=total)", "top(total, as=total)"),
        (
            "groupBy([total, route], limit=max) | top(_count)",
            "top(_count)",
        ),
        (
            "groupBy(total, function=count(as=total), limit=max)",
            "function=count(as=total)",
        ),
    ] {
        diagnosed(query, "CQL_ALIAS_COLLISION", Outcome::NeedsFix);
        let message = check(query)
            .diagnostics
            .into_iter()
            .find(|d| d.code == "CQL_ALIAS_COLLISION")
            .unwrap()
            .message;
        let form = message
            .split_once("Write ")
            .map(|(_, rest)| rest.trim_end_matches(" to keep both."))
            .or_else(|| {
                let (_, rest) = message.split_once("for example ")?;
                Some(rest.trim_end_matches('.'))
            })
            .unwrap_or_else(|| panic!("{query}: {message}"));
        assert!(!form.contains("_ :=") && !form.contains("_]"), "{message}");
        let repaired = query.replacen(old, form, 1);
        let result = check(&repaired);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{repaired}: {:?}",
            result.diagnostics
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| matches!(d.code.as_str(), "CQL_ALIAS_COLLISION" | "CQL_COPIED_OUTPUT")),
            "{repaired}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn a_note_about_copied_names_belongs_to_the_function_that_copies_them() {
    let query =
        "[collect([route, tide]), count(as=tide), selectLast([dock, depth]), sum(draft, as=depth)]";
    let messages: Vec<_> = check(query)
        .diagnostics
        .into_iter()
        .filter(|d| d.code == "CQL_COPIED_OUTPUT")
        .map(|d| d.message)
        .collect();
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert!(
        messages[0].contains("Remove 'tide' from collect()"),
        "{messages:?}"
    );
    assert!(
        messages[1].contains("Remove 'depth' from selectLast()"),
        "{messages:?}"
    );
}

#[test]
fn an_output_with_the_name_of_a_grouping_key_fails() {
    for query in [
        "groupBy(route, function=count(as=route), limit=max)",
        "groupBy(route, function=top(route, as=route), limit=max)",
        "groupBy(route, limit=max) | groupBy(_count, limit=max)",
        "bucket(span=1h, field=route, function=count(as=route))",
        "timeChart(series=route, span=1h, function=count(as=route))",
    ] {
        diagnosed(query, "CQL_ALIAS_COLLISION", Outcome::NeedsFix);
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| {
                d.code == "CQL_ALIAS_COLLISION" && d.message.contains("function=count(as=total)")
            }),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "groupBy(route, limit=max) | groupBy(_count, function=count(as=total), limit=max)",
        "groupBy(route, function=top(route), limit=max)",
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
fn top_keeps_the_values_of_a_field_named_like_its_count() {
    for (query, form) in [
        (
            "groupBy(route, limit=max) | top(_count)",
            "top(_count, as=total)",
        ),
        (
            "groupBy([route, dock], limit=max) | top([route, _count], limit=5)",
            "top([route, _count], limit=5, as=total)",
        ),
        ("top(route, as=route)", "top(route, as=total)"),
        (
            "top(route, sum=depth, as=route)",
            "top(route, sum=depth, as=total)",
        ),
        (
            "top(route, max=depth, as=route)",
            "top(route, max=depth, as=highest)",
        ),
    ] {
        diagnosed(query, "CQL_ALIAS_COLLISION", Outcome::NeedsFix);
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains(form)),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "groupBy(route, limit=max) | top(_count, as=total)",
        "groupBy(route, limit=max) | top(route, sum=_count)",
        "top(depth, max=depth, as=depth)",
        "top(route, as=calls)",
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
fn optional_list_copy_keeps_later_comparison_binding() {
    for query in [
        "[collect([actor, hits]), {null=actor | count(as=hits)}]",
        "stats([collect([actor, hits]), {null=actor | count(as=hits)}])",
    ] {
        diagnosed(query, "CQL_NULL_TEXT", Outcome::NeedsFix);
    }
}

#[test]
fn unicode_conversion_target_returns_an_argument_diagnostic() {
    diagnosed(
        r#"unit:convert(load, from="MΩ", to="kΩ")"#,
        "CQL_ARGUMENT_VALUE",
        Outcome::Invalid,
    );
}

#[test]
fn equal_constant_outputs_do_not_collide() {
    for (left, right) in [(r#""whole""#, r#""whole""#), ("4", "4"), ("true", "true")] {
        let list = format!(
            "[{{count(as=rows) | label := {left}}}, {{sum(size, as=total) | label := {right}}}]"
        );
        for query in [list.clone(), format!("stats({list})")] {
            let result = check(&query);
            assert_eq!(
                result.outcome,
                Outcome::Ready,
                "{query}: {:?}",
                result.diagnostics
            );
        }
    }
    diagnosed(
        r#"[{count(as=rows) | label := "west"}, {sum(size, as=total) | label := "east"}]"#,
        "CQL_ALIAS_COLLISION",
        Outcome::NeedsFix,
    );
}

#[test]
fn paired_row_advice_distinguishes_shared_and_disjoint_outputs() {
    for (query, text) in [
        (
            "[head(4), tail(5)]",
            "different values in shared event fields",
        ),
        (
            "[sort(color, limit=4), sort(zone, limit=5)]",
            "different values in shared event fields",
        ),
        (
            "[sort(depth, limit=4), table([depth], limit=5)]",
            "different values for 'depth'",
        ),
        (
            "[groupBy(color, function=count(as=n)), groupBy(color, function=max(depth, as=m))]",
            "different values for 'color'",
        ),
        (
            "[top(color, as=colors), top(zone, as=zones)]",
            "every combination of their rows",
        ),
        (
            "[groupBy(color), groupBy(zone, function=count(as=zones))]",
            "every combination of their rows",
        ),
        (
            "[groupBy(color), groupBy(zone)]",
            "every combination of their rows",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let finding = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_PAIRED_ROWS")
            .unwrap();
        assert!(finding.message.contains(text), "{query}: {finding:?}");
        if text.starts_with("different") {
            assert!(
                finding.message.contains("those rows are lost"),
                "{query}: {finding:?}"
            );
            assert!(
                !finding.message.contains("every combination"),
                "{query}: {finding:?}"
            );
        }
    }

    let result = check("[count(as=total), top(color)]");
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_PAIRED_ROWS"),
        "{result:?}"
    );
}

#[test]
fn source_selectors_from_other_languages_are_not_silent_text_searches() {
    for query in [
        "index=main sourcetype=ShipLog route=coastal | count()",
        "sourcetype=\"ShipLog\" | count()",
        "#repo=ships | index=fleet-* | count()",
        "SecurityEvent | route=coastal | count()",
        "DeviceProcessEvents | count()",
        "FROM logs-* | route=coastal | count()",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_FOREIGN_STEP")
            .unwrap();
        assert!(warning.message.contains("#Vendor") && warning.message.contains("#event.module"));
        let accepted = format!(
            "{query}\n// cqlmatic accept CQL_FOREIGN_STEP: these names are intentional here"
        );
        assert_eq!(check(&accepted).outcome, Outcome::Ready, "{accepted}");
    }
    for query in [
        "index=12",
        "index=\"42\"",
        "index=*",
        "index!=main",
        "tag=index",
        "index := \"main\" | index=main",
        "rename(old, as=sourcetype) | sourcetype=main",
        "SecurityEvent",
        "\"SecurityEvent\" | count()",
        "SecurityEvent error | count()",
        "from here | count()",
        "\"FROM logs-*\" | count()",
        "FROM \"logs-*\" | count()",
        "route=coastal | SecurityEvent | count()",
        "index=/main/",
        "index=3.14",
    ] {
        let result = check(query);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FOREIGN_STEP"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn a_comparison_in_the_same_filter_identifies_a_plain_null_field() {
    for (query, expected) in [
        ("user is null or user=root | count()", "user!=*"),
        ("not user is null or user=root", "user=*"),
        ("(not user is null) or user=root", "user=*"),
        ("null is user or user=root", "user!=*"),
        ("user is null and user=?{name=root}", "user!=*"),
        (
            r#"user=root and user is null and "login failed""#,
            "user!=*",
        ),
        (
            r#"user=root and user is null and /* login text */ ("login failed")"#,
            "user!=*",
        ),
        (
            "user=root and user is null and /* status */ error",
            "user!=*",
        ),
        ("error and /* status */ user is null user=root", "user!=*"),
        (r#""login failed" user is null user=root"#, "user!=*"),
        ("user is not null and user=root", "user=*"),
        ("user=root or (user is null)", "user!=*"),
        ("user is null or (host=a user=root)", "user!=*"),
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result.diagnostics.iter().any(|d| d.code == "CQL_NULL_TEXT"
                && d.severity == Severity::Warning
                && d.message.contains(expected)),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "user is null | count()",
        "user is null and host=a | count()",
        "user is null or host=\"user=root\"",
        "user is null | user=root",
    ] {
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
                .any(|d| d.code == "CQL_NULL_TEXT" && d.severity == Severity::Info),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "error user is null and user=root",
        "error /* detail */ user is null and user=root",
        "user=root and user is null /* detail */ error",
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
    assert_eq!(
        check("\"user is null\" or user=root").outcome,
        Outcome::Ready
    );
}

#[test]
fn intentional_field_names_are_not_source_selectors() {
    let generated = app::generate(
        serde_json::from_value(serde_json::json!({
            "schema_version": 1, "input": {"mode":"plan","plan":{
                "source":{}, "filters":[{"op":"eq","field":"index","value":"main"}]
            }}
        }))
        .unwrap(),
        None,
    );
    assert_eq!(generated.outcome, Outcome::Ready, "{generated:?}");
    for name in ["index", "sourcetype"] {
        let query = format!(r#"{name}="main" | count()"#);
        let result = app::check(
            CheckRequest {
                schema_version: 1,
                id: None,
                query,
                parameters: Default::default(),
                context: Context {
                    confirmed_fields: vec![name.into()],
                    ..Default::default()
                },
            },
            None,
        );
        assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    }
    for query in [
        "eval index=hello | index=main",
        "#repo=logs | extend sourcetype=host | sourcetype=main",
    ] {
        let result = check(query);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("Splunk source selectors")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}
