use cqlmatic::{app, catalog, contracts::*};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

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

/// Ready, or needs-fix while a blocking warning is neither fixed nor accepted.
fn accepted_outcome(result: &Analysis) -> Outcome {
    if result.diagnostics.iter().any(app::is_unanswered_blocking) {
        Outcome::NeedsFix
    } else {
        Outcome::Ready
    }
}

fn invalid(query: &str, code: &str) {
    let result = check(query);
    assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
    assert!(
        result.diagnostics.iter().any(|d| d.code == code),
        "{query}: {:?}",
        result.diagnostics
    );
}

fn ready(query: &str) {
    let result = check(query);
    assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    assert_eq!(result.validation.execution, "not-run");
}

fn has_code(result: &Analysis, code: &str) -> bool {
    result.diagnostics.iter().any(|d| d.code == code)
}

fn unsupported(query: &str, code: &str) {
    let result = check(query);
    assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == code),
        "{query}: {result:?}"
    );
}

#[test]
fn check_accepts_valid_shapes() {
    let mut failures = Vec::new();
    for query in [
        r#"select(category, "quantity", status) | groupBy([category, quantity, status])"#,
        "/[]z]/",
        "/^[^]]+$/",
        r#"sample(percentage="75")"#,
        r#"sample("0.01")"#,
        r#"percentile(quantity, percentiles=["50", 75]) | table([_50, _75])"#,
        "xml:prettyPrint()",
        "time:dayOfWeek()",
        r##"default(field=["#category", quantity], value="unknown") | groupBy(["#category", quantity])"##,
        r##"default(field="#category", value="unknown", replaceEmpty=false)"##,
        "top(category, limit=1, rest=remainder)",
        r#"top(category, limit=1, rest="remaining values")"#,
        "top(category, rest=0)",
        "[smallest := min(quantity), largest := max(quantity)] | select(smallest, largest)",
    ] {
        let result = check(query);
        if result.outcome != Outcome::Ready
            || result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD")
        {
            failures.push(format!(
                "{query}: {:?}",
                result
                    .diagnostics
                    .iter()
                    .filter(|d| d.severity == Severity::Error || d.code == "CQL_DROPPED_FIELD")
                    .map(|d| d.code.as_str())
                    .collect::<Vec<_>>()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    for query in [
        "select(category, quantity) | groupBy(typo)",
        r#"percentile(quantity, percentiles=["50"]) | table([_typo])"#,
        "[smallest := min(quantity), largest := max(quantity)] | select(smallest, typo)",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn check_rejects_near_misses_of_valid_shapes() {
    for (query, code) in [
        ("select()", "CQL_ARGUMENT_REQUIRED"),
        ("select(fields=category,quantity)", "CQL_DUPLICATE_ARGUMENT"),
        (
            "select(fields=category,fields=quantity)",
            "CQL_DUPLICATE_ARGUMENT",
        ),
        ("/[]/", "CQL_REGEX_SYNTAX"),
        ("/[^]/", "CQL_REGEX_SYNTAX"),
        ("/[z-a]/", "CQL_REGEX_SYNTAX"),
        (r#"sample(percentage="many")"#, "CQL_ARGUMENT_TYPE"),
        (
            r#"percentile(quantity, percentiles=["NaN"])"#,
            "CQL_ARGUMENT_TYPE",
        ),
        ("[smallest := quantity]", "CQL_SYNTAX"),
        ("[smallest := lower(quantity)]", "CQL_AGGREGATE_REQUIRED"),
        ("top(rest=remainder)", "CQL_ARGUMENT_REQUIRED"),
        ("setField(value=1)", "CQL_ARGUMENT_REQUIRED"),
        (
            r#"objectArray:eval("items[]", function={out:=1})"#,
            "CQL_ARGUMENT_REQUIRED",
        ),
    ] {
        invalid(query, code);
    }
}

#[test]
fn sample_and_percentile_apply_the_same_bounds_to_quoted_and_bare_numbers() {
    for (argument, out_of_range, in_range) in [
        (
            "sample(percentage=NUMBER)",
            ["-1", "0", "0.009", "100.01"],
            ["0.01", "100"],
        ),
        (
            "percentile(quantity, percentiles=[NUMBER])",
            ["-1", "-0.01", "100.01", "101"],
            ["0", "100"],
        ),
    ] {
        for value in out_of_range {
            invalid(&argument.replace("NUMBER", value), "CQL_ARGUMENT_RANGE");
            invalid(
                &argument.replace("NUMBER", &format!("\"{value}\"")),
                "CQL_ARGUMENT_RANGE",
            );
        }
        for value in in_range {
            ready(&argument.replace("NUMBER", value));
            ready(&argument.replace("NUMBER", &format!("\"{value}\"")));
        }
    }
}

fn dropped(result: &Analysis) -> bool {
    result
        .diagnostics
        .iter()
        .any(|d| d.code == "CQL_DROPPED_FIELD")
}

#[test]
fn percentile_outputs_are_named_from_the_numeric_value() {
    for (percentile, field) in [
        ("50", "_50"),
        ("50.0", "_50"),
        ("50.00", "_50"),
        ("50.000", "_50"),
        ("050", "_50"),
        ("50.0000000000000001", "_50"),
        ("0.0", "_0"),
        ("100.0", "_100"),
        ("99.5", "_99.5"),
        ("99.50", "_99.5"),
        (".5", "_0.5"),
        ("0.5", "_0.5"),
        ("75.10", "_75.1"),
        ("1e1", "_10"),
        ("99.95", "_99.95"),
        ("99.999", "_99.999"),
        ("0.001", "_0.001"),
        ("0.0001", "_0.0001"),
        ("50.123456789", "_50.1235"),
        ("33.333333333333336", "_33.3333"),
        ("0.00005", "_0"),
        ("0.03125", "_0.0313"),
        ("0.15625", "_0.1563"),
        ("1.00005", "_1"),
        ("12.34565", "_12.3456"),
        ("12.34575", "_12.3457"),
        ("12.34585", "_12.3458"),
        ("50.00035", "_50.0004"),
        ("99.99945", "_99.9995"),
        ("99.99995", "_99.9999"),
        ("99.99999", "_100"),
        ("0.00001", "_0"),
        ("1e-5", "_0"),
        ("-0.0", "_-0"),
    ] {
        for spelling in [percentile.to_string(), format!("\"{percentile}\"")] {
            let query = format!("percentile(quantity, percentiles=[{spelling}, 42])");
            let result = check(&format!(r#"{query} | select("{field}")"#));
            assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
            assert!(!dropped(&result), "{query}: {result:?}");
            let spelled = format!("_{percentile}");
            if spelled != field {
                let result = check(&format!(r#"{query} | select("{spelled}")"#));
                assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
                assert!(dropped(&result), "{query}: {result:?}");
            }
        }
    }
}

#[test]
fn percentile_outputs_share_equal_values_and_keep_the_as_prefix() {
    for query in [
        r#"percentile(quantity, percentiles=["50.0"]) | select(_50)"#,
        r#"percentile(quantity, percentiles=["0.5", "050", "50.000", "100.0", "0.0"]) | select([_0, "_0.5", _50, _100])"#,
        r#"percentile(quantity, percentiles=["50.0", 99.50], as=p) | select([p_50, "p_99.5"])"#,
        r#"groupBy(category, function=percentile(quantity, percentiles=[50.0])) | sort(_50)"#,
        "percentile(quantity) | select([_50, _75, _99])",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(!dropped(&result), "{query}: {result:?}");
    }
    for query in [
        r#"percentile(quantity, percentiles=["50.0"]) | select("_50.0")"#,
        r#"percentile(quantity, percentiles=["50", "50.0"]) | select("_50.0")"#,
        r#"percentile(quantity, percentiles=["50.0"], as=p) | select("p_50.0")"#,
        r#"percentile(quantity, percentiles=["50.0"], as=p) | select(_50)"#,
        r#"percentile(quantity, percentiles=[99.50], as=p) | select("p_99.50")"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(dropped(&result), "{query}: {result:?}");
    }
    // A parameter's value, and so its output name, is not known.
    let result = check("percentile(quantity, percentiles=[?p, 99]) | select(_50)");
    assert!(!dropped(&result), "{result:?}");
}

#[test]
fn percentile_outputs_ground_by_numeric_value_under_strict_grounding() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    let strict = |query: &str| {
        app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.into(),
                context: Context {
                    require_observed: true,
                    ..Context::default()
                },
            },
            Some(&pack),
        )
    };
    let result = strict(r#"#repo=example | percentile(user, percentiles=["50.0"]) | select(_50)"#);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert_eq!(result.grounding.basis["example:*:_50"], "query-produced");
    assert!(result.grounding.missing.is_empty(), "{result:?}");

    let result =
        strict(r#"#repo=example | percentile(user, percentiles=["50.0"]) | select("_50.0")"#);
    assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    assert!(
        result
            .grounding
            .missing
            .iter()
            .any(|field| field.contains("_50.0")),
        "{result:?}"
    );
}

#[test]
fn regex_character_classes_follow_bracket_and_hyphen_rules() {
    for query in [
        // A leading ] is literal; [ is literal unless the class starts with ].
        "/[]]/",
        "/[^]]/",
        "/[[]/",
        "/[a[]/",
        "/[^a[]/",
        "/[a[b]]/",
        "/[]a][b]/",
        r"/[]\[]/",
        r"/[\][]/",
        r#"regex("[a[]")"#,
        // A hyphen run before the closing ] is literal.
        "/[-]/",
        "/[--]/",
        "/[---]/",
        "/[]-]/",
        "/[]--]/",
        "/[^]--]/",
        "/[0--]/",
        "/[+--]/",
        "/[a--]/",
        "/[a-z--]/",
        r"/[\]--]/",
        r#"regex("[]--]")"#,
        // A hyphen run between two characters is one range operator.
        "/[]-a]/",
        "/[]--a]/",
        "/[0--a]/",
        "/[+--0]/",
        "/[+---0]/",
        "/[+--,]/",
        "/[+---,]/",
        "/[--0]/",
        "/[--z]/",
        r"/[+-\-]/",
        r#"regex("[+--,]")"#,
        // A hyphen after a finished range or an escaped hyphen is literal.
        "/[a-c-f]/",
        "/[a-c-0]/",
        "/[a-c--z]/",
        r"/[]\-0]/",
        r"/[a--\d]/",
    ] {
        ready(query);
    }
    const BRACKET: &str =
        "An unescaped [ cannot follow a leading ] in a character class; escape either bracket.";
    const REVERSED: &str = "Reversed regex range.";
    for (query, code, message) in [
        ("/[][]/", "CQL_REGEX_SYNTAX", BRACKET),
        ("/[^][]/", "CQL_REGEX_SYNTAX", BRACKET),
        ("/[]a[]/", "CQL_REGEX_SYNTAX", BRACKET),
        ("/[][a]/", "CQL_REGEX_SYNTAX", BRACKET),
        ("/[][]]/", "CQL_REGEX_SYNTAX", BRACKET),
        ("/[^]a[]/", "CQL_REGEX_SYNTAX", BRACKET),
        ("/[]!-[]/", "CQL_REGEX_SYNTAX", BRACKET),
        (r#"regex("[][]")"#, "CQL_REGEX_SYNTAX", BRACKET),
        ("/[]-0]/", "CQL_REGEX_SYNTAX", REVERSED),
        ("/[^]-0]/", "CQL_REGEX_SYNTAX", REVERSED),
        ("/[a--0]/", "CQL_REGEX_SYNTAX", REVERSED),
        ("/[,--+]/", "CQL_REGEX_SYNTAX", REVERSED),
        ("/[--+]/", "CQL_REGEX_SYNTAX", REVERSED),
        (r#"regex("[a--0]")"#, "CQL_REGEX_SYNTAX", REVERSED),
        (
            "/[a--/",
            "CQL_SYNTAX",
            "Unterminated regular expression. A value that begins with / is a regex and needs a second / at its end, as in path=/bash$/.",
        ),
        (
            r#"regex("[a--")"#,
            "CQL_REGEX_SYNTAX",
            "Unclosed regex character class.",
        ),
    ] {
        let result = check(query);
        assert_ne!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == code && d.message == message),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn quoted_names_do_not_dispatch_as_function_calls() {
    for query in [
        r#""top"(category, rest=others)"#,
        r#""xml:prettyPrint"()"#,
        r#""time:dayOfWeek"()"#,
        r#"text OR "regex"("x", field=message)"#,
    ] {
        invalid(query, "CQL_SYNTAX");
    }
    unsupported(r#"message =~ "regex"("x")"#, "CQL_UNSUPPORTED_SYNTAX");
    invalid(
        r#"text OR regex("x", field=message)"#,
        "CQL_FUNCTION_FILTER_COMPOSITION",
    );
    for query in [
        r#""top""#,
        r#""top" (category=example)"#,
        r#""top" := category"#,
        r#""top"=example"#,
        r#"message =~ regex("x")"#,
    ] {
        ready(query);
    }
}

#[test]
fn required_arguments_do_not_have_usable_documented_defaults() {
    let mut conflicts = Vec::new();
    for function in catalog::FUNCTIONS {
        for rule in catalog::parameter_rules(function.name) {
            if rule.default.is_some() && function.required.contains(&rule.name.as_str()) {
                conflicts.push((function.name, rule.name.as_str()));
            }
        }
    }
    conflicts.sort_unstable();
    // Both reference tables mark these parameters required. Omitting either is rejected.
    assert_eq!(
        conflicts,
        [("objectArray:eval", "asArray"), ("setField", "target")]
    );
}

#[test]
fn function_arguments_require_calls_including_inside_arrays() {
    for query in [
        "x=1 | stats(count)",
        "x=1 | stats([count])",
        "x=1 | groupBy(k, function=count)",
        "x=1 | groupBy(k, function=[count, max(y)])",
        r#"x=1 | stats("count")"#,
        r#"x=1 | stats(["count"])"#,
        r#"x=1 | groupBy(k, function="count")"#,
        r#"x=1 | groupBy(k, function=[count(), "max"])"#,
    ] {
        invalid(query, "CQL_ARGUMENT_TYPE");
        assert_eq!(
            check(query).validation.status,
            Acceptance::Rejected,
            "{query}"
        );
    }
    for query in [
        "x=1 | stats(count())",
        "x=1 | stats([count(), avg(y)])",
        "x=1 | groupBy(k, function=count())",
        "x=1 | [count(), max(y)]",
        "x=1 | stats()",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
    }
}

#[test]
fn direct_function_assignment_requires_one_output_alias() {
    for query in [
        "x=1 | v := collect(user)",
        "x=1 | v := table([a])",
        r#"x=1 | v := cidr(ip, subnet="10.0.0.0/8")"#,
        r#"x=1 | v := wildcard("a*", field=message)"#,
        "x=1 | v := stats(count())",
        r#"x=1 | v := now("current")"#,
        "x=1 | v := lower(y, as=w)",
        "x=1 | v := count(as=w)",
        r#"x=1 | v := start("current")"#,
    ] {
        invalid(query, "CQL_ASSIGN_ALIAS");
        assert_eq!(
            check(query).validation.status,
            Acceptance::Rejected,
            "{query}"
        );
    }
    for query in [
        "x=1 | v := count()",
        "x=1 | v := min(y)",
        "x=1 | v := lower(y)",
        "x=1 | v := 1",
        "x=1 | v := y + 1",
        "x=1 | v := now()",
        "x=1 | lower(y, as=v)",
        "x=1 | v := lower(y, as=w) + 1",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
    }
    assert_eq!(
        check("v := unclassified(y)").validation.status,
        Acceptance::Unknown
    );
    invalid("v := unclassified(as=w)", "CQL_ASSIGN_ALIAS");
    let eval = check("x=1 | v := eval(result=(value + 1))");
    assert_eq!(eval.validation.status, Acceptance::Unknown, "{eval:?}");
    assert!(
        eval.diagnostics
            .iter()
            .all(|d| d.code != "CQL_ASSIGN_ALIAS"),
        "{eval:?}"
    );
}

#[test]
fn timestamp_parsing_requires_a_named_field_and_binds_unnamed_format() {
    for query in [
        "parseTimestamp(timestamp)",
        r#"parseTimestamp("timestamp")"#,
        r#"parseTimestamp("time_text", format="yyyy-MM-dd HH:mm:ss", timezone="UTC")"#,
    ] {
        invalid(query, "CQL_ARGUMENT_REQUIRED");
        assert_eq!(
            check(query).validation.status,
            Acceptance::Rejected,
            "{query}"
        );
    }
    for query in [
        "parseTimestamp(field=expiryTime)",
        r#"parseTimestamp("millis", field=timestamp)"#,
        r#"parseTimestamp("yyyy-MM-dd'T'HH:mm:ss", field=timestamp, timezone="America/New_York")"#,
        "parseTimestamp(field=_bucket, format=millis)",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
    }
}

#[test]
fn zero_relative_time_literals_remain_outside_the_profile() {
    unsupported("setTimeInterval(start=0d)", "CQL_UNSUPPORTED_DURATION");
    ready("setTimeInterval(start=0,end=1)");
}

#[test]
fn double_precision_accuracy_readings_stay_inside_exclusive_bounds() {
    let queries = [
        "percentile(x,accuracy=0.99999999999999999)",
        "percentile(x,accuracy=1e-400)",
    ];
    let accepted = queries
        .iter()
        .filter(|query| check(query).outcome == Outcome::Ready)
        .collect::<Vec<_>>();
    assert!(
        accepted.is_empty(),
        "Out-of-range double readings accepted: {accepted:?}"
    );
}

#[test]
fn assigned_aggregate_cannot_drop_a_mandatory_query_include() {
    let query = "correlate(a: { x=1 | n := count() } include: [x], b: { y=1 | y <=> a.x } include: [y], within=1h)";
    invalid(query, "CQL_CORRELATION_BRANCH");
    invalid(
        &query.replace("n := count()", "count()"),
        "CQL_CORRELATION_BRANCH",
    );
}

#[test]
fn assigned_aggregate_cannot_replace_an_array_filter_stream() {
    let query = r#"array:filter("a[]", var=e, function={n:=count()}, asArray="b[]")"#;
    invalid(query, "CQL_INLINE_EFFECT");
    invalid(&query.replace("n:=count()", "count()"), "CQL_INLINE_EFFECT");
}

#[test]
fn assigned_aggregates_obey_correlation_branch_placement() {
    for body in [
        "n:=count()",
        "n:=sum(value)",
        "case {true | n:=count(); * | n:=count()}",
        "user match {a => n:=count(); * => n:=count()}",
        "count()",
    ] {
        invalid(
            &format!("correlate(A:{{{body}}})"),
            "CQL_CORRELATION_BRANCH",
        );
    }
}

#[test]
fn a_correlation_aggregate_with_several_rows_shows_a_last_step_that_leaves_one() {
    let query = |body: &str| format!("correlate(A:{{user=*}},aggregation=[N:{{{body}}}])");
    for body in ["collect([user],multival=false)", "groupBy(user)"] {
        let result = check(&query(body));
        let message = &result.diagnostics[0].message;
        assert!(message.contains("or with head(1)."), "{body}: {message}");
        // An aggregate leaves no @timestamp, without which tail() returns nothing.
        assert!(!message.contains("tail"), "{body}: {message}");
        ready(&query(&format!("{body} | head(1)")));
    }
    // A sorted list keeps its order, so its message names the same call with one row.
    for (call, rest, first) in [
        (
            "sort(bytes, order=desc, limit=10)",
            "",
            "sort(bytes, order=desc, limit=1)",
        ),
        ("sort(bytes, limit=10)", " | x := 1", "sort(bytes, limit=1)"),
        ("table([bytes])", "", "table([bytes], limit=1)"),
    ] {
        let result = check(&query(&format!("{call}{rest}")));
        let message = &result.diagnostics[0].message;
        assert!(
            message.contains(&format!("For the first row, write {first}. ")),
            "{call}: {message}"
        );
        assert!(!message.contains("head"), "{call}: {message}");
        ready(&query(&format!("{first}{rest}")));
    }
    // With a limit of one, a later filter would test the first row only.
    let result = check(&query("sort(bytes, limit=10) | user=bob"));
    let message = &result.diagnostics[0].message;
    assert!(
        message.ends_with(" End the query with one aggregate such as count()."),
        "{message}"
    );
}

#[test]
fn assigned_aggregates_obey_inline_element_placement() {
    for (function, parameter) in [
        ("array:filter", "function"),
        ("array:eval", "function"),
        ("objectArray:eval", "function"),
        ("array:exists", "condition"),
        ("objectArray:exists", "condition"),
    ] {
        for body in [
            "n:=count()",
            "n:=sum(x)",
            "case {true | n:=count(); * | n:=count()}",
            "x match {a => n:=count(); * => n:=count()}",
            "count()",
        ] {
            invalid(
                &format!(r#"{function}("items[]",var=x,{parameter}={{{body}}})"#),
                "CQL_INLINE_EFFECT",
            );
        }
    }
}

#[test]
fn assigned_aggregate_and_element_controls_remain_accepted() {
    for query in [
        "n:=count()",
        "n:=sum(value)",
        "correlate(A:{user=*},aggregation=[B:{n:=count()}])",
        "stats({n:=count()})",
        r#"array:filter("items[]",var=x,function={test(x>1)})"#,
        r#"array:eval("items[]",asArray="out[]",var=x,function={out:=lower(x)})"#,
        r#"objectArray:eval("items[]",asArray="out[]",var=x,function={out:=lower(x.name)})"#,
    ] {
        ready(query);
    }
}

#[test]
fn assigned_renames_cannot_preserve_removed_inline_outputs() {
    for function in ["array:eval", "objectArray:eval"] {
        let query = format!(
            r#"{function}("items[]",asArray="out[]",var=x,function={{out:=1|renamed:=rename(out)}})"#
        );
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARRAY_NO_OUTPUT")
        );
        ready(&format!(
            r#"{function}("items[]",asArray="out[]",var=x,function={{out:=1|renamed:=rename(out)|out:=renamed}})"#
        ));
    }
}

#[test]
fn sample_rejects_overflowing_numeric_literals() {
    invalid("sample(percentage=1e400)", "CQL_ARGUMENT_TYPE");
    invalid("percentile(x, accuracy=1e400)", "CQL_ARGUMENT_TYPE");
}

#[test]
fn numeric_bounds_compare_the_unrounded_decimal_literal() {
    for value in [
        "100.0000000000000001",
        "1.000000000000000001e2",
        "1000000000000000001e-16",
    ] {
        invalid(&format!("sample(percentage={value})"), "CQL_ARGUMENT_RANGE");
    }
    for value in ["100", "100.0000000000000000", "1e2", "99.9999999999999999"] {
        ready(&format!("sample(percentage={value})"));
    }
    invalid(
        "percentile(x,accuracy=0.99999999999999999)",
        "CQL_ARGUMENT_RANGE",
    );
    invalid("percentile(x,accuracy=1e-400)", "CQL_ARGUMENT_RANGE");
    ready("percentile(x,accuracy=0.999999999999999)");
    invalid(
        "percentile(x,accuracy=1.00000000000000001)",
        "CQL_ARGUMENT_RANGE",
    );
}

/// Function, argument, lowest and highest value, and a query with the value as `BOUND`.
type Bound = (
    &'static str,
    &'static str,
    Option<f64>,
    Option<f64>,
    &'static str,
);

#[test]
fn catalog_numeric_bounds_have_literal_boundary_controls() {
    let bounds: &[Bound] = &[
        (
            "bucket",
            "buckets",
            Some(1.0),
            Some(1_500.0),
            "bucket(buckets=BOUND)",
        ),
        (
            "bucket",
            "limit",
            Some(1.0),
            Some(500.0),
            "bucket(span=1m,limit=BOUND)",
        ),
        (
            "collect",
            "limit",
            Some(1.0),
            None,
            "collect(user,limit=BOUND)",
        ),
        (
            "communityId",
            "seed",
            Some(0.0),
            Some(65_535.0),
            "communityId(sourceip=src,destinationip=dst,proto=proto,seed=BOUND)",
        ),
        (
            "fieldstats",
            "limit",
            Some(1.0),
            Some(10_000.0),
            "fieldstats(limit=BOUND)",
        ),
        (
            "formatDuration",
            "precision",
            Some(0.0),
            Some(7.0),
            "formatDuration(elapsed,precision=BOUND)",
        ),
        (
            "geohash",
            "precision",
            Some(1.0),
            Some(12.0),
            "geohash(lat=a,lon=b,precision=BOUND)",
        ),
        (
            "groupBy",
            "limit",
            Some(1.0),
            Some(1_000_000.0),
            "groupBy(a,limit=BOUND)",
        ),
        ("hash", "limit", Some(1.0), None, "hash(user,limit=BOUND)"),
        (
            "hashMatch",
            "bits",
            Some(8.0),
            Some(256.0),
            r#"hashMatch("x",salt="s",bits=BOUND)"#,
        ),
        (
            "hashRewrite",
            "bits",
            Some(8.0),
            Some(256.0),
            r#"hashRewrite(user,salt="s",bits=BOUND)"#,
        ),
        ("head", "limit", Some(1.0), Some(200_000.0), "head(BOUND)"),
        (
            "join",
            "limit",
            Some(1.0),
            Some(200_000.0),
            "join(query={user=*},field=user,limit=BOUND)",
        ),
        (
            "json:prettyPrint",
            "step",
            Some(2.0),
            None,
            "json:prettyPrint(body,step=BOUND)",
        ),
        (
            "match",
            "nrows",
            Some(1.0),
            Some(500.0),
            r#"match("lookup.csv",field=user,nrows=BOUND)"#,
        ),
        (
            "matchAsArray",
            "nrows",
            Some(1.0),
            Some(10.0),
            r#"matchAsArray("lookup.csv",field=user,nrows=BOUND)"#,
        ),
        (
            "neighbor",
            "distance",
            Some(1.0),
            Some(10_000.0),
            "sort(@timestamp,limit=max)|neighbor(user,distance=BOUND)",
        ),
        (
            "percentile",
            "percentiles",
            Some(0.0),
            Some(100.0),
            "percentile(elapsed,percentiles=[BOUND])",
        ),
        (
            "readFile",
            "limit",
            Some(1.0),
            None,
            r#"readFile("lookup.csv",limit=BOUND)"#,
        ),
        (
            "regex",
            "limit",
            Some(0.0),
            Some(500.0),
            r#"regex("(?<part>x)",field=body,repeat=true,limit=BOUND)"#,
        ),
        (
            "reverseDns",
            "limit",
            Some(1.0),
            Some(20_000.0),
            "count(as=address) | reverseDns(address, limit=BOUND)",
        ),
        (
            "sample",
            "percentage",
            Some(0.01),
            Some(100.0),
            "sample(percentage=BOUND)",
        ),
        (
            "selfJoin",
            "limit",
            Some(1.0),
            Some(1_000_000.0),
            "selfJoin(user,where=[{user=*}],limit=BOUND)",
        ),
        (
            "slidingWindow",
            "events",
            Some(1.0),
            Some(10_000.0),
            "sort(@timestamp,limit=max)|slidingWindow(count(),events=BOUND)",
        ),
        (
            "sort",
            "limit",
            Some(1.0),
            Some(200_000.0),
            "sort(a,limit=BOUND)",
        ),
        (
            "statistics:holtWinters",
            "baselineConstant",
            Some(0.0),
            Some(1.0),
            "sort(@timestamp,limit=max)|statistics:holtWinters(requests,cycleLength=2,baselineConstant=BOUND)",
        ),
        (
            "statistics:holtWinters",
            "cycleLength",
            Some(2.0),
            None,
            "sort(@timestamp,limit=max)|statistics:holtWinters(requests,cycleLength=BOUND)",
        ),
        (
            "statistics:holtWinters",
            "forecastLength",
            Some(1.0),
            None,
            "sort(@timestamp,limit=max)|statistics:holtWinters(requests,cycleLength=2,forecastLength=BOUND)",
        ),
        (
            "statistics:holtWinters",
            "seasonalityConstant",
            Some(0.0),
            Some(1.0),
            "sort(@timestamp,limit=max)|statistics:holtWinters(requests,cycleLength=2,seasonalityConstant=BOUND)",
        ),
        (
            "statistics:holtWinters",
            "slopeConstant",
            Some(0.0),
            Some(1.0),
            "sort(@timestamp,limit=max)|statistics:holtWinters(requests,cycleLength=2,slopeConstant=BOUND)",
        ),
        (
            "subnet",
            "bits",
            Some(0.0),
            Some(32.0),
            "subnet(address,bits=BOUND)",
        ),
        (
            "table",
            "limit",
            Some(1.0),
            Some(200_000.0),
            "table([a],limit=BOUND)",
        ),
        ("tail", "limit", Some(1.0), Some(200_000.0), "tail(BOUND)"),
        (
            "text:editDistance",
            "maxDistance",
            Some(1.0),
            Some(100.0),
            r#"text:editDistance(reference="x",target=subject,maxDistance=BOUND)"#,
        ),
        (
            "text:editDistanceAsArray",
            "maxDistance",
            Some(1.0),
            Some(100.0),
            r#"text:editDistanceAsArray(references=["x"],target=subject,maxDistance=BOUND)"#,
        ),
        (
            "timeChart",
            "buckets",
            Some(1.0),
            Some(1_500.0),
            "timeChart(buckets=BOUND)",
        ),
        (
            "timeChart",
            "limit",
            Some(1.0),
            Some(500.0),
            "timeChart(limit=BOUND)",
        ),
        (
            "top",
            "limit",
            Some(1.0),
            Some(24_576.0),
            "top(user,limit=BOUND)",
        ),
        (
            "transpose",
            "limit",
            Some(1.0),
            Some(1_000.0),
            "transpose(limit=BOUND)",
        ),
        (
            "window",
            "buckets",
            Some(1.0),
            Some(1_500.0),
            "timeChart(function=window(function=count(),buckets=BOUND))",
        ),
        (
            "worldMap",
            "precision",
            Some(1.0),
            Some(12.0),
            "worldMap(ip=address,precision=BOUND)",
        ),
        (
            "xml:prettyPrint",
            "step",
            Some(0.0),
            Some(20.0),
            "xml:prettyPrint(body,step=BOUND)",
        ),
        (
            "xml:prettyPrint",
            "width",
            Some(1.0),
            None,
            "xml:prettyPrint(body,width=BOUND)",
        ),
    ];
    let listed = catalog::FUNCTIONS
        .iter()
        .flat_map(|function| {
            catalog::parameter_rules(function.name)
                .iter()
                .filter(|rule| rule.minimum.is_some() || rule.maximum.is_some())
                // An event field holds these values.
                .filter(|rule| function.argument_kind(&rule.name) != Some("f"))
                // These bounds depend on the version and are covered in recent_functions.
                .filter(|rule| (function.name, rule.name.as_str()) != ("top", "error"))
                .map(|rule| {
                    (
                        function.name,
                        rule.name.as_str(),
                        rule.minimum,
                        rule.maximum,
                    )
                })
        })
        .collect::<Vec<_>>();
    for row in &listed {
        assert!(
            bounds.iter().any(|b| (b.0, b.1, b.2, b.3) == *row),
            "the catalog lists {row:?}"
        );
    }
    assert_eq!(listed.len(), bounds.len());
    for &(function, parameter, minimum, maximum, template) in bounds {
        let query = |value: &str| template.replace("BOUND", value);
        if let Some(low) = minimum {
            ready(&query(&low.to_string()));
            let outside = query(&(low - if low.fract() == 0.0 { 1.0 } else { 0.001 }).to_string());
            invalid(&outside, "CQL_ARGUMENT_RANGE");
        }
        if let Some(high) = maximum {
            ready(&query(&high.to_string()));
            for outside in [
                query(&(high + 1.0).to_string()),
                query(&format!("{high}.0000000000000001")),
            ] {
                assert_ne!(check(&outside).outcome, Outcome::Ready, "{outside}");
            }
        }
        let overflow = query("1e400");
        assert_ne!(
            check(&overflow).outcome,
            Outcome::Ready,
            "{function} {parameter}: {overflow}"
        );
    }
}

#[test]
fn numeric_parameters_keep_finite_types_and_documented_bounds() {
    for query in [
        "sample(percentage=100.01)",
        "percentile(value,accuracy=0)",
        "percentile(value,accuracy=1)",
    ] {
        invalid(query, "CQL_ARGUMENT_RANGE");
    }
    for query in [
        "sample(percentage=100)",
        "sample(percentage=1e1)",
        "top(user,error=2.5)",
        "percentile(value,accuracy=0.01,percentiles=[0,50,100])",
    ] {
        ready(query);
    }
    invalid("sample(percentage=true)", "CQL_ARGUMENT_TYPE");
}

#[test]
fn numeric_siblings_reject_nonfinite_literals() {
    for query in [
        "top(user,error=1e400)",
        "percentile(value,accuracy=1e400)",
        "percentile(value,percentiles=[1e400])",
        "math:mod(value,divisor=1e400)",
        "math:pow(value,exponent=1e400)",
        "math:pow(value,exponent=1e400+1)",
        "math:pow(value,exponent=2+1)",
        "math:pow(value,exponent=power)",
    ] {
        invalid(query, "CQL_ARGUMENT_TYPE");
    }
    ready("math:mod(value,divisor=2.5)");
}

#[test]
fn math_operands_reject_scalar_calls() {
    let queries = [
        "math:pow(value,exponent=if(condition=true,then=1e400,else=1))",
        "math:mod(value,divisor=if(condition=true,then=1e400,else=1))",
        "math:pow(value,exponent=coalesce([1e400,1]))",
        "math:pow(value,exponent=if(condition=true,then=1e400+1,else=1))",
    ];
    let accepted = queries
        .iter()
        .filter(|query| check(query).outcome == Outcome::Ready)
        .collect::<Vec<_>>();
    assert!(
        accepted.is_empty(),
        "Accepted nonfinite literals: {accepted:?}"
    );
    for query in queries {
        invalid(query, "CQL_ARGUMENT_TYPE");
        invalid(&query.replace("1e400", "2"), "CQL_ARGUMENT_TYPE");
    }
}

#[test]
fn interval_siblings_reject_malformed_bounds() {
    for query in [
        r#"defineTable(name=t,query={count()},include=[_count],start="garbage")|readFile(t)"#,
        r#"defineTable(name=t,query={count()},include=[_count],end="garbage")|readFile(t)"#,
        r#"remoteTable(connection=c,name=t,query={count()},include=[_count],start="garbage")|readFile(t)"#,
        r#"remoteTable(connection=c,name=t,query={count()},include=[_count],end="garbage")|readFile(t)"#,
        r#"join(query={user=*},field=user,start="garbage")"#,
        r#"join(query={user=*},field=user,end="garbage")"#,
        r#"readPersistedAggregation("hourly",view="synthetic_repo",start="garbage")"#,
        r#"readPersistedAggregation("hourly",view="synthetic_repo",end="garbage")"#,
        r#"head(10)|slidingTimeWindow(count(),span="garbage")"#,
    ] {
        unsupported(query, "CQL_UNSUPPORTED_DURATION");
        ready(&query.replace("garbage", "7d"));
    }
}

#[test]
fn correlation_aggregation_constraints_read_inputs_before_assigned_reducers() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for body in [
        "n:=count()",
        "count(as=n)",
        "case {user=a | v:=1; * | v:=2}|n:=count()|head(1)",
        "user match {a => v:=1; * => v:=2}|n:=count()|head(1)",
    ] {
        let result = app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: format!(
                    "#repo=example|correlate(A:{{user=*}},aggregation=[B:{{{body}}}],globalConstraints=[user])"
                ),
                context: Context {
                    require_observed: true,
                    ..Context::default()
                },
            },
            Some(&pack),
        );
        assert_eq!(result.outcome, Outcome::Ready, "{body}: {result:?}");
    }
}

#[test]
fn correlation_constraints_preserve_preaggregate_branch_writes() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for body in [
        "constrained:=1|n:=count()",
        "case {user=a | constrained:=1; * | constrained:=1}|n:=count()|head(1)",
        "user match {a => constrained:=1; * => constrained:=1}|n:=count()|head(1)",
        "case {user=a | constrained:=1; * | drop(constrained)}|constrained:=1|n:=count()",
    ] {
        let result = app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: format!(
                    "#repo=example|correlate(A:{{constrained:=1}},aggregation=[B:{{{body}}}],globalConstraints=[constrained])"
                ),
                context: Context {
                    require_observed: true,
                    ..Context::default()
                },
            },
            Some(&pack),
        );
        assert_eq!(result.outcome, Outcome::Ready, "{body}: {result:?}");
    }
}

#[test]
fn correlation_removed_branch_inputs_require_context_control() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for body in [
        "case {true | drop(user); * | drop(user)}|n:=count()|head(1)",
        "user match {a => drop(user); * => drop(user)}|n:=count()|head(1)",
        "drop(user)|n:=count()",
    ] {
        let result = app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: format!(
                    "#repo=example|correlate(A:{{user=*}},aggregation=[B:{{{body}}}],globalConstraints=[user])"
                ),
                context: Context {
                    require_observed: true,
                    ..Context::default()
                },
            },
            Some(&pack),
        );
        assert_eq!(result.outcome, Outcome::NeedsContext, "{body}: {result:?}");
        assert!(
            result
                .grounding
                .missing
                .iter()
                .any(|field| field.contains("user"))
        );
    }
}

#[test]
fn interval_start_rejects_malformed_values() {
    unsupported(
        r#"setTimeInterval(start="garbage")"#,
        "CQL_UNSUPPORTED_DURATION",
    );
}

#[test]
fn sliding_time_spans_reject_malformed_and_negative_values() {
    let time_arguments = catalog::FUNCTIONS
        .iter()
        .flat_map(|function| {
            function
                .arguments
                .iter()
                .filter_map(move |(name, kind)| (*kind == "t").then_some((function.name, *name)))
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        time_arguments,
        BTreeSet::from([
            ("defineTable", "start"),
            ("defineTable", "end"),
            ("join", "start"),
            ("join", "end"),
            ("setTimeInterval", "start"),
            ("setTimeInterval", "end"),
            ("slidingTimeWindow", "span"),
        ])
    );
    for span in ["garbage", "-5m", "now", "0", "0s", "5000"] {
        unsupported(
            &format!("sort(@timestamp) | slidingTimeWindow(function=count(), span={span})"),
            "CQL_UNSUPPORTED_DURATION",
        );
    }
    for span in ["5m", "5000ms"] {
        ready(&format!(
            "sort(@timestamp, limit=max) | slidingTimeWindow(function=count(), span={span})"
        ));
    }
}

#[test]
fn time_intervals_reject_provably_reversed_endpoints() {
    for query in [
        "setTimeInterval(start=1h, end=2h)",
        r#"setTimeInterval(start="-2h", end="-1h")"#,
        "setTimeInterval(start=-1h)",
        r#"setTimeInterval(start="-24h", end="now")"#,
        "setTimeInterval(start=-5m,end=1m)",
        "setTimeInterval(start=2000,end=1000)",
        r#"setTimeInterval(start="1767312000000",end="1767225600000")"#,
        "setTimeInterval(start=now,end=1h)",
        r#"setTimeInterval(start=1767225600001,end="1767225600000")"#,
        "setTimeInterval(start=now)",
        "setTimeInterval(start=now,end=now)",
        "setTimeInterval(start=1h,end=1h)",
        r#"setTimeInterval(start=60m,end="1h")"#,
        r#"setTimeInterval(start=1767225600000,end="1767225600000")"#,
    ] {
        invalid(query, "CQL_TIME_INTERVAL_ORDER");
    }
    for query in [
        "setTimeInterval(start=2h,end=1h)",
        "setTimeInterval(start=1h,end=now)",
        "setTimeInterval(start=1000,end=2000)",
        r#"setTimeInterval(start="1767225600000",end=now)"#,
        r#"setTimeInterval(start=1767225600000,end="1767225600001")"#,
        "setTimeInterval(start=5m,end=1m)",
    ] {
        ready(query);
    }
    let unresolved = check("setTimeInterval(start=1h,end=?end)");
    assert_eq!(unresolved.outcome, Outcome::Unsupported);
    assert!(
        !unresolved
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "CQL_TIME_INTERVAL_ORDER")
    );
}

#[test]
fn a_plus_sign_in_an_interval_endpoint_is_refused_and_not_read_as_a_field() {
    for (start, end) in [
        ("1h", "+5m"),
        ("1h", r#""+5m""#),
        ("5m", "+5m"),
        ("+1400000000000", "+1500000000000"),
    ] {
        for query in [
            format!("join({{kind=b}}, field=user, start={start}, end={end})"),
            format!("setTimeInterval(start={start}, end={end}) | count()"),
            format!(
                "defineTable(name=t, query={{kind=b}}, include=[user], start={start}, end={end}) | match(t, field=user)"
            ),
        ] {
            unsupported(&query, "CQL_UNSUPPORTED_DURATION");
        }
    }
    for query in [
        "setTimeInterval(start=1h, end=+5m)",
        "setTimeInterval(start=+now)",
        "join({kind=b}, field=user, end=+now)",
        "bucket(span=+5m)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNARY_PLUS"),
            "{query}: {result:?}"
        );
    }
    invalid("setTimeInterval(start=1h, end=+ 5m)", "CQL_SYNTAX");
}

#[test]
fn signed_numeric_arguments_keep_their_values() {
    for query in [
        r#"x := formatTime("%Y", field=+1400000000000, unit=milliseconds)"#,
        "bitfield:extractFlags(field=a, output=[[+0,b]])",
    ] {
        ready(query);
    }
    let result = check("x := +5 | groupBy(x)");
    assert_eq!(result.outcome, Outcome::NeedsFix);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNARY_PLUS"),
        "{result:?}"
    );
    let result = check("x := 5 | groupBy(x)");
    assert_eq!(result.grounding.basis["*:*:x"], "query-produced");
    ready("x := math:mod(a, divisor=+2)");
}

#[test]
fn interval_end_rejects_malformed_values() {
    unsupported(
        r#"setTimeInterval(start="7d",end="garbage")"#,
        "CQL_UNSUPPORTED_DURATION",
    );
}

#[test]
fn interval_endpoints_keep_relative_absolute_and_epoch_forms() {
    for query in [
        r#"setTimeInterval(start="7d")"#,
        r#"setTimeInterval(start="7d",end=now)"#,
        "setTimeInterval(start=0,end=1767312000000)",
        r#"setTimeInterval(start="1767225600000",end="1767312000000")"#,
        "a=b | join({c=d}, field=k, start=5m, end=1m)",
        r#"a=b | join({c=d}, field=k, start="1767225600000", end=now)"#,
        "defineTable(name=t, query={a=b}, include=[c], start=1d, end=1h) | match(t, field=c)",
    ] {
        ready(query);
    }
}

#[test]
fn a_date_as_an_interval_endpoint_becomes_epoch_milliseconds() {
    for (date, read_as, milliseconds) in [
        (
            "2026-01-01T10:00:00Z",
            "2026-01-01T10:00:00Z",
            1767261600000_i64,
        ),
        (
            "2026-01-01T10:00:00.5-05:00",
            "2026-01-01T10:00:00.5-05:00",
            1767279600500,
        ),
        (
            "2026-01-01T10:00+01:00",
            "2026-01-01T10:00+01:00",
            1767258000000,
        ),
        (
            "2026-01-01T10:00:00",
            "2026-01-01T10:00:00 in UTC",
            1767261600000,
        ),
        ("2026-01-01T10:00", "2026-01-01T10:00 in UTC", 1767261600000),
        ("2026-01-01", "2026-01-01 in UTC", 1767225600000),
    ] {
        for call in [
            "setTimeInterval(start=TIME)",
            "setTimeInterval(start=1000, end=TIME)",
            "a=1 | join({c=d}, field=b, start=TIME)",
            "defineTable(name=t, query={a=1}, include=[b], end=TIME) | match(t, field=b)",
        ] {
            for value in [date.to_owned(), format!("\"{date}\"")] {
                let query = call.replace("TIME", &value);
                let result = check(&query);
                assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
                let messages: Vec<_> = result
                    .diagnostics
                    .iter()
                    .filter(|d| d.code == "CQL_UNSUPPORTED_DURATION")
                    .map(|d| d.message.as_str())
                    .collect();
                assert_eq!(
                    messages,
                    [format!(
                        "An interval endpoint is a relative time such as 7d or epoch milliseconds, not a date. For {read_as}, write {milliseconds}."
                    )],
                    "{query}"
                );
            }
            ready(&call.replace("TIME", &milliseconds.to_string()));
        }
    }
    let spaced = r#"setTimeInterval(start="2026-01-01 10:00:00")"#;
    let result = check(spaced);
    assert!(
        result.diagnostics.iter().any(|d| d
            .message
            .ends_with("For 2026-01-01 10:00:00 in UTC, write 1767261600000.")),
        "{result:?}"
    );
    for query in [
        r#"setTimeInterval(start="2026-13-01")"#,
        r#"setTimeInterval(start="2026-01-01T25:00")"#,
        r#"setTimeInterval(start="2026-01-01 noon")"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_DURATION" && !d.message.contains("RFC")),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn an_interval_endpoint_in_epoch_seconds_is_reported() {
    for query in [
        "setTimeInterval(start=1767261600)",
        r#"setTimeInterval(start=1000, end="1767261600")"#,
        "a=1 | join({c=d}, field=b, start=1767261600)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == "CQL_TIMESTAMP_SECONDS"
                && d.message
                    == "Interval endpoints use milliseconds. If 1767261600 is epoch seconds, write 1767261600000."),
            "{query}: {result:?}"
        );
    }
    for query in [
        "setTimeInterval(start=999999999)",
        "setTimeInterval(start=0123456789)",
        "setTimeInterval(start=17672616000)",
        "setTimeInterval(start=1767261600000)",
    ] {
        ready(query);
    }
}

#[test]
fn top_rest_accepts_boolean_spellings_as_labels() {
    for value in ["true", r#""true""#, "others", r#""other values""#] {
        ready(&format!("top(user,rest={value})"));
    }
    for value in ["false", r#""false""#] {
        let query = format!("top(user,rest={value})");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(has_code(&result, "CQL_TOP_REST_LABEL"), "{query}");
    }
    invalid("top(user,rest=[label])", "CQL_ARGUMENT_TYPE");
    invalid("lower(user,as=true)", "CQL_ARGUMENT_TYPE");
    invalid("sort(user,order=true)", "CQL_ARGUMENT_TYPE");
}

#[test]
fn named_remote_tables_and_documented_positional_forms_keep_their_bindings() {
    for query in [
        r#"remoteTable(connection=c,name=t,query="select user from events")|readFile(t)"#,
        "math:cosh(value)",
        "math:cosh(field=value)",
        r#"getField("user")"#,
        r#"getField(source="user")"#,
        "math:mod(value,divisor=3)",
        r#"remoteTable(t,connection=c,query="select user from events")|readFile(t)"#,
        r#"remoteTable("t",connection=c,query={user=*},include=[user])|match(table=t,field=user)"#,
        r#"parseTimestamp("seconds",field=timestamp)"#,
        r#"parseTimestamp(field=timestamp,format="seconds")"#,
    ] {
        ready(query);
    }
    for (query, argument) in [
        (r#"parseTimestamp("seconds",field=timestamp)"#, "format"),
        (
            r#"parseTimestamp(field=timestamp,format="seconds")"#,
            "field",
        ),
    ] {
        let pipeline = cqlmatic::language::parser::parse(query).unwrap();
        let cqlmatic::language::ast::Step::Call(call) = &pipeline.steps[0] else {
            panic!("expected a function call");
        };
        let resolved = catalog::resolve(call).unwrap();
        assert_eq!(resolved.ordered[0].0, argument);
    }
}

#[test]
fn typed_top_rest_preserves_booleans_and_labels() {
    for (value, warns) in [
        (serde_json::json!(true), false),
        (serde_json::json!(false), true),
        (serde_json::json!("true"), false),
        (serde_json::json!("false"), true),
        (serde_json::json!("remaining values"), false),
    ] {
        let request = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "input": {"mode": "plan", "plan": {"source": {}, "steps": [{
                "op": "call", "function": "top", "args": [
                    {"name": "field", "value": {"kind": "field", "name": "user"}},
                    {"name": "rest", "value": {"kind": "literal", "value": value}}
                ]
            }]}}
        }))
        .unwrap();
        let result = app::generate(request, None);
        assert_eq!(has_code(&result, "CQL_TOP_REST_LABEL"), warns, "{result:?}");
        assert_eq!(result.outcome, accepted_outcome(&result), "{result:?}");
        assert_eq!(result.query.is_none(), warns, "{result:?}");
        if let Some(query) = &result.query {
            ready(query);
        }
    }
}

#[test]
fn positional_contracts_match_omittable_parameter_facts() {
    let mut differences = BTreeMap::new();
    for function in catalog::FUNCTIONS {
        let positional = function.positional.iter().copied().collect::<BTreeSet<_>>();
        let omittable = catalog::parameter_rules(function.name)
            .iter()
            .filter(|rule| rule.omittable_name)
            .map(|rule| rule.name.as_str())
            .collect::<BTreeSet<_>>();
        if positional != omittable {
            differences.insert(function.name, (positional, omittable));
        }
    }
    // Finite example-only positional forms do not change parameter-table facts.
    // setTimeInterval requires named start despite its omittable-name table annotation.
    assert_eq!(
        differences,
        BTreeMap::from([
            ("getField", (BTreeSet::from(["source"]), BTreeSet::new())),
            ("math:cosh", (BTreeSet::from(["field"]), BTreeSet::new())),
            ("remoteTable", (BTreeSet::from(["name"]), BTreeSet::new())),
            (
                "setTimeInterval",
                (BTreeSet::new(), BTreeSet::from(["start"]))
            ),
        ])
    );
}

#[test]
fn unqualified_time_spellings_follow_duration_coverage_rules() {
    let templates = [
        "setTimeInterval(start=TIME)",
        "join(query={user=*},field=user,start=TIME)",
        "defineTable(name=t,query={count()},include=[_count],start=TIME)|readFile(t)",
        "remoteTable(connection=c,name=t,query={count()},include=[_count],start=TIME)|readFile(t)",
        "readPersistedAggregation(\"hourly\",view=\"synthetic_repo\",start=TIME)",
    ];
    for value in ["1y", "1mon", "1q", "1year", "24hrs", "10secs", "50millis"] {
        for template in templates {
            ready(&template.replace("TIME", value));
        }
        ready(&format!("bucket(span={value})"));
        ready(&format!("timeChart(span={value})"));
        ready(&format!("series(user,maxpause={value})"));
        ready(&format!("session(maxpause={value})"));
        ready(&format!(
            "sort(@timestamp,limit=max)|slidingTimeWindow(function=count(),span={value})"
        ));
    }
    for value in [
        "30mins",
        "1wk",
        "7D",
        "NOW",
        r#""2026-01-01T00:00:00""#,
        r#""garbage""#,
        "0d",
        r#""-0d""#,
    ] {
        for template in templates {
            unsupported(&template.replace("TIME", value), "CQL_UNSUPPORTED_DURATION");
        }
        let window =
            format!("sort(@timestamp,limit=max)|slidingTimeWindow(function=count(),span={value})");
        unsupported(&window, "CQL_UNSUPPORTED_DURATION");
    }
    for query in [
        "bucket(span=garbage)",
        "timeChart(span=garbage)",
        "correlate(A:{user=*},B:{user <=> A.user},within=garbage)",
    ] {
        assert_eq!(check(query).outcome, Outcome::Unsupported, "{query}");
    }
    ready("setTimeInterval(start=0,end=1)");
}

#[test]
fn duration_accepts_inner_blanks_and_rejects_trailing_blanks() {
    for query in [
        r#"bucket(span="2 hrs")"#,
        r#"session(maxpause="1 hr")"#,
        r#"setTimeInterval(start="calendar: 1 month")"#,
    ] {
        ready(query);
    }
    for query in [
        r#"bucket(span="2hrs ")"#,
        r#"session(maxpause="1hrs ")"#,
        r#"setTimeInterval(start="calendar: 1month ")"#,
        r#"setTimeInterval(start="-1hour ")"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Unsupported, "{query}");
    }
    unsupported(
        r#"setTimeInterval(start="calendar: -1month")"#,
        "CQL_UNSUPPORTED_DURATION",
    );
}

#[test]
fn anchored_and_calendar_endpoints_leave_the_window_unknown() {
    for query in [
        r#"setTimeInterval(start="1d@d", end="now@d")"#,
        "setTimeInterval(start=1d@d, end=now@d)",
        r#"setTimeInterval(start="1d@d+2hrs", end=now@d)"#,
        r#"setTimeInterval(start="calendar: 2months", end=now)"#,
        r#"setTimeInterval(start="2d@d-30secs")"#,
    ] {
        ready(query);
        assert!(
            check(query).diagnostics.iter().any(|d| {
                d.code == "CQL_TIME_WINDOW_RUNTIME" && d.message.contains("Window not known")
            }),
            "{query}"
        );
    }
    assert_ne!(
        check("setTimeInterval(start=1d@d+2hrs)").outcome,
        Outcome::Ready
    );
    for start in [r#""calendar:1month""#, r#""1d@nope""#, r#""now@d+1mins""#] {
        unsupported(
            &format!("setTimeInterval(start={start})"),
            "CQL_UNSUPPORTED_DURATION",
        );
    }
    for query in [
        "setTimeInterval(start=-123)",
        r#"setTimeInterval(start="-123")"#,
        r#"join({color=blue}, field=color, start="2d@d")"#,
        r#"join({color=blue}, field=color, start="-2d@d")"#,
        r#"join({color=blue}, field=color, start="2d@d-30secs")"#,
        r#"join({color=blue}, field=color, start="calendar: 1 month")"#,
        r#"defineTable(name=t,query={count()},include=*,start="now@d") | readFile(t)"#,
        r#"defineTable(name=t,query={count()},include=*,start="calendar: 1 month") | readFile(t)"#,
    ] {
        unsupported(query, "CQL_UNSUPPORTED_DURATION");
    }
    for span in [r#""now@d""#, r#""calendar: 1month""#] {
        for name in ["bucket", "timeChart"] {
            unsupported(
                &format!("{name}(span={span})"),
                "CQL_UNSUPPORTED_BUCKET_SPAN",
            );
        }
    }
    invalid(
        "setTimeInterval(start=20secs, end=30000millis)",
        "CQL_TIME_INTERVAL_ORDER",
    );
}

#[test]
fn explicit_subquery_time_bounds_reject_reversed_endpoints() {
    for template in [
        "join(query={user=*},field=user,start=START,end=END)",
        "defineTable(name=t,query={count()},include=[_count],start=START,end=END)|readFile(t)",
        "remoteTable(connection=c,name=t,query={count()},include=[_count],start=START,end=END)|readFile(t)",
        "readPersistedAggregation(\"hourly\",view=\"synthetic_repo\",start=START,end=END)",
    ] {
        for (start, end) in [
            (r#""1h""#, r#""2h""#),
            (r#""2000""#, r#""1000""#),
            ("1767312000000", "1767225600000"),
        ] {
            invalid(
                &template.replace("START", start).replace("END", end),
                "CQL_TIME_INTERVAL_ORDER",
            );
            ready(&template.replace("START", end).replace("END", start));
        }
        for query in [
            template.replace("START", "1h").replace("END", "60m"),
            template.replace("START", "now").replace(",end=END", ""),
            template.replace("START", "-1h").replace(",end=END", ""),
        ] {
            invalid(&query, "CQL_TIME_INTERVAL_ORDER");
        }
        ready(
            &template
                .replace("START", "1767225600000")
                .replace("END", "now"),
        );
    }
}

#[test]
fn assigned_calls_warn_for_reads_dropped_by_prior_projection() {
    let queries = [
        "groupBy(a)|n:=max(b)",
        "select(a)|x:=rename(b)",
        "select(a)|x:=lower(b)",
        "select(a)|x:=b+1",
        "groupBy(a)|max(b)",
        "select(a)|x:=x+1",
    ];
    let missing = queries
        .iter()
        .filter(|query| {
            !check(query)
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD")
        })
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "Missing projection warnings: {missing:?}"
    );
    for query in queries {
        let result = check(query);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        let warnings = result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD")
            .collect::<Vec<_>>();
        assert_eq!(warnings.len(), 1, "{query}: {result:?}");
        let input = if query.ends_with("x+1") { "'x'" } else { "'b'" };
        assert!(warnings[0].message.contains(input), "{query}: {result:?}");
    }
    for query in [
        "groupBy(a)|n:=max(a)",
        "select(a)|x:=rename(a)",
        "select(a)|x:=lower(a)",
        "select(a)|x:=a+1",
        "select(a)|x:=1",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD"),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn composite_aggregate_reads_keep_local_fields_scoped() {
    for query in [
        "select(@timestamp)|stats({x:=1|n:=count()})",
        "select(@timestamp)|stats({x:=@timestamp|n:=sum(x)})",
        "select(@timestamp)|stats({x:=1|count()})",
        "select(@timestamp)|stats({x:=@timestamp|sum(x)})",
        "select(@timestamp)|stats({case {true|x:=@timestamp;*|x:=@timestamp}|n:=sum(x)})",
        "select(a)|stats({b:=a|b match {yes => true; * => true}|n:=count()})",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD"),
            "{query}: {result:?}"
        );
    }
    for (query, input) in [
        ("select(a)|stats({x:=b|n:=sum(x)})", "b"),
        ("select(a)|stats({x:=b|sum(x)})", "b"),
        ("select(a)|stats({x:=x+1|n:=sum(x)})", "x"),
        (
            "select(a)|stats({b match {yes => true; * => true}|n:=count()})",
            "b",
        ),
        (
            "select(a)|stats([sum(b,as=outside),{x:=1|sum(x,as=inside)}])",
            "b",
        ),
        (
            "select(a)|stats([{x:=1|sum(x,as=inside)},sum(b,as=outside)])",
            "b",
        ),
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        let warnings = result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD")
            .collect::<Vec<_>>();
        assert_eq!(warnings.len(), 1, "{query}: {result:?}");
        assert!(
            warnings[0].message.contains(&format!("'{input}'")),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn continuing_queries_and_element_aggregates_keep_read_scopes() {
    for query in [
        "select([a,@timestamp])|series(a,startmatch={b=*})",
        "select([a,@timestamp])|!selfJoinFilter(a,where=[{b=*},{a=*}])",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        let warnings = result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD")
            .collect::<Vec<_>>();
        assert_eq!(warnings.len(), 1, "{query}: {result:?}");
        assert!(warnings[0].message.contains("'b'"), "{query}: {result:?}");
    }
    for query in [
        "select([a,@timestamp])|series(a,startmatch={a=*})",
        r#"select(["values[0]"])|array:reduceRow("values[]",function={sum(item)},var=item)"#,
        r#"select(["values[0]"])|array:reduceRow("values[]",function=stats({sum(item)}),var=item)"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD"),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn element_aggregates_shadow_only_the_bound_variable() {
    for function in ["array:reduceRow", "array:reduceColumn", "array:reduceAll"] {
        for reducer in ["sum(b)", "{sum(b)}", "{x:=item+b|sum(x)}", "{x:=b|sum(x)}"] {
            let query = format!(
                r#"select(["values[0]"])|{function}("values[]",function={reducer},var=item)"#
            );
            let result = check(&query);
            assert_eq!(
                result.outcome,
                accepted_outcome(&result),
                "{query}: {result:?}"
            );
            let warnings = result
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD")
                .collect::<Vec<_>>();
            assert_eq!(warnings.len(), 1, "{query}: {result:?}");
            assert!(warnings[0].message.contains("'b'"), "{query}: {result:?}");
        }
        for reducer in [
            "sum(item)",
            "{sum(item)}",
            "stats({sum(item)})",
            "{x:=item|sum(x)}",
        ] {
            let query = format!(
                r#"select(["values[0]"])|{function}("values[]",function={reducer},var=item)"#
            );
            let result = check(&query);
            assert_eq!(
                result.outcome,
                accepted_outcome(&result),
                "{query}: {result:?}"
            );
            assert!(
                !result
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD"),
                "{query}: {result:?}"
            );
        }
    }
    let result = check(
        r#"select([a,"item[0]"])|array:reduceRow("item[]",function={x:=item+a|sum(x)},var=item)"#,
    );
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD"),
        "{result:?}"
    );
}

#[test]
fn flat_element_bindings_do_not_shadow_event_members() {
    for function in ["array:reduceRow", "array:reduceColumn", "array:reduceAll"] {
        for field in ["item.other", "item[0]"] {
            for reducer in [
                format!("sum({field})"),
                format!("{{sum({field})}}"),
                format!("{{x:=item+{field}|sum(x)}}"),
            ] {
                let query = format!(
                    r#"select([a,"values[0]"])|{function}("values[]",function={reducer},var=item)"#
                );
                let result = check(&query);
                assert_eq!(
                    result.outcome,
                    accepted_outcome(&result),
                    "{query}: {result:?}"
                );
                let warnings = result
                    .diagnostics
                    .iter()
                    .filter(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD")
                    .collect::<Vec<_>>();
                assert_eq!(warnings.len(), 1, "{query}: {result:?}");
                assert!(
                    warnings[0].message.contains(&format!("'{field}'")),
                    "{query}: {result:?}"
                );
                let control = check(&query.replace("select([a,", &format!("select([{field},")));
                assert_eq!(control.outcome, Outcome::Ready, "{control:?}");
                assert!(
                    !control
                        .diagnostics
                        .iter()
                        .any(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD"),
                    "{control:?}"
                );
            }
        }
    }
    for field in ["item.other", "item[0]"] {
        let query = format!(
            r#"objectArray:eval("objects[]",asArray="out[]",var=item,function={{select([a,"values[0]"])|array:reduceRow("values[]",function=sum({field}),var=item)|out:=1}})"#
        );
        let result = check(&query);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        let warnings = result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD")
            .collect::<Vec<_>>();
        assert_eq!(warnings.len(), 1, "{query}: {result:?}");
        assert!(
            warnings[0].message.contains(&format!("'{field}'")),
            "{query}: {result:?}"
        );
        let control = check(&format!(
            r#"objectArray:eval("objects[]",asArray="out[]",var=item,function={{select(a)|out:={field}}})"#
        ));
        assert_eq!(control.outcome, Outcome::Ready, "{control:?}");
        assert!(
            !control
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD"),
            "{control:?}"
        );
    }
}

#[test]
fn implicit_structured_bindings_keep_longer_member_paths_local() {
    let query = r#"objectArray:eval("items.nested[]",asArray="out[]",function={select([a,"values[0]"])|array:reduceRow("values[]",function=sum(items.nested.foo),var=items)|out:=1})"#;
    let result = check(query);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "CQL_DROPPED_FIELD"),
        "{result:?}"
    );
}

#[test]
fn implicit_structured_bindings_keep_longer_member_paths_read_only() {
    unsupported(
        r#"objectArray:eval("items.nested[]",asArray="out[]",function={select(a)|array:reduceRow("values[]",function={items.nested.foo:=1|sum(items)},var=items)|out:=1})"#,
        "CQL_UNSUPPORTED_PSEUDO_WRITE",
    );
}

#[test]
fn set_time_interval_requires_named_start() {
    for query in [
        "setTimeInterval(1d) | count()",
        "setTimeInterval(1m)",
        r#"setTimeInterval("1h", end="30min")"#,
    ] {
        invalid(query, "CQL_ARGUMENT_COUNT");
    }
    for query in [
        "setTimeInterval(start=1d) | count()",
        "setTimeInterval(start=7d, end=1d) | count()",
        r#"setTimeInterval(start="1h", end="30min") | count()"#,
        "setTimeInterval(start=1746054000000, end=1746780124517)",
    ] {
        ready(query);
        assert!(
            check(query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_QUERY_TIME_OVERRIDE")
        );
    }
}

#[test]
fn series_memlimit_compares_the_exact_decimal_byte_quantity() {
    let range = |memlimit: &str| {
        let query = format!(r#"series(x, memlimit="{memlimit}")"#);
        let result = check(&query);
        let range = result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_ARGUMENT_RANGE");
        (query, result, range)
    };
    for memlimit in [
        "1kb",
        "0.5KiB",
        "1",
        "1 B",
        "1024b",
        "1.024 kB",
        "0.001KB",
        "0.0009765625KiB",
        "1.000000000000000000000KiB",
    ] {
        let (query, result, range) = range(memlimit);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        assert!(!range, "{query}: {result:?}");
    }
    ready("series(x)");
    for memlimit in [
        "0",
        "0.999999999999999999999B",
        "1.000000000000000000001KiB",
        "1025",
        "1.025KB",
        "18446744073709551616B",
        "1.B",
        "1..0B",
        "NaN",
        "-1B",
        "1e0B",
        "1MB",
    ] {
        let (query, result, range) = range(memlimit);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(range, "{query}: {result:?}");
    }
    invalid(r#"series(x, memlimit=["1KiB"])"#, "CQL_ARGUMENT_TYPE");
}

#[test]
fn default_fills_fields_an_earlier_projection_left_out() {
    fn codes<'a>(result: &'a Analysis, code: &str) -> Vec<&'a Diagnostic> {
        result
            .diagnostics
            .iter()
            .filter(|d| d.code == code)
            .collect()
    }
    for replace in ["false", "true"] {
        for query in [
            format!(r##"default(field="#category", value="unknown", replaceEmpty={replace})"##),
            format!(
                r##"createEvents(["x"]) | keep:=1 | select([keep]) | default(field="#category",value="unknown",replaceEmpty={replace}) | select("#category")"##
            ),
            format!(
                r##"select([keep]) | default(field=[other,"#category"],value="unknown",replaceEmpty={replace}) | select([other,"#category"])"##
            ),
            format!(
                r#"select([keep]) | default(field=other,value="unknown",replaceEmpty={replace}) | select(other)"#
            ),
        ] {
            let result = check(&query);
            assert_eq!(
                result.outcome,
                accepted_outcome(&result),
                "{query}: {result:?}"
            );
            assert!(
                codes(&result, "CQL_DROPPED_FIELD").is_empty()
                    && codes(&result, "CQL_OUTPUT_FIELD").is_empty(),
                "{query}: {:?}",
                result.diagnostics
            );
            assert_eq!(result.exit_code(true), 0, "{query}: {result:?}");
        }
    }
    let typo = check(r#"select([keep]) | default(field=other,value="unknown") | select(typo)"#);
    let dropped = codes(&typo, "CQL_DROPPED_FIELD");
    assert_eq!(dropped.len(), 1, "{:?}", typo.diagnostics);
    assert!(dropped[0].message.contains("'typo'"), "{dropped:?}");
    for query in [
        r##"select([keep,"#category"]) | default(field="#category",value="unknown",replaceEmpty=true)"##,
        r##"select(?fields) | default(field="#category",value="unknown",replaceEmpty=true)"##,
        r##"select([keep]) | keep:=2 | default(field="#category",value="unknown",replaceEmpty=true)"##,
        r##"select([keep,"#a"]) | default(field=["#a","#b"],value="unknown",replaceEmpty=true)"##,
    ] {
        let result = check(query);
        assert!(codes(&result, "CQL_OUTPUT_FIELD").is_empty(), "{result:?}");
    }
    let unresolved = check("select(?fields) | x:=y");
    assert!(
        codes(&unresolved, "CQL_DROPPED_FIELD").is_empty(),
        "{:?}",
        unresolved.diagnostics
    );
}

#[test]
fn unconditional_function_notes_keep_their_severity() {
    for (query, code, severity, exit) in [
        (
            r#"series(user,memlimit="1KiB")"#,
            "CQL_TEMPORAL_STREAM",
            Severity::Info,
            0,
        ),
        (
            "session(maxpause=5min)",
            "CQL_TEMPORAL_STREAM",
            Severity::Info,
            0,
        ),
        ("asn(ip)", "CQL_ENRICHMENT_CAPABILITY", Severity::Info, 0),
        (
            "ipLocation(ip)",
            "CQL_ENRICHMENT_CAPABILITY",
            Severity::Info,
            0,
        ),
        (
            "ioc:lookup(field=ip,type=ip_address)",
            "CQL_ENRICHMENT_CAPABILITY",
            Severity::Info,
            0,
        ),
        (
            "percentile(points)",
            "CQL_APPROXIMATE_PERCENTILE",
            Severity::Warning,
            1,
        ),
        (
            "findTimestamp(field=raw)",
            "CQL_TIMESTAMP_DETECTION",
            Severity::Warning,
            1,
        ),
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            accepted_outcome(&result),
            "{query}: {result:?}"
        );
        let severities: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == code)
            .map(|d| d.severity.clone())
            .collect();
        assert_eq!(severities, [severity], "{query}: {:?}", result.diagnostics);
        assert_eq!(
            result.exit_code(true),
            exit,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    invalid(r#"series(user,memlimit="2KiB")"#, "CQL_ARGUMENT_RANGE");
    invalid("percentile(points, accuracy=2)", "CQL_ARGUMENT_RANGE");
}

fn advisories(query: &str, code: &str) -> Vec<Diagnostic> {
    let result = check(query);
    let found: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .cloned()
        .collect();
    if !found.is_empty() {
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(found.iter().all(|d| d.severity == Severity::Warning));
        assert_eq!(result.exit_code(false), 0, "{query}");
        assert_eq!(result.exit_code(true), 1, "{query}");
    }
    found
}

#[test]
fn regex_with_named_captures_warns_when_strict_filtering_is_only_the_default() {
    let found = advisories(
        r#"x=1 | regex("(?<user>\w+)@", field=email)"#,
        "CQL_REGEX_STRICT_DEFAULT",
    );
    assert_eq!(
        found[0].message,
        "regex() defaults to strict=true and drops events that do not match. Keep strict=true to filter, or set strict=false to extract fields while keeping unmatched events."
    );
    assert!(found[0].span.is_some());
    for query in [
        r#"x=1 | regex("(?<user>\w+)@", field="email")"#,
        r#"correlate(A: { user=alice | regex("(?<user>\w+)@", field=email) }, B: { user=bob | aid <=> A.aid }, within=5m)"#,
    ] {
        assert_eq!(
            advisories(query, "CQL_REGEX_STRICT_DEFAULT").len(),
            1,
            "{query}"
        );
    }
    for query in [
        r#"x=1 | regex("(?<user>\w+)@", field=email, strict=false)"#,
        r#"x=1 | regex("(?<user>\w+)@", field=email, strict=true)"#,
        r#"x=1 | email =~ regex("(?<user>\w+)@")"#,
        r#"x=1 | email =~ /* extract user */ regex("(?<user>\w+)@")"#,
        r#"x=1 | !regex("(?<user>\w+)@", field=email)"#,
        r#"x=1 | not regex("(?<user>\w+)@", field=email)"#,
        r#"x=1 | regex("\w+@", field=email)"#,
        r#"x=1 | case { regex("(?<user>\w+)@", field=email) | v:=1; * }"#,
        r#"correlate(A: { user=alice | case { regex("(?<user>\w+)@", field=email) | v:=1; * } }, B: { user=bob | aid <=> A.aid }, within=5m)"#,
    ] {
        assert!(
            advisories(query, "CQL_REGEX_STRICT_DEFAULT").is_empty(),
            "{query}"
        );
    }
}

#[test]
fn regex_field_shorthand_keeps_its_binding_when_rendered() {
    for (query, expected) in [
        (
            r#"x=1 | "User Name" =~ /* trivia */ regex("(?<user>x)")"#,
            r#"x = "1" | "User Name" =~ regex("(?<user>x)")"#,
        ),
        (
            r#"x=1 | "User Name" =~ !regex("(?<user>x)")"#,
            r#"x = "1" | "User Name" =~ !regex("(?<user>x)")"#,
        ),
    ] {
        let rendered = cqlmatic::language::parser::parse(query).unwrap().render();
        assert_eq!(rendered, expected, "{query}");
        assert_eq!(
            cqlmatic::language::parser::parse(&rendered)
                .unwrap()
                .render(),
            rendered
        );
        assert!(
            advisories(&rendered, "CQL_REGEX_STRICT_DEFAULT").is_empty(),
            "{rendered}"
        );
    }
}

#[test]
fn match_warns_when_strict_filtering_is_only_the_default() {
    let found = advisories(
        r#"x=1 | match(file="hosts.csv", field=host)"#,
        "CQL_MATCH_STRICT_DEFAULT",
    );
    assert_eq!(
        found[0].message,
        "match() defaults to strict=true and drops events with no matching lookup row. Keep strict=true to filter, or set strict=false to enrich while keeping unmatched events."
    );
    assert!(found[0].span.is_some());
    assert_eq!(
        advisories(
            r#"x=1 | match(file="hosts.csv", field=host, include=[owner])"#,
            "CQL_MATCH_STRICT_DEFAULT"
        )
        .len(),
        1
    );
    for query in [
        r#"x=1 | match(file="hosts.csv", field=host, include=[])"#,
        r#"x=1 | match(file="hosts.csv", field=host, strict=false)"#,
        r#"x=1 | match(file="hosts.csv", field=host, strict=true)"#,
        r#"x=1 | !match(file="hosts.csv", field=host)"#,
        r#"x=1 | not match(file="hosts.csv", field=host)"#,
        r#"x=1 | case { match(file="hosts.csv", field=host) | v:=1; * }"#,
    ] {
        assert!(
            advisories(query, "CQL_MATCH_STRICT_DEFAULT").is_empty(),
            "{query}"
        );
    }
}

#[test]
fn array_arguments_require_empty_index_suffixes() {
    for query in [
        r#"array:contains(tags, value="x")"#,
        r#"!array:regex("tags", regex="x")"#,
        r#"array:length("tags[0]")"#,
        "n := array:length(tags)",
        "test(array:length(tags) > 1)",
        r#"array:sort("tags[]", asArray="out")"#,
        r#"array:dedup("tags[]", asArray="out[0]")"#,
        r#"array:rename("tags[]", asArray="out")"#,
        r#"matchAsArray(file="users.csv", field=user, nrows=2, asArray="found")"#,
        r#"bitfield:extractFlagsAsArray(field=flags, flagNames=[[0, first]], asArray="names[0]")"#,
    ] {
        invalid(query, "CQL_ARGUMENT_TYPE");
    }
    for query in [
        r#"array:contains("tags[]", value="x")"#,
        r#"array:regex("tags[0][]", regex="x")"#,
        r#"n := array:length("tags[]")"#,
        r#"array:sort("tags[]", asArray="out[]")"#,
        r#"array:dedup("tags[]", asArray="out[]")"#,
        r#"array:rename("tags[]", asArray="out[]")"#,
        r#"matchAsArray(file="users.csv", field=user, nrows=2, asArray="found[]")"#,
        r#"bitfield:extractFlagsAsArray(field=flags, flagNames=[[0, first]], asArray="names[]")"#,
        r#"concatArray("tags")"#,
        r#"split("tags")"#,
    ] {
        ready(query);
    }
}

#[test]
fn cidr_checks_literal_subnets_and_lookup_pairs() {
    for query in [
        "cidr(ip)",
        r#"cidr(ip, file="network.csv")"#,
        "cidr(ip, column=network)",
    ] {
        invalid(query, "CQL_ARGUMENT_REQUIRED");
    }
    for query in [
        r#"cidr(ip, subnet="192.0.2.1/33")"#,
        r#"!cidr(ip, subnet=["192.0.2.1/25", "2001:db8::/129"])"#,
        r#"cidr(ip, subnet="192.0.300.1/24")"#,
        r#"cidr(ip, subnet="192.0.2.1/")"#,
        r#"cidr(ip, subnet="10.*")"#,
        "cidr(ip, subnet=10)",
        r#"cidr(ip, subnet=["10.0.0.0/8", -1])"#,
    ] {
        invalid(query, "CQL_ARGUMENT_VALUE");
    }
    for query in [
        r#"cidr(ip, subnet=["192.0.2.1", "192.0.2.1/32", "2001:db8::/128"])"#,
        r#"cidr(ip, subnet=" 192.000.2.1/+24 ")"#,
        r#"cidr(ip, subnet=[])"#,
        r#"cidr(ip, file="network.csv", column=network)"#,
    ] {
        ready(query);
    }
    unsupported("cidr(ip, subnet=?network)", "CQL_UNSUPPORTED_PARAMETER");
}

#[test]
fn sort_options_follow_sort_keys() {
    for (function, keys) in [
        ("sort", "[host,user,zone]"),
        ("table", "[shown], sortby=[host,user,zone]"),
    ] {
        for option in [
            "order=[asc,desc]",
            "type=[hex,string]",
            "order=[]",
            "order=desc,reverse=false",
        ] {
            invalid(
                &format!("{function}({keys}, {option}, limit=20)"),
                "CQL_ARGUMENT_VALUE",
            );
        }
        for option in [
            "order=ASC",
            "order=[asc]",
            "order=[asc,desc,asc]",
            "type=[string]",
            "type=[hex,string,number]",
            "reverse=true",
        ] {
            ready(&format!("{function}({keys}, {option}, limit=20)"));
        }
    }
    invalid(
        "table([host,user], sortby=user, type=[number,string], limit=20)",
        "CQL_ARGUMENT_VALUE",
    );
    invalid(
        "table([host,user], order=[asc,desc], limit=20)",
        "CQL_ARGUMENT_VALUE",
    );
    invalid(
        "sort([host,user], order=[asc,desc,asc], limit=20)",
        "CQL_ARGUMENT_VALUE",
    );
    ready("table([host,user], sortby=user, order=[asc], limit=20)");
    unsupported(
        "sort(?keys, order=[asc,desc], limit=20)",
        "CQL_UNSUPPORTED_PARAMETER",
    );
}

#[test]
fn lookup_modes_count_keys_and_check_case_options() {
    for mode in ["glob", "cidr"] {
        for keys in [
            "field=ip, column=network",
            "field=[ip], column=[network]",
            "field=[ip], column=network",
        ] {
            ready(&format!(
                r#"match(file="lookup.csv", {keys}, mode={mode}, strict=true)"#
            ));
        }
        let code = if mode == "glob" {
            "CQL_GLOB_MATCH_KEYS"
        } else {
            "CQL_ARGUMENT_VALUE"
        };
        invalid(
            &format!(
                r#"match(file="lookup.csv", field=[ip,ip], column=[a,b], mode={mode}, strict=true)"#
            ),
            code,
        );
    }
    invalid(
        r#"match(file="lookup.csv", field=ip, mode=cidr, ignoreCase=true, strict=true)"#,
        "CQL_ARGUMENT_VALUE",
    );
    invalid(
        r#"match(file="lookup.csv", field=[ip,host], column=[a,b], glob=true, strict=true)"#,
        "CQL_GLOB_MATCH_KEYS",
    );
    ready(r#"match(file="lookup.csv", field=[ip], column=[a], glob=true, strict=true)"#);
    ready(r#"match(file="lookup.csv", field=ip, mode=cidr, ignoreCase=false, strict=true)"#);
    ready(r#"match(file="lookup.csv", field=ip, mode=glob, ignoreCase=true, strict=true)"#);
    ready(
        r#"match(file="lookup.csv", field=[ip,host], mode=string, ignoreCase=true, strict=true)"#,
    );
}

#[test]
fn lookup_names_and_table_usage_are_checked() {
    for query in [
        r#"match(file="hosts", field=host, strict=true)"#,
        r#"matchAsArray(file="hosts.txt", field=host, nrows=2)"#,
        r#"cidr(ip, file="networks.txt", column=network)"#,
        r#"readFile("hosts.json")"#,
        r#"readFile("hosts.csv", "other.txt")"#,
    ] {
        invalid(query, "CQL_ARGUMENT_VALUE");
    }
    let definition = "defineTable({host=*}, name=hosts, include=host)";
    invalid(&format!("{definition} | count()"), "CQL_TABLE_UNUSED");
    for query in [
        "match(file=hosts, field=host, strict=true)",
        "match(table=hosts, field=host, strict=true)",
        "matchAsArray(file=hosts, field=host, nrows=2)",
        "cidr(ip, file=hosts, column=host)",
        "case {* | match(file=hosts, field=host, strict=true)}",
        r#"readFile(["others.CSV", hosts])"#,
        r#"readFile("others.CSV", hosts)"#,
        "defineTable({readFile(hosts)}, name=derived, include=host) | readFile(derived)",
    ] {
        ready(&format!("{definition} | {query}"));
    }
    unsupported(
        &format!("{definition} | match(file=?lookup, field=host, strict=true)"),
        "CQL_UNSUPPORTED_PARAMETER",
    );
    unsupported(
        "defineTable({host=*}, name=?lookup, include=host) | readFile(hosts)",
        "CQL_UNSUPPORTED_PARAMETER",
    );
    ready(r#"match(file="hosts.JSON", field=host, strict=true)"#);
    ready(r#"readFile("hosts.CSV")"#);
}

#[test]
fn correlation_needs_two_queries_and_connected_mandatory_queries() {
    invalid("correlate(A:{kind=a})", "CQL_CORRELATION_BINDINGS");
    unsupported(
        "correlate(A:{kind=a}, B:{kind=b}, globalConstraints=?g)",
        "CQL_UNSUPPORTED_PARAMETER",
    );
    unsupported(
        "correlate(A:{kind=a | case {* | user <=> B.user}}, B:{kind=b})",
        "CQL_UNSUPPORTED_LINK_CONTEXT",
    );
    ready(r#"correlate(A:{kind=a}, aggregation=[N:{count()} after:"A"])"#);
    for query in [
        "correlate(A:{kind=a}, B:{kind=b})",
        "correlate(A:{kind=a}, B:{kind=b | user != A.user})",
        "correlate(A:{kind=a}, B:{kind=b | user <=> A.user}, C:{kind=c})",
        "correlate(A:{kind=a | user <=> B.user}, B:{kind=b}, C:{kind=c | user <=> D.user}, D:{kind=d})",
        "correlate(A:{kind=a}, B:{kind=b}, aggregation=[N:{user <=> A.user | user <=> B.user | count()}])",
    ] {
        invalid(query, "CQL_CORRELATION_UNLINKED");
    }
    invalid(
        "correlate(A:{kind=a}, B:{kind=b | user <=> A.user}, within=500ms)",
        "CQL_ARGUMENT_RANGE",
    );
    for query in [
        "correlate(A:{kind=a} include:[], B:{kind=b | user <=> A.user})",
        "correlate(A:{kind=a}, B:{kind=b | user <=> A.user}, globalConstraints=[])",
    ] {
        invalid(query, "CQL_ARGUMENT_VALUE");
    }
    for query in [
        "correlate(A:{kind=a | user <=> B.user}, B:{kind=b}, within=1s)",
        "correlate(A:{kind=a}, B:{kind=b}, globalConstraints=[user])",
        "correlate(A:{kind=a}, B:{kind=b}, C:{kind=c | user <=> A.user | user <=> B.user})",
        "correlate(query=[A:{kind=a}, B:{kind=b | user <=> A.user}, C:{kind=c | user <=> B.user}])",
    ] {
        ready(query);
    }
}

#[test]
fn format_counts_referenced_fields_and_checks_specifiers() {
    for query in [
        r#"format("%s on %s", field=[user])"#,
        r#"format("%s", field=[user,host])"#,
        r#"format("{} {}", field=[user,host])"#,
        r#"format("%q", field=user)"#,
        r#"format("%tJ", field=user)"#,
        r#"format("%1$s %<s", field=[user,host])"#,
        r#"format("%0$s", field=user)"#,
        r#"format("broken %", field=[])"#,
    ] {
        invalid(query, "CQL_ARGUMENT_VALUE");
    }
    for query in [
        r#"format("%1$s %1$s", field=user)"#,
        r#"format("100%% %s", field=user)"#,
        r#"format("%2$s %s %s", field=[user,host])"#,
        r#"format("%2$s %<s", field=[user,host])"#,
        r#"format("%s %% %<s", field=[user,host])"#,
        r#"format("%2$s", field=[user,user])"#,
        r#"format("%,.2f and %hX", field=[a,b])"#,
        r#"format("%,i", field=a)"#,
        r#"format("%.2F", field=a)"#,
        r#"format("%1$tY-%<tm", field=@timestamp)"#,
        r#"format("%tY-%<tm-%<td", field=@timestamp)"#,
        r#"format("%s %<s", field=a)"#,
        r#"format("static%n", field=[])"#,
    ] {
        ready(query);
    }
    unsupported(
        r#"format("%s", field=?fields)"#,
        "CQL_UNSUPPORTED_PARAMETER",
    );
}

#[test]
fn time_arguments_check_literal_syntax() {
    for query in [
        r#"formatTime("%J", as=day)"#,
        r#"formatTime("%2d", as=day)"#,
        r#"formatTime("%Y", as=day, timezone="Europe/Nowhere City")"#,
        r#"formatTime("%Y", as=day, timezone="GMT+18:01")"#,
        r#"formatTime("%Y", as=day, timezone="+19:00")"#,
        r#"parseTimestamp("YYYY-MM-DDTHH:mm:ssZ", field=ts)"#,
        r#"parseTimestamp("iso8601", field=ts)"#,
        r#"parseTimestamp("yyyy'T", field=ts)"#,
        r#"parseTimestamp("MMMMMM", field=ts)"#,
        r#"parseTimestamp("yyyy]", field=ts)"#,
        r#"x := duration("5 parsecs")"#,
        r#"duration("1h30m")"#,
        r#"duration("9223372036854775808ms")"#,
    ] {
        invalid(query, "CQL_ARGUMENT_VALUE");
    }
    for query in [
        r#"formatTime("%FT%T%z %%", as=day, timezone="Etc/GMT+5")"#,
        r#"formatTime("%Y", as=day, timezone="UTC+05:30")"#,
        r#"formatTime("%Y", as=day, timezone="Europe/New_Region")"#,
        r#"parseTimestamp("yyyy-MM-dd'T'HH:mm:ss[.SSSSSSSSS]XXXXX", field=ts)"#,
        r#"parseTimestamp("SECONDS", field=ts)"#,
        r#"parseTimestamp("yyyy-MM-dd['T'HH:mm", field=ts)"#,
        r#"duration("0ms")"#,
        r#"duration("1 month")"#,
        r#"duration("5 hrs")"#,
    ] {
        ready(query);
    }
    unsupported(
        r#"formatTime("%Y", as=day, timezone=?tz)"#,
        "CQL_UNSUPPORTED_PARAMETER",
    );
}

#[test]
fn time_zone_names_are_checked() {
    for zone in [
        "EDT",
        "PDT",
        "CEST",
        "AEST",
        "utc",
        "gmt",
        "Mars",
        "Berlin",
        "Eastern",
        "UTC2",
        "New_York",
        "europe/berlin",
        "EUROPE/BERLIN",
        "America/new_york",
        "America/",
        "/Berlin",
        "Mars/Phobos",
        "Europe/Ber.lin",
        "Europe/Ber~lin",
    ] {
        for query in [
            format!(r#"formatTime("%F %T", as=day, timezone="{zone}")"#),
            format!(r#"timeChart(span=1d, timezone="{zone}")"#),
        ] {
            invalid(&query, "CQL_ARGUMENT_VALUE");
        }
    }
    for zone in [
        "UTC",
        "GMT",
        "Z",
        "GMT0",
        "GMT+0",
        "UTC-5",
        "-0500",
        "+05:30",
        "PST",
        "CST",
        "HST",
        "JST",
        "EST5EDT",
        "GB-Eire",
        "NZ-CHAT",
        "W-SU",
        "Japan",
        "US/Eastern",
        "Etc/GMT+5",
        "SystemV/EST5",
        "America/Argentina/Buenos_Aires",
        "America/Port-au-Prince",
        "Africa/Dar_es_Salaam",
        "Europe/New_Region",
    ] {
        let result = check(&format!(
            r#"formatTime("%F %T", as=day, timezone="{zone}") | count()"#
        ));
        assert_eq!(result.outcome, Outcome::Ready, "{zone}: {result:?}");
        assert!(result.diagnostics.is_empty(), "{zone}: {result:?}");
    }
    // Every name without an area.
    let names = "ACT AET AGT ART AST BET BST CAT CET CNT CST CST6CDT CTT Cuba EAT ECT EET EST EST5EDT \
        Egypt Eire GB GB-Eire GMT GMT0 Greenwich HST Hongkong IET IST Iceland Iran Israel JST Jamaica \
        Japan Kwajalein Libya MET MIT MST MST7MDT NET NST NZ NZ-CHAT Navajo PLT PNT PRC PRT PST \
        PST8PDT Poland Portugal ROK SST Singapore Turkey UCT UT UTC Universal VST W-SU WET Z Zulu";
    for zone in names.split_whitespace() {
        let result = check(&format!(
            r#"formatTime("%T", as=day, timezone="{zone}") | count()"#
        ));
        assert_eq!(result.outcome, Outcome::Ready, "{zone}: {result:?}");
    }
}

#[test]
fn abbreviations_that_mean_another_time_zone_get_a_note() {
    for (zone, meaning, name) in [
        ("EST", "-05:00", "America/New_York"),
        ("MST", "-07:00", "America/Denver"),
        ("BST", "Asia/Dhaka", "Europe/London"),
        ("AST", "America/Anchorage", "America/Halifax"),
    ] {
        let result = check(&format!(
            r#"formatTime("%F %T", as=day, timezone={zone}) | count()"#
        ));
        assert_eq!(result.outcome, Outcome::Ready, "{zone}: {result:?}");
        let [note] = result.diagnostics.as_slice() else {
            panic!("{zone}: {result:?}");
        };
        assert_eq!(note.code, "CQL_TIMEZONE_ABBREVIATION", "{note:?}");
        assert!(note.message.contains(meaning), "{note:?}");
        assert!(note.message.contains(name), "{note:?}");
    }
}

#[test]
fn function_specific_literal_values_are_checked() {
    for query in [
        r#"array:sort("tags[]", order=ASC)"#,
        r#"array:sort("tags[]", type=hex)"#,
        r#"unit:convert(x,to="MB/minute")"#,
        r#"unit:convert(x,to="MB per minute")"#,
        r#"hashRewrite(field=user, salt="sample salt")"#,
        r#"parseInt(bytes, endian=LE)"#,
        r#"parseUri(field=url, defaultBase="https://example.org")"#,
        r#"groupBy(ip, limit=max) | reverseDns(ip, server="resolver.example")"#,
        "communityId(sourceip=src, destinationip=dst, proto=proto, sourceport=port)",
        "communityId(sourceip=src, destinationip=dst, proto=proto, icmpcode=code)",
        "transpose(pivot=x, header=y)",
        "transpose(pivot=x, column=y)",
        "worldMap()",
        "worldMap(lat=lat)",
        "worldMap(lat=lat, lon=lon, ip=ip)",
        "readFile([])",
        "top([])",
        "series([])",
    ] {
        invalid(query, "CQL_ARGUMENT_VALUE");
    }
    for query in [
        "geohash(lat=lat, lon=lon, precision=0)",
        "geohash(lat=lat, lon=lon, precision=13)",
        "worldMap(ip=ip, precision=13)",
        "subnet(ip, bits=33)",
    ] {
        invalid(query, "CQL_ARGUMENT_RANGE");
    }
    for query in [
        r#"array:sort("tags[]", order=asc)"#,
        r#"array:sort("tags[]", order=descending)"#,
        r#"unit:convert(x,to="MB/min")"#,
        r#"unit:convert(x,to="custom_unit")"#,
        r#"hashRewrite(field=user, salt="sample-salt_2.0")"#,
        "parseInt(bytes, endian=little, radix=16)",
        r#"parseUri(field=url, defaultBase="https://")"#,
        r#"parseUri(field=url, defaultBase="//")"#,
        "communityId(sourceip=src, destinationip=dst, proto=proto, sourceport=srcport, destinationport=dstport)",
        "transpose(header=x, column=y)",
        "worldMap(lat=lat, lon=lon)",
        "worldMap(ip=ip)",
        "geohash(lat=lat, lon=lon, precision=12)",
        "subnet(ip, bits=0)",
        "subnet(ip, bits=32)",
        "top([ip])",
        "series([user])",
    ] {
        ready(query);
    }
    unsupported(
        "parseUri(field=url, defaultBase=?base)",
        "CQL_UNSUPPORTED_PARAMETER",
    );
}

#[test]
fn replace_reports_references_to_missing_regex_groups() {
    for query in [
        r#"replace("(a)", with="$2", field=x)"#,
        r#"replace("(a)", with="$10", field=x)"#,
        r#"replace("(a)", replacement="$2", field=x)"#,
        r#"replace("(a)", with="$", field=x)"#,
        r#"replace("(?<tag>a)", with="${tag}", field=x)"#,
        r#"replace("(?:a)(b)", with="$2", field=x)"#,
    ] {
        invalid(query, "CQL_ARGUMENT_VALUE");
    }
    for query in [
        r#"replace("(a)", with="$0", field=x)"#,
        r#"replace("[(](?<named>a)(?:b)(c)", with="$1/$2", field=x)"#,
        r#"replace("(a)", with="\\$2", field=x)"#,
    ] {
        ready(query);
    }
}

#[test]
fn generation_checks_argument_values_after_lowering() {
    for (stage, code) in [
        (
            json!({
                "op": "call", "function": "array:contains",
                "args": [
                    {"value": {"kind": "literal", "value": "tags"}},
                    {"name": "value", "value": {"kind": "literal", "value": "x"}}
                ]
            }),
            "CQL_ARGUMENT_TYPE",
        ),
        (
            json!({
                "op": "correlate",
                "queries": [
                    {"name": "A", "plan": {"source": {}}},
                    {"name": "B", "plan": {"source": {}}},
                    {"name": "C", "plan": {"source": {}}}
                ],
                "links": [{"from": "B", "field": "host", "to": "A", "key": "host"}],
                "within": "1m"
            }),
            "CQL_CORRELATION_UNLINKED",
        ),
    ] {
        let request = serde_json::from_value(json!({
            "schema_version": 1,
            "input": {"mode": "plan", "plan": {"source": {}, "steps": [stage]}}
        }))
        .unwrap();
        let result = app::generate(request, None);
        assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
        assert!(result.query.is_none(), "{result:?}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{result:?}"
        );
    }
}

#[test]
fn timestamp_epoch_aliases_are_case_insensitive() {
    for format in [
        "nanoseconds",
        "NanoSeconds",
        "unixtimemilliseconds",
        "UnixTimeMilliseconds",
    ] {
        ready(&format!(r#"parseTimestamp("{format}", field=ts)"#));
    }
}

#[test]
fn conversion_accepts_subsecond_rate_units() {
    for rate in ["ms", "us", "ns"] {
        ready(&format!(r#"unit:convert(rate, to="MB/{rate}")"#));
    }
}

#[test]
fn unknown_functions_leave_table_usage_unresolved() {
    unsupported(
        r#"defineTable(name="t", query={a=1}, include=[b]) | lookup(t, on=b)"#,
        "CQL_UNSUPPORTED_FUNCTION",
    );
    ready(r#"remoteTable(connection=c, name=t, query="select user from events") | count()"#);
}

#[test]
fn table_names_cannot_contain_periods() {
    for table in ["x.csv", "x.y", ".x"] {
        invalid(
            &format!(
                r#"defineTable(name="{table}", query={{a=1}}, include=[b]) | readFile("{table}")"#
            ),
            "CQL_ARGUMENT_VALUE",
        );
    }
    ready(r#"defineTable(name="x-y", query={a=1}, include=[b]) | readFile("x-y")"#);
}

#[test]
fn collect_and_rename_reject_empty_lists() {
    for query in [
        "collect([])",
        "collect(fields=[], limit=2)",
        "rename([])",
        "rename(field=[])",
    ] {
        invalid(query, "CQL_ARGUMENT_VALUE");
    }
    ready("collect([a], limit=2)");
    ready("rename([[a,b]])");
}

#[test]
fn format_rejects_widths_above_the_field_width_limit() {
    ready(r#"format("%1048576s", field=a)"#);
    for query in [
        r#"format("%1048577s", field=a)"#,
        r#"format("%1$01048577s", field=a)"#,
        r#"format("%2147483648s", field=a)"#,
    ] {
        invalid(query, "CQL_ARGUMENT_VALUE");
    }
}

#[test]
fn argument_limits_for_bucketing_and_joins() {
    for query in [
        "bucket(span=-1)",
        "timeChart(span=-1)",
        "bucket(minSpan=-1)",
        "timeChart(minSpan=-0)",
        "bucket(function=window(count(), buckets=0), span=1h)",
        "timeChart(function=window(count(), buckets=1501), span=1h)",
        "selfJoin(field=user, where=[{a=1},{b=1}], limit=1000001)",
    ] {
        invalid(query, "CQL_ARGUMENT_RANGE");
    }
    for query in [
        "bucket(span=auto, minSpan=1m)",
        "timeChart(span=1h)",
        "bucket(function=window(count(), buckets=1), span=1h)",
        "timeChart(function=window(count(), buckets=1500), span=1h)",
        "selfJoin(field=user, where=[{a=1},{b=1}], limit=1)",
        "selfJoin(field=user, where=[{a=1},{b=1}], limit=1000000)",
    ] {
        ready(query);
    }
}

#[test]
fn argument_limits_for_duration_precision_and_array_indices() {
    for query in [
        "formatDuration(field=elapsed, precision=8)",
        r#"formatDuration(field=elapsed, precision="8")"#,
        "concatArray(field=items, from=3, to=2)",
    ] {
        invalid(query, "CQL_ARGUMENT_RANGE");
    }
    for query in [
        "formatDuration(field=elapsed, precision=0)",
        "formatDuration(field=elapsed, precision=7.0)",
        "concatArray(field=items, from=2, to=2)",
        "concatArray(field=items, from=2)",
        "concatArray(field=items, to=0)",
    ] {
        ready(query);
    }
}

#[test]
fn argument_limits_for_format_directive_precision() {
    for directive in [
        "%.20d",
        "%.20i",
        "%.20o",
        "%.20x",
        "%.20X",
        "%.20f",
        "%.20e",
        "%.20E",
        "%.20g",
        "%.20G",
        "%1$+030.20f",
        "%.20hf",
        "%1$s %<.20f",
        "%.000000000020f",
        "%.99999999999999999999999f",
        "%.20b",
        "%.20c",
        "%.20tF",
    ] {
        invalid(
            &format!("format(\"{directive}\", field=value)"),
            "CQL_ARGUMENT_RANGE",
        );
    }
    invalid(r#"format("%.20n", field=[])"#, "CQL_ARGUMENT_RANGE");
    invalid(r#"format("%.20%", field=[])"#, "CQL_ARGUMENT_RANGE");
    invalid("format(%.20d, field=value)", "CQL_ARGUMENT_RANGE");
    for query in [
        r#"format("%.19f", field=value)"#,
        r#"format("%1$+030.19f", field=value)"#,
        r#"format("%.00000000000000000000000000000000019f", field=value)"#,
        r#"format("%.20s", field=value)"#,
        r#"format("%.20hs", field=value)"#,
        r#"format("%.99999999999999999999999s", field=value)"#,
        r#"format("%%.20f %s", field=value)"#,
        "format(%.19d, field=value)",
        "format(%.20s, field=value)",
    ] {
        ready(query);
    }
}

#[test]
fn zero_precision_float_formats_explain_scientific_notation() {
    for (query, integer) in [
        (r#"format("%.0f", field=size)"#, "%d"),
        (r#"shown := format("%,.0f bytes", field=size)"#, "%,d"),
        (r#"format("%1$+,020.00f", field=size)"#, "%1$+,020d"),
        (r#"format("%s %<-.0f", field=size)"#, "%<-d"),
        (r#"format("%% %.0f", field=size)"#, "%d"),
        ("format(%.0f, field=size)", "%d"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        let advice = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_FORMAT_SCIENTIFIC")
            .unwrap_or_else(|| panic!("{query}: {result:?}"));
        assert_eq!(advice.severity, Severity::Info);
        assert!(
            advice
                .message
                .contains("above 1,000,000,000 or below -1,000,000,000")
        );
        assert!(advice.message.contains(&format!("Use {integer}")));
    }
    for query in [
        r#"format("%f %.1f %.2f %,.12f", field=[a,b,c,d])"#,
        r#"format("%%.0f %,d", field=size)"#,
        r#"format("%s", field=size)"#,
        r#"format("%d", field=size)"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FORMAT_SCIENTIFIC"),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn a_minus_sign_in_a_time_window_points_to_the_future() {
    let advice = |query: &str, rewrite: &str| {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| {
                d.code == "CQL_FUTURE_TIME" && d.message.ends_with(&format!("write {rewrite}."))
            }),
            "{query}: {result:?}"
        );
        result
    };
    for (query, rewrite) in [
        ("setTimeInterval(start=2d, end=-1d)", "end=1d"),
        ("setTimeInterval(start=2d, end=(-1d))", "end=1d"),
        (r#"setTimeInterval(start="2d", end="-1d")"#, r#"end="1d""#),
        (r#"setTimeInterval(start="2d", end="-1 d")"#, r#"end="1 d""#),
        ("setTimeInterval(start=-1d@d, end=now@d)", "start=1d@d"),
        (
            r#"join({user=*}, field=user, start="2h", end="-1h")"#,
            r#"end="1h""#,
        ),
        (
            r#"defineTable(query={user=*}, name="users", include=[user], end="-5m") | match(file=users, field=user)"#,
            r#"end="5m""#,
        ),
        (
            r#"remoteTable(connection=example, name=users, query={user=*}, include=[user], end="-5m") | match(file=users, field=user)"#,
            r#"end="5m""#,
        ),
        (
            r#"readPersistedAggregation(view=example, tag=example, end="-5m")"#,
            r#"end="5m""#,
        ),
    ] {
        let result = advice(query, rewrite);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    }
    for (query, rewrite) in [
        ("setTimeInterval(start=-1d)", "start=1d"),
        (
            r#"setTimeInterval(start="-7d", end="-1d")"#,
            r#"start="7d""#,
        ),
        (
            r#"setTimeInterval(start=?{lookback="-5m"})"#,
            r#"start="5m""#,
        ),
        ("join({user=*}, field=user, start=-5m)", "start=5m"),
        (
            r#"defineTable(query={user=*}, name="users", include=[user], start="-5m") | match(file=users, field=user)"#,
            r#"start="5m""#,
        ),
    ] {
        advice(query, rewrite);
        invalid(query, "CQL_TIME_INTERVAL_ORDER");
    }
    for query in [
        "setTimeInterval(start=- 5m)",
        "setTimeInterval(start=1h, end=- 5m)",
        "setTimeInterval(start=-\t5m)",
        "setTimeInterval(start=(- 5m))",
        "setTimeInterval(start=-/* comment */5m)",
        "join({user=*}, field=user, start=- 5m)",
        r#"defineTable(query={user=*}, name="users", include=[user], end=- 5m) | match(file=users, field=user)"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SYNTAX" && d.message.contains("and write 5m.")),
            "{query}: {result:?}"
        );
    }
    invalid("setTimeInterval(start=- 123)", "CQL_SYNTAX");
    for query in [
        "eval(n=- 5)",
        r#"eval(text="- 5m")"#,
        r#"join({text="- 5m"}, field=user, start=5m)"#,
    ] {
        ready(query);
    }
}

#[test]
fn append_aggregation_needs_result_rows_and_a_single_aggregate_argument() {
    for query in [
        "appendAggregation(count())",
        "a=1 | appendAggregation(count())",
        "join({a=1}, field=b) | appendAggregation(count())",
        "groupBy(a, function=appendAggregation(count()))",
    ] {
        invalid(query, "CQL_SEQUENCE_PLACEMENT");
    }
    for query in [
        "groupBy(a) | appendAggregation(count())",
        "count() | appendAggregation(count())",
        "head(5) | a=1 | z:=1 | appendAggregation(count())",
        "tail(5) | appendAggregation(count())",
        "sort(a,limit=max) | appendAggregation(count())",
        "table(a,limit=max) | appendAggregation(count())",
        r#"createEvents(["one"]) | appendAggregation(count())"#,
        r#"readFile("example.csv") | select(a) | appendAggregation(count())"#,
        "head(5) | appendAggregation({count() | x:=1})",
        "groupBy(a,function=[count(),sum(b)])",
    ] {
        ready(query);
    }
    invalid(
        "head(5) | appendAggregation([count(), sum(b)])",
        "CQL_AGGREGATE_REQUIRED",
    );
    ready("array:reduceColumn(times, var=x, function=[avg(x), max(x)])");
}

#[test]
fn pretty_print_checks_the_indent_and_width_bounds() {
    for query in [
        "xml:prettyPrint(step=21)",
        "xml:prettyPrint(step=-1)",
        "xml:prettyPrint(width=0)",
        "xml:prettyPrint(width=-1)",
        "json:prettyPrint(step=1)",
        "json:prettyPrint(step=-1)",
    ] {
        invalid(query, "CQL_ARGUMENT_RANGE");
    }
    for query in [
        "xml:prettyPrint(step=0,width=1)",
        "xml:prettyPrint(step=20)",
        "json:prettyPrint(step=2)",
        "json:prettyPrint(step=100)",
    ] {
        ready(query);
    }
}

#[test]
fn format_time_accepts_fields_and_numeric_literals_instead_of_computed_inputs() {
    for value in [
        "now()",
        "a+1",
        "if(a>0,then=1,else=2)",
        "text:length(a)",
        "-now()",
    ] {
        let query = format!(r#"x := formatTime("%F", field={value})"#);
        let checked = check(&query);
        assert_eq!(
            checked.outcome,
            Outcome::Unsupported,
            "{query}: {checked:?}"
        );
        assert!(
            checked
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_ARGUMENT_EXPRESSION"
                    && d.message.contains("Assign")),
            "{query}: {checked:?}"
        );
    }
    for value in ["stamp", r#""a b""#, "1700000000000", "-1", "-1.25"] {
        ready(&format!(r#"x := formatTime("%F", field={value})"#));
    }
    ready(r#"x := formatTime("%F")"#);
    ready(r#"text:trim(if(a>0,then=" x ",else=" y "))"#);
}

#[test]
fn regex_limits_and_column_widths_stay_inside_their_bounds() {
    for query in [
        r#"regex("(?<x>a)", limit=501)"#,
        "parseFixedWidth(columns=[a, b], widths=[3, 0])",
        "parseFixedWidth(columns=[a, b], widths=[3, -1])",
    ] {
        invalid(query, "CQL_ARGUMENT_RANGE");
    }
    for query in [
        r#"regex("(?<x>a)", limit=500)"#,
        r#"regex("(?<x>a)", limit=0)"#,
        "parseFixedWidth(columns=[a, b], widths=[3, 1])",
    ] {
        ready(query);
    }
}

#[test]
fn parsed_columns_have_distinct_names() {
    const REPEATED: &str = "Give each column its own name. spare appears more than once.";
    const NONE: &str = "Name at least one column.";
    for (query, message) in [
        (
            "parseCsv(field=line, columns=[spare, host, spare])",
            REPEATED,
        ),
        (
            r#"parseCsv(field=line, columns=[spare, "spare", spare])"#,
            REPEATED,
        ),
        (
            "parseFixedWidth(field=line, columns=[spare, spare], widths=[1, 2])",
            REPEATED,
        ),
        ("parseCsv(field=line, columns=[])", NONE),
        ("parseFixedWidth(field=line, columns=[], widths=[])", NONE),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let messages: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_ARGUMENT_VALUE")
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(messages, [message], "{query}");
    }
    for query in [
        "parseCsv(field=line, columns=[host, Host])",
        "parseCsv(field=line, columns=host)",
        "parseFixedWidth(field=line, columns=[a, b], widths=[1, 1])",
    ] {
        ready(query);
    }
}

#[test]
fn a_chart_weight_takes_one_aggregate() {
    for query in [
        "sankey(source=a, target=b, weight=[count()])",
        "sankey(source=a, target=b, weight=[sum(c), count()])",
        "worldMap(ip=address, magnitude=[count()])",
    ] {
        invalid(query, "CQL_AGGREGATE_REQUIRED");
    }
    for query in [
        "sankey(source=a, target=b, weight=count())",
        "sankey(source=a, target=b, weight={sum(c)})",
        "worldMap(ip=address, magnitude=count())",
    ] {
        ready(query);
    }
}

#[test]
fn numeric_slots_convert_quoted_and_bound_values_before_checking_bounds() {
    for query in [
        r#"percentile(depth, accuracy="0.01")"#,
        r#"percentile(depth, accuracy=" 1e-2 ")"#,
        r#"top(region, error="5")"#,
        r#"parseFixedWidth(payload, columns=[red, blue], widths=["2", "3"])"#,
    ] {
        ready(query);
    }
    for (query, code) in [
        (r#"percentile(depth, accuracy="abc")"#, "CQL_ARGUMENT_TYPE"),
        (r#"percentile(depth, accuracy="0,01")"#, "CQL_ARGUMENT_TYPE"),
        (r#"percentile(depth, accuracy="2")"#, "CQL_ARGUMENT_RANGE"),
        (
            r#"percentile(depth, accuracy="0.99999999999999999999")"#,
            "CQL_ARGUMENT_RANGE",
        ),
        (r#"sample(percentage="150")"#, "CQL_ARGUMENT_RANGE"),
        (
            r#"parseFixedWidth(payload, columns=[red, blue], widths=["0", "3"])"#,
            "CQL_ARGUMENT_RANGE",
        ),
    ] {
        invalid(query, code);
    }
    for (query, value) in [
        ("percentile(depth, accuracy=?{amount=0.01})", "0.01"),
        ("top(region, error=?{amount=5})", "5"),
        (
            "parseFixedWidth(payload, columns=[red, blue], widths=[?amount, 3])",
            "2",
        ),
    ] {
        let result = app::check(
            CheckRequest {
                parameters: BTreeMap::from([("amount".into(), value.into())]),
                schema_version: 1,
                id: None,
                query: query.into(),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let report = check(r#"top(region, error="500")"#);
    assert_eq!(report.outcome, Outcome::Ready, "{:?}", report.diagnostics);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TARGET_REQUIREMENT")
    );
}
