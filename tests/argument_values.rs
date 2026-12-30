use cqlmatic::{
    app,
    contracts::{Acceptance, Analysis, CheckRequest, Context, Outcome, Severity},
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

fn ready(query: &str) {
    let result = check(query);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{query}: {:?}",
        result.diagnostics
    );
}

fn advises(query: &str, severity: Severity, code: Option<&str>, words: &[&str]) {
    let result = check(query);
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.severity == severity
                && code.is_none_or(|code| diagnostic.code == code)
                && words.iter().all(|word| diagnostic.message.contains(word))
        }),
        "{query}: {:?}",
        result.diagnostics
    );
    if severity == Severity::Warning {
        assert_eq!(result.validation.status, Acceptance::Accepted, "{query}");
    }
}

#[test]
fn math_named_operands_require_literal_numbers() {
    for value in ["ratio", "math:abs(ratio)", "2h", "ratio + 1", "1 + 2"] {
        advises(
            &format!("math:mod(size, divisor={value}, as=leftover)"),
            Severity::Error,
            Some("CQL_ARGUMENT_TYPE"),
            &["divisor", "size % "],
        );
        advises(
            &format!("raised := math:pow(size, exponent={value})"),
            Severity::Error,
            Some("CQL_ARGUMENT_TYPE"),
            &[
                "exponent",
                "math:log(size)",
                "raised := math:exp(",
                "positive",
            ],
        );
    }
    ready("math:mod(size, divisor=3)");
    ready("math:pow(size, exponent=0.5)");
    ready("log_base := math:log(size) | scaled := log_base * ratio | raised := math:exp(scaled)");
}

#[test]
fn borrowed_calculation_operators_explain_supported_forms() {
    for expression in ["size ^ ratio", "size ** ratio"] {
        for query in [
            format!("raised := {expression}"),
            format!("eval(raised={expression})"),
            format!("test({expression} > 0)"),
            format!("if(condition={expression} > 0, then=1, else=0)"),
            format!("round({expression})"),
        ] {
            advises(
                &query,
                Severity::Error,
                None,
                &["math:log(size)", " * ratio", "positive"],
            );
        }
    }
    for expression in ["size^ratio", "size**ratio"] {
        for query in [
            format!("raised := {expression}"),
            format!("eval(raised={expression})"),
            format!("test({expression} > 0)"),
            format!("if(condition={expression} > 0, then=1, else=0)"),
        ] {
            advises(
                &query,
                Severity::Warning,
                None,
                &["one field name", "math:log(size)", " * ratio"],
            );
        }
    }
    for expression in ["size ^ 2", "size ** 2"] {
        advises(
            &format!("raised := {expression}"),
            Severity::Error,
            None,
            &["math:pow(size, exponent=2)"],
        );
    }
    for expression in ["size^2", "size**2"] {
        advises(
            &format!("raised := {expression}"),
            Severity::Warning,
            None,
            &["math:pow(size, exponent=2)"],
        );
    }
    for (expression, replacement) in [
        ("size mod ratio", "size % ratio"),
        ("size div ratio", "size / ratio"),
        ("size <> ratio", "size != ratio"),
        ("size === ratio", "size == ratio"),
    ] {
        for query in [
            format!("raised := {expression}"),
            format!("test({expression})"),
            format!("eval(raised={expression})"),
            format!("if(condition={expression}, then=1, else=0)"),
        ] {
            advises(&query, Severity::Error, None, &[replacement]);
        }
    }
    advises("size <> 5", Severity::Error, None, &["size!=5"]);
    advises(
        "raised := size div ratio",
        Severity::Error,
        None,
        &["math:floor()"],
    );
    // The steps of the message can take the place of the assignment, so they write its field.
    for power in ["size ^ ratio", "size ** ratio", "size^ratio", "size**ratio"] {
        let query = |steps: &str| {
            format!(r#"createEvents(["x"]) | size := 2 | ratio := 3 | {steps} | select([raised])"#)
        };
        let result = check(&query(&format!("raised := {power}")));
        let mut messages = result.diagnostics.iter().map(|d| d.message.as_str());
        let steps = messages.find_map(|text| text.split_once(" write ")?.1.split_once(". "));
        ready(&query(steps.unwrap().0));
        let part = check(&format!("raised := 1 + {power}"));
        let message = &part.diagnostics[0].message;
        assert!(message.contains("| power_result := math:exp("), "{message}");
    }
    // So do the steps for a base that needs one of its own.
    for (power, field) in [
        ("(size + 1) ^ 2", "raised"),
        ("(size + 1)**2", "raised"),
        ("1 + (size + 1) ^ 2", "power_result"),
    ] {
        let result = check(&format!("raised := {power}"));
        let message = &result.diagnostics[0].message;
        let steps = message.split_once(" Write ").unwrap().1;
        assert_eq!(
            steps,
            format!("power_base := (size + 1) | {field} := math:pow(power_base, exponent=2)."),
            "{message}"
        );
        ready(&format!("size := 2 | {}", steps.trim_end_matches('.')));
    }
    ready(r#"raised := getField("size**ratio")"#);
    ready(r#""size^ratio" := 2 | raised := size^ratio"#);
    ready("raised := size*ratio");
    ready("eval(div=ratio, mod=size)");
}

#[test]
fn glued_filter_text_reports_separate_terms() {
    for (query, advice) in [
        ("host=?{endpoint=worker}.zone", "parameter's value"),
        (r#"part="north"-blue"#, "inside the double quotes"),
        (r#"part="north":8080"#, "inside the double quotes"),
        (r#"part="north"@east"#, "inside the double quotes"),
        (r#"part="north""east""#, "inside the double quotes"),
        (
            r#"part=north"east""#,
            "put the whole value in double quotes",
        ),
        (
            r#"path=C:\"Shared Files""#,
            "put the whole value in double quotes",
        ),
        ("part=/north/.east", "inside the regex"),
    ] {
        advises(
            query,
            Severity::Warning,
            Some("CQL_FILTER_GLUED_TEXT"),
            &["separate filter", advice],
        );
    }
    let result = check(r#"host=?"endpoint"-blue"#);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_FILTER_GLUED_TEXT" && d.message.contains("parameter's value")),
        "{:?}",
        result.diagnostics
    );
    for query in [
        r#"part="north"and zone=*"#,
        r#"part="north"or zone=*"#,
        r#"part="north"not zone=*"#,
        r#"part="north"zone=1"#,
        r##"part="north"#type=event"##,
        r#"part="north"zone /* gap */ like "east""#,
        r#"(part="north")"#,
        r#"array:exists("paths[]", condition={part="north"})"#,
        r#"part="north"| head(3)"#,
        r#"part="north"// comment"#,
        r#"part="north"/* comment */"#,
        "part=\"north\"\nzone",
        r#"part="north"!zone=1"#,
        "part=?endpoint-blue",
        "part=?endpoint.zone",
        r#"host=?{prefix="demo"}?suffix"#,
    ] {
        assert!(
            check(query)
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_FILTER_GLUED_TEXT"),
            "{query}"
        );
    }
}

#[test]
fn sliding_time_span_requires_a_unit() {
    for span in ["60", "\"60\""] {
        advises(
            &format!("head(10) | slidingTimeWindow(count(), span={span})"),
            Severity::Error,
            Some("CQL_UNSUPPORTED_DURATION"),
            &["span=60s"],
        );
    }
    ready("head(10) | slidingTimeWindow(count(), span=60s)");
}

#[test]
fn json_output_name_must_differ_from_inputs() {
    for fields in ["entry", "[owner, entry]", "[\"entry\", owner]"] {
        advises(
            &format!("writeJson({fields}, as=entry)"),
            Severity::Error,
            Some("CQL_ARGUMENT_VALUE"),
            &["entry", "different output field"],
        );
    }
    ready("writeJson([owner, entry], as=record)");
}

#[test]
fn array_bindings_refuse_paths_and_tag_names() {
    let query = |function: &str, name: &str| match function {
        "array:filter" => format!(
            r#"array:filter("entries[]", function={{"{name}"=active}}, var="{name}", asArray="out[]")"#
        ),
        "array:eval" => format!(
            r#"array:eval("entries[]", function={{out := upper("{name}")}}, var="{name}", asArray="out[]")"#
        ),
        "objectArray:eval" => format!(
            r#"objectArray:eval("entries[]", function={{out := upper("{name}.kind")}}, var="{name}", asArray="out[]")"#
        ),
        "objectArray:exists" => format!(
            r#"objectArray:exists("entries[]", condition={{"{name}.kind"=active}}, var="{name}")"#
        ),
        _ => format!(r#"{function}("entries[]", condition={{"{name}"=active}}, var="{name}")"#),
    };
    for function in [
        "array:eval",
        "array:exists",
        "objectArray:eval",
        "objectArray:exists",
    ] {
        for name in ["item.value", "item[", "item]", "@item", "#item"] {
            advises(
                &query(function, name),
                Severity::Error,
                Some("CQL_ARRAY_BINDING"),
                &["simple", "var=item"],
            );
        }
        for name in ["item", "item-1", "my item", "1item", "item:x"] {
            ready(&query(function, name));
        }
    }
    for name in ["item", "item-1", "my item", "item.value", "@item"] {
        ready(&query("array:filter", name));
    }
}

#[test]
fn chart_rate_denominators_are_checked_on_both_sides() {
    for function in ["bucket", "timeChart"] {
        advises(
            &format!(r#"{function}(span=1h, unit="red green blue, yellow")"#),
            Severity::Error,
            Some("CQL_ARGUMENT_VALUE"),
            &["unit", "bytes/hour"],
        );
        for unit in [
            "bytes/month",
            "bytes/mins",
            "bytes/hr",
            "bytes/interval",
            "a/b/c",
            "bytes / hour",
            "bytes  /hour",
            "bytes/ hour",
            "bytes/hour ",
            " bytes/hour",
            "bytes/hour to",
            "bytes/5 minutes",
            "events per minute",
            "number of failed logins",
            "logins to hosts to users",
            "failed  logins",
            "",
            "bytes/HOUR",
            "bytes/month to kbytes/hour",
            "bytes/hour to kbytes/month",
            "bytes/hour TO kbytes/day",
            "bytes/1span",
        ] {
            advises(
                &format!(r#"{function}(span=1h, unit="{unit}")"#),
                Severity::Error,
                Some("CQL_ARGUMENT_VALUE"),
                &["unit", "bytes/hour"],
            );
        }
        for unit in [
            "foo/hour",
            "count",
            "a b",
            "bytes /hour",
            "failed logins/day",
            "bytes/hour  to  kbytes/day",
            "failed logins to blocked users",
            "bytes/hour to kbytes/day",
            "bytes/span to kbytes/hour",
            "foo to bar",
            "foo/1h",
            "foo/5minutes",
            "foo/millis",
            "foo/milli",
            "foo/year",
        ] {
            ready(&format!(r#"{function}(span=1h, unit="{unit}")"#));
        }
        advises(
            &format!(
                r#"{function}(span=1h, function=[sum(size), count()], unit=["bytes/hour", "bytes/hr"])"#
            ),
            Severity::Error,
            Some("CQL_ARGUMENT_VALUE"),
            &["bytes/hr"],
        );
    }
}

#[test]
fn whole_numbers_accept_exact_decimal_and_exponent_spellings() {
    for template in [
        "head(N)",
        "tail(N)",
        "sort(size, limit=N)",
        "table([size], limit=N)",
        "groupBy(size, limit=N)",
        "bucket(buckets=N)",
        "collect(size, limit=N)",
        "head(10) | slidingWindow(count(), events=N)",
        "splitString(entry, by=\",\", index=N)",
        "groupBy(size) | transpose(limit=N)",
    ] {
        for number in ["1.0", "1e0", "\"1e0\"", "\"0.01e2\""] {
            ready(&template.replace('N', number));
        }
        for number in ["1.5", "\"1.000000000000000001\"", "15e-1"] {
            let query = template.replace('N', number);
            assert_eq!(check(&query).outcome, Outcome::Invalid, "{query}");
        }
    }
    ready("groupBy(size, limit=1e3)");
    advises(
        "head(1e8)",
        Severity::Error,
        Some("CQL_ARGUMENT_RANGE"),
        &["limit"],
    );
}

#[test]
fn bitfields_accept_quoted_bit_numbers() {
    for (function, argument) in [
        ("extractFlags", "output"),
        ("extractFlagsAsArray", "flagNames"),
        ("extractFlagsAsString", "flagNames"),
    ] {
        let query = |value| {
            format!("bitfield:{function}(field=mask, {argument}=[[{value}, low], [\"2\", high]])")
        };
        ready(&query("\"0\""));
        ready(&query("0"));
        for number in ["\"64\"", "\"-1\"", "\"0.5\""] {
            advises(
                &query(number),
                Severity::Error,
                Some("CQL_ARGUMENT_TYPE"),
                &[],
            );
        }
    }
}

#[test]
fn in_accepts_boolean_scalar_values() {
    for values in ["true", "false", "[true, false]"] {
        ready(&format!("in(active, values={values})"));
    }
}

#[test]
fn eval_names_are_output_fields() {
    ready(
        "eval(timezone=zone, format=pattern, span=duration, limit=size, var=region, unit=scale, as=result)",
    );
    advises(
        "formatTime(format=\"%Y\", timezone=zone)",
        Severity::Error,
        Some("CQL_ARGUMENT_VALUE"),
        &["time zone"],
    );
}

#[test]
fn split_string_warns_when_prefix_already_has_empty_brackets() {
    advises(
        r#"splitString(entry, by=",", as="parts[]")"#,
        Severity::Warning,
        Some("CQL_ARRAY_OUTPUT"),
        &["parts[][0]", "as=parts"],
    );
    assert_eq!(
        check(r#"splitString(entry, by=",", as="parts[]")"#).outcome,
        Outcome::NeedsFix
    );
    ready(r#"splitString(entry, by=",", as=parts)"#);
    ready(r#"splitString(entry, by=",", index=1, as="parts[]")"#);
}

#[test]
fn explicit_conversion_unit_must_match_the_target() {
    for (source, target, example) in [
        ("B", "k", "kB"),
        ("bytes", "kB", "kbytes"),
        ("req", "kreqs", "kreq"),
        ("req", "Kreq", "kreq"),
        ("req", "kreq/month", "kreq"),
    ] {
        let query = format!(r#"unit:convert(size, unit="{source}", to="{target}")"#);
        advises(
            &query,
            Severity::Error,
            Some("CQL_ARGUMENT_VALUE"),
            &[&format!("to=\"{example}\"")],
        );
    }
    for (source, target) in [
        ("req", "kreq/min"),
        ("µs", "kµs"),
        ("%", "k%"),
        ("foo bar", "kfoo bar"),
        ("", "k"),
        ("req", "req"),
        ("req", "Kireq"),
        ("req", "dareq"),
        ("req", "Yireq"),
        ("req", "freq"),
    ] {
        ready(&format!(
            r#"unit:convert(size, unit="{source}", to="{target}")"#
        ));
    }
    assert!(
        check(r#"unit:convert(size, unit=?units, to="kµs")"#)
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_ARGUMENT_VALUE")
    );
    advises(
        r#"unit:convert(size, to="k%")"#,
        Severity::Error,
        Some("CQL_ARGUMENT_VALUE"),
        &[],
    );
}

#[test]
fn parser_values_are_accepted_in_any_letter_case() {
    for query in [
        "kvParse(onDuplicate=KeepFirst)",
        "kvParse(onDuplicate=KEEPFIRST)",
        "kvParse(onDuplicate=\"KeepLast\", separatorPadding=Yes)",
        "b := text:trim(a, mode=Both)",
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
        "kvParse(onDuplicate=first)",
        "parseJson(handleNull=Discard)",
        "sort(a, type=Number)",
        "join({b=1}, field=a, mode=Inner)",
    ] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
}
