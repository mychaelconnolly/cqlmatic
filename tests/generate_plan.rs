use cqlmatic::{app, contracts::*};
use serde_json::{Value, json};

fn generate(input: Value) -> Analysis {
    let request = serde_json::from_value(json!({"schema_version": 1, "input": input})).unwrap();
    app::generate(request, None)
}

#[test]
fn typed_table_preamble_precedes_populated_source_and_filters() {
    let example: Value =
        serde_json::from_str(include_str!("../examples/machine-owner-match.plan.json")).unwrap();
    let source =
        json!({"repo":"synthetic_sessions", "type":"session_events", "event":"SessionOpened"});
    let definition = example["steps"][0].clone();
    let lookup = example["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["function"] == "match")
        .unwrap()
        .clone();
    for tables in 1..=2 {
        let mut steps = vec![definition.clone()];
        if tables == 2 {
            let mut second = definition.clone();
            second["args"][0]["value"]["value"] = json!("backupOwners");
            steps.push(second);
        }
        steps.push(lookup.clone());
        if tables == 2 {
            let mut second = lookup.clone();
            second["args"][0]["value"]["value"] = json!("backupOwners");
            steps.push(second);
        }
        let result = generate(json!({"mode":"plan","plan":{
            "source":source,"filters":[{"op":"eq","field":"region","value":"west"}],"steps":steps
        }}));
        assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
        let query = result.query.unwrap();
        let (preamble, pipeline) = query.split_once(" | #repo").unwrap();
        assert_eq!(preamble.matches("defineTable(").count(), tables, "{query}");
        assert!(
            preamble.starts_with(r#"defineTable(name="machineOwners","#),
            "{query}"
        );
        assert!(pipeline.starts_with(r#" = "synthetic_sessions" | #type = "session_events" | #event_simpleName = "SessionOpened" | region = "west" | match("#), "{query}");
        let request = serde_json::from_value(json!({"schema_version":1, "query":query})).unwrap();
        let checked = app::check(request, None);
        assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
    }
    let late = generate(json!({"mode":"plan","plan":{
        "source":source,"steps":[{"op":"count"},definition,lookup]
    }}));
    assert_eq!(late.outcome, Outcome::Invalid, "{late:?}");
    assert!(
        late.diagnostics
            .iter()
            .any(|d| d.code == "CQL_TABLE_PLACEMENT"),
        "{late:?}"
    );
}

#[test]
fn typed_parameter_expressions_keep_the_reference_and_quote_text() {
    let plan = |expression| {
        json!({"mode":"plan","plan":{"source":{},"steps":[
            {"op":"assign","field":"machine","expression":expression},
            {"op":"count"}
        ]}})
    };
    let result = generate(plan(json!({
        "kind":"parameter","name":"machine choice","default":"oak \"blue\" | maple"
    })));
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert_eq!(
        result.query.as_deref(),
        Some(r#"machine := ?{"machine choice"="oak \"blue\" | maple"} | count(as="_count")"#)
    );

    let result = generate(plan(json!({"kind":"parameter","name":"machine"})));
    assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
    assert!(result.query.is_none());
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_PARAMETER")
    );

    let result = generate(plan(json!({"kind":"literal","value":"?machine"})));
    assert_eq!(
        result.query.as_deref(),
        Some(r#"machine := "?machine" | count(as="_count")"#)
    );
}

#[test]
fn join_defaults_to_the_documented_maximum_and_preserves_explicit_limits() {
    for (limit, expected) in [(None, 200_000), (Some(200), 200)] {
        let mut join = json!({
            "query": {"source": {"repo": "synthetic_assets"}},
            "field": "host", "key": "host", "include": ["owner"], "max_matches": 1
        });
        if let Some(limit) = limit {
            join["limit"] = json!(limit);
        }
        let mut stage = join.clone();
        stage["op"] = json!("join");
        join["source"] = json!({});
        for input in [
            json!({"mode": "plan", "plan": {"source": {}, "steps": [stage]}}),
            json!({"mode": "recipe", "request": {"recipe": "join-pivot", "params": join}}),
        ] {
            let result = generate(input);
            assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
            assert!(
                result
                    .query
                    .unwrap()
                    .contains(&format!("limit={expected}, max=1"))
            );
            assert!(result.diagnostics.iter().any(|d| d.code == "CQL_JOIN_COST"));
        }
    }
}

#[test]
fn typed_equality_rejects_integers_outside_the_json_integer_range() {
    for (number, valid) in [
        ("18446744073709551615", true),
        ("-9223372036854775808", true),
        ("18446744073709551616", false),
        ("-9223372036854775809", false),
    ] {
        let input = serde_json::from_str(&format!(
            r#"{{"mode":"plan","plan":{{"source":{{}},"filters":[{{"op":"eq","field":"account","value":{number}}}]}}}}"#
        ))
        .unwrap();
        let result = generate(input);
        if valid {
            assert_eq!(result.query.unwrap(), format!(r#"account = "{number}""#));
        } else {
            assert!(result.query.is_none(), "{number}: {result:?}");
            assert!(result.diagnostics.iter().any(|d| {
                d.code == "CQL_NUMBER_PRECISION"
                    && d.message.contains("account")
                    && d.message.contains("quotes")
            }));
        }
    }
}

#[test]
fn oversized_numbers_in_numeric_requests_do_not_suggest_quoted_text() {
    let out_of_range = serde_json::from_str::<Value>("18446744073709551616").unwrap();
    let mut comparison = json!({
        "mode": "plan", "plan": {"source": {}, "filters": [{
            "op": "compare", "field": "size", "operator": "gt", "value": out_of_range
        }]}
    });
    for request in [
        json!({"mode": "english", "source": {},
            "text": "count events where size > 18446744073709551616"}),
        comparison.clone(),
        json!({"mode": "plan", "plan": {"source": {}, "steps": [{
            "op": "assign", "field": "size",
            "expression": {"kind": "literal", "value": out_of_range}
        }]}}),
    ] {
        let result = generate(request);
        assert!(result.query.is_none(), "{result:?}");
        let message = &result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_NUMBER_PRECISION")
            .unwrap()
            .message;
        assert!(message.contains("-9223372036854775808"), "{message}");
        assert!(message.contains("18446744073709551615"), "{message}");
        assert!(!message.contains("quotes"), "{message}");
    }
    for boundary in [json!(i64::MIN), json!(u64::MAX)] {
        comparison["plan"]["filters"][0]["value"] = boundary;
        let result = generate(comparison.clone());
        assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    }
}

#[test]
fn generated_control_characters_roundtrip_as_decoded_text() {
    for (filter, expected) in [
        (
            json!({"op": "eq", "field": "command", "value": "cmd\tdir\nline\rreturn"}),
            r#"command = "cmd\u0009dir\u000Aline\u000Dreturn""#,
        ),
        (
            json!({"op": "glob", "field": "command", "pattern": "cmd\tdir*"}),
            r#"command = "cmd\u0009dir*""#,
        ),
        (
            json!({"op": "eq", "field": "command", "value": r"C:\temp"}),
            r#"command = "C:\\temp""#,
        ),
    ] {
        let result = generate(json!({
            "mode": "plan", "plan": {"source": {}, "filters": [filter]}
        }));
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        assert_eq!(result.query.as_deref(), Some(expected));
    }
    let result = generate(json!({
        "mode": "plan", "plan": {"source": {}, "steps": [{
            "op": "match", "field": "command", "arms": [
                {"pattern": {"kind": "literal", "value": "cmd\tdir"}, "plan": {"source": {}}}
            ]
        }]}
    }));
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert_eq!(
        result.query.as_deref(),
        Some(r#"command match { "cmd\u0009dir" => true }"#)
    );
}

/// Every kind of stage that writes text of the request: the input, and the query with `{t}` for that text.
fn plans_with_text(t: &str) -> Vec<(Value, &'static str)> {
    let filter = |filter: Value| json!({"source": {}, "filters": [filter]});
    let arm = |pattern: Value| {
        json!({"source": {}, "steps": [{
            "op": "match", "field": "command", "arms": [{"pattern": pattern, "plan": {"source": {}}}]
        }]})
    };
    vec![
        (
            filter(json!({"op": "eq", "field": "command", "value": t})),
            r#"command = "{t}""#,
        ),
        (
            filter(json!({"op": "eq", "field": "command", "value": format!("{t}*")})),
            r"command = /\A{t}\*\z/",
        ),
        (
            filter(json!({"op": "eq", "field": "command", "value": format!(r"C:\{t}*")})),
            r"command = /\AC:\\{t}\*\z/",
        ),
        (
            filter(json!({"op": "glob", "field": "command", "pattern": format!("{t}*")})),
            r#"command = "{t}*""#,
        ),
        (
            filter(json!({"op": "like", "field": "command", "pattern": t})),
            r#"command like "{t}""#,
        ),
        (
            filter(json!({"op": "regex", "field": "command", "pattern": format!("[{t}]")})),
            r#"regex("[{t}]", field="command", flags="")"#,
        ),
        (
            filter(json!({"op": "exists", "field": t, "present": true})),
            r#""{t}" = "*""#,
        ),
        (json!({"source": {"repo": t}}), r##"#repo = "{t}""##),
        (
            json!({"source": {}, "steps": [
                {"op": "assign", "field": t, "expression": {"kind": "literal", "value": t}}
            ]}),
            r#""{t}" := "{t}""#,
        ),
        (
            json!({"source": {}, "steps": [
                {"op": "group", "keys": [t], "aggregates": [{"function": "count", "as": "n"}]}
            ]}),
            r#"groupBy(["{t}"], function=[count(as="n")], limit=max)"#,
        ),
        (
            arm(json!({"kind": "literal", "value": format!("{t}*")})),
            r"command match { /\A{t}\*\z/ => true }",
        ),
        (
            arm(json!({"kind": "regex", "pattern": format!("/[{t}]+")})),
            r"command match { /\/[{t}]+/ => true }",
        ),
    ]
}

#[test]
fn generated_queries_escape_every_character_that_a_query_cannot_hold() {
    for (text, spelled) in [
        ("a\u{a0}b", r"a\u00A0b"),
        ("a\u{200b}b", r"a\u200Bb"),
        ("\u{feff}ab", r"\uFEFFab"),
        ("\u{e000}\u{2028}", r"\uE000\u2028"),
        ("\tab", r"\u0009ab"),
        // Characters above U+FFFF can stay as they are, also the invisible ones in the flag of England.
        (
            "🏴\u{e0067}\u{e0062}\u{e007f} \u{f0000}",
            "🏴\u{e0067}\u{e0062}\u{e007f} \u{f0000}",
        ),
        ("é✈\u{fe0f} 中", "é✈\u{fe0f} 中"),
    ] {
        for (plan, expected) in plans_with_text(text) {
            let result = generate(json!({"mode": "plan", "plan": plan}));
            assert_eq!(result.outcome, Outcome::Ready, "{expected} {result:?}");
            let query = result.query.unwrap();
            assert_eq!(query, expected.replace("{t}", spelled));
            let checked = app::check(
                CheckRequest {
                    parameters: Default::default(),
                    schema_version: 1,
                    id: None,
                    query,
                    context: Context::default(),
                },
                None,
            );
            assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
        }
    }
}

#[test]
fn a_value_with_a_star_may_hold_two_backslashes_in_a_row() {
    for (value, expected) in [
        (r"*$\\", r"/\A\*\$\\\\\z/"),
        (r"C:\\Temp\\*", r"/\AC:\\\\Temp\\\\\*\z/"),
        (r"\\server\share\*", r"/\A\\\\server\\share\\\*\z/"),
    ] {
        let result = generate(json!({"mode": "plan", "plan": {
            "source": {}, "filters": [{"op": "eq", "field": "command", "value": value}]
        }}));
        assert_eq!(result.outcome, Outcome::Ready, "{value} {result:?}");
        let query = result.query.unwrap();
        assert_eq!(query, format!("command = {expected}"));
        let request = serde_json::from_value(json!({"schema_version": 1, "query": query}));
        let checked = app::check(request.unwrap(), None);
        assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
    }
}

#[test]
fn a_backslash_before_an_escaped_character_stays_one_escape() {
    for (pattern, expected) in [
        ("a\\\u{a0}b", r"a\u00A0b"),
        ("a\\\\\u{a0}b", r"a\\\u00A0b"),
        (r"a\/b/", r"a\/b\/"),
    ] {
        assert_eq!(
            cqlmatic::language::ast::escape_regex_delimiter(pattern),
            expected
        );
    }
}

#[test]
fn generated_correlation_window_has_no_white_space() {
    for within in ["5m", "5 m", "5\u{a0}m"] {
        let result = generate(json!({"mode": "recipe", "request": {
            "recipe": "sequence", "params": {
                "queries": [
                    {"name": "first", "plan": {"source": {"repo": "synthetic_repo"}}},
                    {"name": "second", "plan": {"source": {"repo": "synthetic_assets"}}}
                ],
                "links": [{"from": "second", "field": "user", "to": "first", "key": "user"}],
                "within": within
            }
        }}));
        assert_eq!(result.outcome, Outcome::Ready, "{within:?}: {result:?}");
        assert!(result.query.unwrap().ends_with("within=5m)"), "{within:?}");
    }
}

#[test]
fn blocked_generation_explains_how_to_fix_the_input() {
    let result = generate(json!({
        "mode": "plan", "plan": {"source": {}, "steps": [
            {"op": "call", "function": "drop", "args": [{"value": {"kind": "field", "name": "@timestamp"}}]},
            {"op": "tail", "limit": 5}
        ]}
    }));
    assert_eq!(result.outcome, Outcome::NeedsFix);
    let advice = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_ANSWER_REQUIRED")
        .unwrap();
    assert!(advice.message.contains("generation request"));
    assert!(!advice.message.contains("accept"));
    assert!(result.query.is_none());
}

#[test]
fn unary_positive_keeps_the_numeric_value_and_reads_the_requested_operand() {
    use cqlmatic::language::parser::parse;

    for (value, query) in [
        (json!({"kind": "field", "name": "a"}), Some("x := (a + 0)")),
        (json!({"kind": "literal", "value": 1.25}), Some("x := 1.25")),
        (json!({"kind": "literal", "value": -1}), Some("x := -1")),
        (
            json!({"kind": "field", "name": "a[0]"}),
            Some("x := (a[0] + 0)"),
        ),
        (
            json!({"kind": "call", "function": "now"}),
            Some("x := (now() + 0)"),
        ),
        (
            json!({"kind": "binary", "operator": "multiply",
                "left": {"kind": "field", "name": "a"},
                "right": {"kind": "literal", "value": 2}}),
            Some("x := ((a * 2) + 0)"),
        ),
        (json!({"kind": "literal", "value": "a"}), None),
        (json!({"kind": "literal", "value": "123"}), None),
    ] {
        let result = generate(json!({
            "mode": "plan", "plan": {"source": {}, "steps": [{
                "op": "assign", "field": "x",
                "expression": {"kind": "unary", "operator": "positive", "value": value}
            }]}
        }));
        if let Some(expected) = query {
            assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
            let actual = result.query.as_deref().unwrap();
            assert_eq!(parse(actual).unwrap().steps, parse(expected).unwrap().steps);
            assert_eq!(actual, expected);
        } else {
            assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
            assert!(result.query.is_none());
        }
    }
}

#[test]
fn generated_match_regexes_accept_line_breaks_as_escaped_characters() {
    for (pattern, escaped) in [("a\nb", r"a\u000Ab"), ("a\r\nb", r"a\u000D\u000Ab")] {
        let make = |pattern: &str| {
            generate(json!({
                "mode": "plan", "plan": {"source": {}, "steps": [{
                    "op": "match", "field": "command", "arms": [{
                        "pattern": {"kind": "regex", "pattern": pattern},
                        "plan": {"source": {}}
                    }]
                }]}
            }))
        };
        let result = make(pattern);
        assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
        assert_eq!(result.query, make(escaped).query);
        assert_eq!(
            result.query.unwrap(),
            format!("command match {{ /{escaped}/ => true }}")
        );
    }
}

#[test]
fn generated_match_arms_use_only_supported_flags() {
    for (flags, accepted) in [
        ("", true),
        ("imd", true),
        ("F", true),
        ("ii", true),
        ("g", false),
        ("q", false),
    ] {
        let result = generate(json!({
            "mode": "plan", "plan": {"source": {}, "steps": [{
                "op": "match", "field": "command", "arms": [{
                    "pattern": {"kind": "regex", "pattern": "a", "flags": flags},
                    "plan": {"source": {}}
                }]
            }]}
        }));
        assert_eq!(result.query.is_some(), accepted, "{result:?}");
    }
}

#[test]
fn a_leading_time_interval_precedes_source_and_filters() {
    let interval = json!({"op": "call", "function": "setTimeInterval", "args": [
        {"name": "start", "value": {"kind": "literal", "value": "7d"}}
    ]});
    let plan = |steps: Value| {
        generate(json!({"mode": "plan", "plan": {
            "source": {"repo": "logs"}, "filters": [{"op": "eq", "field": "a", "value": "1"}],
            "steps": steps
        }}))
    };
    let result = plan(json!([interval, {"op": "count"}]));
    assert_eq!(
        result.query.as_deref(),
        Some(r##"setTimeInterval(start="7d") | #repo = "logs" | a = "1" | count(as="_count")"##),
        "{:?}",
        result.diagnostics
    );
    assert!(plan(json!([{"op": "count"}, interval])).query.is_none());
}

#[test]
fn regexes_inside_or_become_field_filters() {
    let regex = |more: Value| {
        let mut filter = json!({"op": "regex", "field": "command", "pattern": "a/b"});
        filter
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        filter
    };
    let equals = json!({"op": "eq", "field": "host", "value": "x"});
    for (filter, expected) in [
        (
            json!({"op": "any", "items": [regex(json!({"flags": "i"})), equals]}),
            r#"(command = /a\/b/i OR host = "x")"#,
        ),
        (
            json!({"op": "any", "items": [regex(json!({"field": "my field", "pattern": "a\u{a0}b"})), equals]}),
            r#"("my field" = /a\u00A0b/ OR host = "x")"#,
        ),
        (
            json!({"op": "any", "items": [
                equals, {"op": "all", "items": [regex(json!({"negate": true, "missing": "exclude"})), equals]}
            ]}),
            r#"(host = "x" OR ((command = "*" AND !(command = /a\/b/)) AND host = "x"))"#,
        ),
        (
            regex(json!({"negate": true, "missing": "include"})),
            r#"(command != "*" OR !(command = /a\/b/))"#,
        ),
        (
            regex(json!({"negate": true, "missing": "exclude"})),
            r#"command = "*" | !regex("a/b", field="command", flags="")"#,
        ),
        (
            regex(json!({})),
            r#"regex("a/b", field="command", flags="")"#,
        ),
    ] {
        let result = generate(json!({"mode": "plan", "plan": {
            "source": {}, "filters": [filter], "steps": [{"op": "count"}]
        }}));
        let expected = format!(r#"{expected} | count(as="_count")"#);
        assert_eq!(
            result.query.as_deref(),
            Some(expected.as_str()),
            "{:?}",
            result.diagnostics
        );
    }
    // An empty pattern would be written as `//`, which starts a comment.
    let empty = regex(json!({"pattern": "", "negate": true, "missing": "include"}));
    let result = generate(json!({"mode": "plan", "plan": {"source": {}, "filters": [empty]}}));
    assert!(result.query.is_none(), "{:?}", result.query);
    assert_eq!(result.diagnostics[0].code, "CQL_REGEX_SYNTAX");
}

#[test]
fn a_function_call_inside_or_points_to_a_case_step() {
    let cidr = json!({"op": "call", "function": "cidr", "args": [
        {"name": "field", "value": {"kind": "field", "name": "source.ip"}},
        {"name": "subnet", "value": {"kind": "literal", "value": "192.0.2.0/24"}}
    ]});
    let equals = json!({"op": "eq", "field": "host", "value": "x"});
    let result = generate(json!({"mode": "plan", "plan": {
        "source": {}, "filters": [{"op": "any", "items": [cidr, equals]}]
    }}));
    assert!(result.query.is_none());
    assert!(
        result.diagnostics[0].message.contains("case"),
        "{:?}",
        result.diagnostics
    );
    let result = generate(json!({"mode": "plan", "plan": {"source": {}, "steps": [
        {"op": "case", "branches": [
            {"source": {}, "filters": [cidr]}, {"source": {}, "filters": [equals]}
        ]},
        {"op": "count"}
    ]}}));
    assert_eq!(
        result.query.as_deref(),
        Some(
            r#"case { cidr(field=source.ip, subnet="192.0.2.0/24"); host = "x" } | count(as="_count")"#
        ),
        "{:?}",
        result.diagnostics
    );
}
