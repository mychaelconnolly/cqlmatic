use cqlmatic::{app, contracts::*};

fn context() -> Context {
    Context {
        confirmed_fields: ["user", "kind", "aid"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        ..Context::default()
    }
}

fn check(query: &str) -> Analysis {
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: context(),
        },
        None,
    )
}

fn generate(steps: Vec<Stage>) -> Analysis {
    app::generate(
        GenerateRequest {
            schema_version: 1,
            id: None,
            input: GenerateInput::Plan {
                plan: Plan {
                    steps,
                    ..Plan::default()
                },
            },
            context: context(),
        },
        None,
    )
}

fn text(value: &str) -> Expression {
    Expression::Literal {
        value: Scalar::Text(value.into()),
    }
}

fn named(name: &str, value: Expression) -> Argument {
    Argument {
        name: Some(name.into()),
        value,
    }
}

fn call(function: &str, args: Vec<Argument>) -> Stage {
    Stage::Call {
        function: function.into(),
        args,
    }
}

fn query(steps: Vec<Stage>) -> Expression {
    Expression::Query {
        plan: Box::new(Plan {
            filters: vec![Predicate::Eq {
                field: "kind".into(),
                value: Scalar::Text("login".into()),
            }],
            steps,
            ..Plan::default()
        }),
    }
}

fn array_call(function: &str, argument: &str, value: Expression) -> Stage {
    let mut args = vec![named(argument, value)];
    if matches!(function, "in" | "selfJoinFilter") {
        args.push(named("field", text("user")));
    }
    call(function, args)
}

#[test]
fn typed_array_calls_render_backticks_around_special_members() {
    let generated = generate(vec![call(
        "array:sort",
        vec![
            named(
                "array",
                Expression::Field {
                    name: "outer.custom-tags[0][]".into(),
                },
            ),
            named("asArray", text("sorting:tags[]")),
        ],
    )]);
    assert_eq!(generated.outcome, Outcome::Ready, "{generated:?}");
    assert_eq!(
        generated.query.as_deref(),
        Some(r#"array:sort(array="outer.`custom-tags`[0][]", asArray="`sorting:tags`[]")"#)
    );
}

#[test]
fn array_paths_quote_special_members_and_keep_plain_nested_members() {
    for (bare, corrected) in [
        ("log:code[]", "`log:code`[]"),
        ("item tags[]", "`item tags`[]"),
        ("a.1b[]", "a.`1b`[]"),
        ("é[]", "`é`[]"),
    ] {
        let result = check(&format!(r#"array:contains("{bare}", value=blue)"#));
        assert_eq!(result.outcome, Outcome::Invalid, "{bare}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(corrected))
        );
        let result = check(&format!(r#"array:contains("{corrected}", value=blue)"#));
        assert_eq!(result.outcome, Outcome::Ready, "{corrected}: {result:?}");
    }
    for path in [
        "a.b[]",
        "a[0].b[]",
        "@source[]",
        "#source[]",
        "a.@source[]",
        "a.#source[]",
    ] {
        let result = check(&format!(r#"array:contains("{path}", value=blue)"#));
        assert_eq!(result.outcome, Outcome::Ready, "{path}: {result:?}");
    }
    assert_ne!(
        check(r#"array:contains("a[].b", value=blue)"#).outcome,
        Outcome::Ready
    );
    let missing_suffix = check(r#"array:contains("custom-tags", value=blue)"#);
    let messages: Vec<_> = missing_suffix
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_ARGUMENT_TYPE")
        .map(|d| d.message.as_str())
        .collect();
    assert!(
        matches!(messages.as_slice(), [one] if one.contains(r#""`custom-tags`[]""#)),
        "{messages:?}"
    );
}

#[test]
fn checked_string_arrays_accept_literal_elements_and_singletons() {
    for (function, prefix) in [
        ("createEvents", ""),
        ("in", "field=user, values="),
        ("parseJson", "removePrefixes="),
    ] {
        let valid = format!("{function}({prefix}[\"alice\", bob])");
        assert_eq!(check(&valid).outcome, Outcome::Ready, "{valid}");
        for element in ["1", "3.5", "-2", "true", "false"] {
            let query = format!("{function}({prefix}[\"valid\", {element}])");
            assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
        }
        for element in [
            "{ count() }",
            "count()",
            "1 + 2",
            "[\"nested\"]",
            "A: { user=alice }",
        ] {
            let query = format!("{function}({prefix}[\"valid\", {element}])");
            let result = check(&query);
            assert_eq!(result.outcome, Outcome::Invalid, "{query}");
            assert_eq!(result.validation.status, Acceptance::Rejected);
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_ARGUMENT_TYPE")
            );
        }
        let scalar = format!("{function}({prefix}\"alice\")");
        let result = check(&scalar);
        assert_eq!(result.outcome, Outcome::Ready, "{scalar}");
    }
    assert_eq!(
        check(
            r#"createEvents(["{\"user\":\"alice\"}"]) | parseJson() | in(user, values=["alice"])"#
        )
        .outcome,
        Outcome::Ready
    );
    assert_eq!(
        check("parseJson(removePrefixes=[])").outcome,
        Outcome::Ready
    );
}

#[test]
fn create_events_uses_the_documented_named_argument() {
    for argument in [None, Some("rawstring")] {
        let prefix = argument.map(|name| format!("{name}=")).unwrap_or_default();
        let checked = check(&format!("createEvents({prefix}[\"user=alice\"])"));
        assert_eq!(checked.outcome, Outcome::Ready);
        let generated = generate(vec![call(
            "createEvents",
            vec![Argument {
                name: argument.map(str::to_string),
                value: Expression::Array {
                    items: vec![text("user=alice")],
                },
            }],
        )]);
        assert_eq!(generated.outcome, Outcome::Ready);
        assert!(generated.query.is_some());
    }
    let checked = check(r#"createEvents(raw=["user=alice"])"#);
    let generated = generate(vec![array_call(
        "createEvents",
        "raw",
        Expression::Array {
            items: vec![text("user=alice")],
        },
    )]);
    for result in [checked, generated] {
        assert_eq!(result.outcome, Outcome::Invalid);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_UNKNOWN")
        );
        assert!(result.query.is_none());
    }
}

#[test]
fn typed_string_arrays_cannot_emit_nested_executable_values() {
    let malformed = [
        query(vec![call("count", vec![])]),
        Expression::Call {
            function: "count".into(),
            args: vec![],
        },
        Expression::Binary {
            left: Box::new(text("left")),
            operator: Arithmetic::Add,
            right: Box::new(text("right")),
        },
        Expression::Array {
            items: vec![text("nested")],
        },
    ];
    for (function, argument) in [
        ("createEvents", "rawstring"),
        ("in", "values"),
        ("parseJson", "removePrefixes"),
    ] {
        let valid = generate(vec![array_call(
            function,
            argument,
            Expression::Array {
                items: vec![
                    text("alice"),
                    text("bob"),
                    Expression::Literal {
                        value: Scalar::Number(1.into()),
                    },
                ],
            },
        )]);
        assert_eq!(valid.outcome, Outcome::Ready, "{function}");
        assert!(valid.query.is_some());
        for value in &malformed {
            let result = generate(vec![array_call(
                function,
                argument,
                Expression::Array {
                    items: vec![text("valid"), value.clone()],
                },
            )]);
            assert_eq!(result.outcome, Outcome::Invalid, "{function}: {value:?}");
            assert_eq!(result.validation.status, Acceptance::Rejected);
            assert!(result.query.is_none());
        }
    }
}

#[test]
fn checked_self_join_accepts_single_or_multiple_unlabeled_clauses() {
    for clauses in [
        "{ kind=login }",
        r#"[{ kind=login }, { in(user, values=["alice"]) | test(true) }]"#,
        r#"[{ user=alice OR user=bob }, { not wildcard("admin*", field=user) }]"#,
        "{ parseJson() | outcome=denied }",
        "[{ kind=login | who := lower(user) | who=alice }, { rename(aid, as=device) | device=* }]",
        "{ case { user=alice | rank := 1; * | rank := 2 } | rank=1 }",
        "[{ user match { alice => true; * => rank := 1 } }, { select([kind]) | kind=login }]",
    ] {
        let query = format!("selfJoinFilter(field=[user], where={clauses})");
        assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
    }
    for clauses in [
        "[1,2]",
        r#"["kind=login"]"#,
        r#"[in(user, values=["alice"])]"#,
        "[[{ kind=login }]]",
        "[{ kind=login }, true]",
        "[A: { kind=login }]",
        r#"[{ selfJoinFilter(user, where=[{ kind=login }]) }]"#,
    ] {
        let query = format!("selfJoinFilter(field=[user], where={clauses})");
        assert_eq!(check(&query).outcome, Outcome::Invalid, "{query}");
    }
    for branch in [
        "count()",
        "total := count()",
        "kind=login | groupBy(user)",
        "case { user=alice | count(); * }",
        r#"createEvents(["a=1"])"#,
        r#"defineTable(name="t", query={ user=alice })"#,
        "setTimeInterval(start=1d)",
        "aid <=> A.aid",
        "count() AND true",
        "selfJoinFilter(user, where=[{ count() }])",
    ] {
        let query = format!("selfJoinFilter(field=[user], where=[{{ {branch} }}])");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert_eq!(result.validation.status, Acceptance::Rejected);
    }
    assert_eq!(
        check("selfJoinFilter(user, where=[{ unknownFilter() }])").outcome,
        Outcome::Unsupported
    );
}

#[test]
fn a_later_read_of_a_field_that_only_a_self_join_clause_sets_warns() {
    let warned = |q: &str| {
        let r = check(q);
        let expected = if r
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_WHERE_CLAUSE_FIELD")
        {
            Outcome::NeedsFix
        } else {
            Outcome::Ready
        };
        assert_eq!(r.outcome, expected, "{q}: {:?}", r.diagnostics);
        r.diagnostics
            .into_iter()
            .filter(|d| d.code == "CQL_WHERE_CLAUSE_FIELD")
            .map(|d| {
                assert_eq!(d.severity, Severity::Warning);
                d.message
            })
            .collect::<Vec<_>>()
    };
    for q in [
        "selfJoinFilter(user, where=[{b := lower(a) | b=x}]) | b=y",
        "selfJoinFilter(user, where=[{b := 1}]) | groupBy(b) | b=2",
        "selfJoinFilter(user, where=[{rename(a, as=b)}, {c=1}]) | c := lower(b)",
        "selfJoinFilter(user, where=[{/(?<b>x)/i | c=1}, {b := 1}], prefilter=false) | b=y",
        "selfJoinFilter(user, where=[{/(?<b>x)/i | c=1}, {c=2}]) | b=y",
        "selfJoinFilter(user, where=[{a=/(?<b>x)/i}]) | b=y",
        r#"selfJoinFilter(user, where=[{regex("(?<b>x)", field=a)}]) | b=y"#,
        "selfJoinFilter(user, where=[{case {a=/(?<b>x)/i; *}}]) | b=y",
        "selfJoinFilter(user, where=[{case {a=1 | b := 1; * | b := 2} | b=1}]) | table([a, b])",
        "x := 1 | selfJoinFilter(user, where=[{b := x}]) | case {a=1; b=2}",
        "join({selfJoinFilter(user, where=[{b := 1}]) | b=1}, field=user, include=[a])",
        // A step that replaces the field reads it first.
        "selfJoinFilter(user, where=[{b := 1}]) | b := b + 1",
        "selfJoinFilter(user, where=[{b := 1}]) | b := b + 1 | b=2",
        "selfJoinFilter(user, where=[{b := 1}]) | case {a=1 | b := lower(b); *} | b=2",
        // Queries that go on with the same events.
        "selfJoinFilter(user, where=[{b := 1}]) | series(user, startmatch={b=1})",
        "selfJoinFilter(user, where=[{b := 1}]) | selfJoinFilter(user, where=[{b=1}])",
        "selfJoinFilter(user, where=[{b := 1}]) | selfJoin(user, where=[{b=1}, {a=1}])",
        // A subquery with events of its own says nothing about these.
        "join({b=1}, field=user, include=[a]) | selfJoinFilter(user, where=[{b := 1}]) | b=1",
        "selfJoinFilter(user, where=[{b := 1}, {a=1}]) | select([user, b]) | b=1",
        "selfJoinFilter(user, where=[{b := 1}]) | case {a=1 | c := 1; *} | b=1",
    ] {
        let found = warned(q);
        assert_eq!(found.len(), 1, "{q}: {found:?}");
        assert!(found[0].contains("'b'"), "{q}: {found:?}");
    }
    for q in ["b[0]=x", r#"array:contains("b[]", value="x")"#, "split(b)"] {
        let clause = r#"selfJoinFilter(user, where=[{splitString(user, by=",", as=b)}])"#;
        assert_eq!(warned(&format!("{clause} | {q}")).len(), 1, "{q}");
        // The query read the array from the events before.
        assert!(warned(&format!("{q} | {clause} | {q}")).is_empty(), "{q}");
        let clause = clause.replace("])", "], prefilter=true)");
        assert!(warned(&format!("{clause} | {q}")).is_empty(), "{q}");
    }
    for q in [
        // The events may have the field themselves: the query read it before a clause set it.
        "b=* | selfJoinFilter(user, where=[{b := 1}]) | b=1",
        "selfJoinFilter(user, where=[{b=a | b := 1}]) | b=1",
        "selfJoinFilter(user, where=[{b := lower(b)}]) | b=1",
        // An earlier or a later step sets it too.
        "b := 2 | selfJoinFilter(user, where=[{b := 1}]) | b=1",
        "selfJoinFilter(user, where=[{b := 1}]) | b := 3 | b=3",
        "selfJoinFilter(user, where=[{b := 1}]) | parseCsv(a, columns=[b]) | b=3",
        // Only events that match a clause pass, with what the clause added.
        "selfJoinFilter(user, where=[{b := 1}], prefilter=true) | b=1",
        // The clause alone reads it, and the next clause sets it again.
        "selfJoinFilter(user, where=[{b := 1 | b=1}, {c=1}]) | c=1",
        "selfJoinFilter(user, where=[{b := 1}]) | selfJoinFilter(user, where=[{b := 2 | b=2}])",
        // Every event that passes has the join key.
        "selfJoinFilter([a, b], where=[{b := lower(c)}]) | b=1",
        // A subquery has events of its own.
        "join({selfJoinFilter(user, where=[{b := 1}])}, field=user, include=[a]) | b=1",
        "selfJoinFilter(user, where=[{b := 1}]) | join({b=1}, field=user, include=[a])",
        "series(user, startmatch={b := 1 | b=1}) | user=a",
        // Every clause gets the same events, so their order does not matter.
        "selfJoinFilter(user, where=[{b := 1}, {b=2}]) | b=1",
        "selfJoinFilter(user, where=[{b=2}, {b := 1}]) | b=1",
        "selfJoinFilter(user, where=[{b := 1}]) | b := 3",
        "selfJoinFilter(user, where=[{b := 1}]) | case {a=1 | b := 2; *} | b := lower(b)",
        "selfJoinFilter(user, where=[{b := 1}]) | case {a=1 | b := 2; b := 3} | b=3",
        "selfJoinFilter(user, where=[{drop(b)}, {b := 1 | drop(b)}], prefilter=true) | b=1",
        // The caller confirmed that the events have this field.
        "selfJoinFilter(user, where=[{aid := 1}]) | aid=1",
        // The table may have a column of that name.
        "selfJoinFilter(user, where=[{b := 1}]) | transpose() | b=1",
        "selfJoinFilter(user, where=[{b := 1}]) | transpose() | select([b, c]) | b=1",
        // An earlier lookup with unknown columns may have added it.
        r#"match(file="map.csv", field=a) | selfJoinFilter(user, where=[{b := 1}]) | b=1"#,
        "selfJoin(user, where=[{b := 1}, {c=1}], collect=[b], prefilter=true) | b=1",
        "series(collect=[b], startmatch={b := 1}, endmatch={c=1}) | b=1",
    ] {
        assert_eq!(warned(q), Vec::<String>::new(), "{q}");
    }
    // Where a step removed the field, one report is enough.
    for step in ["drop(b)", "select([user])"] {
        let q = format!("selfJoinFilter(user, where=[{{b := 1}}]) | {step} | b=1");
        let result = check(&q);
        let warnings = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning);
        let codes: Vec<_> = warnings.map(|d| d.code.as_str()).collect();
        assert_eq!(
            codes,
            ["CQL_DROPPED_FIELD"],
            "{q}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn a_prefiltering_self_join_brings_back_a_dropped_field_that_a_clause_sets() {
    let dropped = |q: &str| {
        let result = check(q);
        assert_eq!(result.validation.status, Acceptance::Accepted, "{q}");
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD")
    };
    for q in [
        "select([user]) | selfJoinFilter(user, where=[{b := 1}], prefilter=true) | b=1",
        "select([user]) | selfJoinFilter(user, where={b := 1}, prefilter=true) | b=1",
        "drop(b) | selfJoinFilter(user, where=[{user=x}, {user=/(?<b>x)/i}], prefilter=true) | b=x",
        r#"select([user]) | selfJoinFilter(user, where=[{splitString(user, by=",", as=b)}], prefilter=true) | b[0]=x"#,
    ] {
        assert!(!dropped(q), "{q}");
    }
    // Without prefilter=true the original events pass, and a plain filter sets nothing.
    for q in [
        "select([user]) | selfJoinFilter(user, where=[{b := 1}]) | b=1",
        "select([user]) | selfJoinFilter(user, where=[{b := 1}], prefilter=false) | b=1",
        "select([user]) | selfJoinFilter(user, where=[{user=x}], prefilter=true) | b=1",
        r#"select([user]) | selfJoinFilter(user, where=[{splitString(user, by=",", as=b)}], prefilter=true) | c[0]=x"#,
    ] {
        assert!(dropped(q), "{q}");
    }
}

#[test]
fn a_prefiltering_self_join_keeps_the_known_fields() {
    for (clauses, warns) in [
        ("{b := 1}", true),
        ("{b := 1}, {user=x}", true),
        ("{user=/(?<b>x)/}", true),
        ("{b := 1}, {@timestamp := user}", false),
        // Which fields this clause sets is unknown.
        ("{b := 1}, {parseJson(user)}", false),
    ] {
        let q = format!(
            "drop(@timestamp) | select([user]) | selfJoinFilter(user, where=[{clauses}], prefilter=true)"
        );
        let found = check(&format!("{q} | tail(5)")).diagnostics;
        let found = found.iter().any(|d| d.code == "CQL_TAIL_WITHOUT_TIMESTAMP");
        assert_eq!(found, warns, "{q}");
        let found = check(&format!("{q} | b=1")).diagnostics;
        let found = found.iter().any(|d| d.code == "CQL_DROPPED_FIELD");
        assert!(!found, "{q}");
    }
}

#[test]
fn typed_self_join_queries_preserve_the_filter_context() {
    let filter = query(vec![call(
        "in",
        vec![
            named("field", text("user")),
            named(
                "values",
                Expression::Array {
                    items: vec![text("alice")],
                },
            ),
        ],
    )]);
    for value in [
        filter.clone(),
        Expression::Array {
            items: vec![filter],
        },
    ] {
        let valid = generate(vec![array_call("selfJoinFilter", "where", value)]);
        assert_eq!(valid.outcome, Outcome::Ready, "{:?}", valid.diagnostics);
        assert!(valid.query.is_some());
    }
    for step in [
        call("parseJson", vec![]),
        Stage::Assign {
            field: "user".into(),
            expression: text("alice"),
        },
    ] {
        let clause = Expression::Array {
            items: vec![query(vec![step.clone()])],
        };
        let valid = generate(vec![array_call("selfJoinFilter", "where", clause)]);
        assert_eq!(valid.outcome, Outcome::Ready, "{step:?}: {valid:?}");
    }
    let declaration = call(
        "defineTable",
        vec![named("name", text("t")), named("query", query(vec![]))],
    );
    for step in [
        call("count", vec![]),
        array_call(
            "createEvents",
            "rawstring",
            Expression::Array {
                items: vec![text("a=1")],
            },
        ),
        declaration,
    ] {
        let result = generate(vec![array_call(
            "selfJoinFilter",
            "where",
            Expression::Array {
                items: vec![query(vec![step.clone()])],
            },
        )]);
        assert_eq!(result.outcome, Outcome::Invalid, "{step:?}");
        assert!(result.query.is_none());
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FILTER_QUERY_REQUIRED")
        );
    }
    let result = generate(vec![array_call(
        "selfJoinFilter",
        "where",
        Expression::Array {
            items: vec![Expression::Literal {
                value: Scalar::Number(1.into()),
            }],
        },
    )]);
    assert_eq!(result.outcome, Outcome::Invalid);
    assert!(result.query.is_none());
}

#[test]
fn correlation_aggregation_requires_named_query_elements() {
    assert_eq!(
        check("correlate(A:{true},B:{@timestamp <=> A.@timestamp},aggregation=[])").outcome,
        Outcome::Ready
    );
    for aggregation in ["[count()]", "[{ count() }]"] {
        let query = format!(
            "correlate(A: {{ user=alice }}, B: {{ user=bob | aid <=> A.aid }}, aggregation={aggregation})"
        );
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert_eq!(result.validation.status, Acceptance::Rejected);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_TYPE")
        );
    }
}

#[test]
fn ordinary_subqueries_and_correlation_labels_keep_their_contexts() {
    let declaration = r#"defineTable(name="events", query={ user=alice }, include=[user]) | match(table="events", field=user, column=user)"#;
    assert_eq!(check(declaration).outcome, Outcome::Ready);
    let correlation = "correlate(A: { user=alice }, B: { user=bob | aid <=> A.aid }, within=5m)";
    assert_eq!(check(correlation).outcome, Outcome::Ready);
    for query in [
        "join(A: { user=alice }, field=user)",
        r#"defineTable(name="events", query=A: { user=alice })"#,
        "correlate(A: { user=alice }, A: { user=bob })",
        "correlate(A: { user=alice }, B: { user=bob | aid <=> Unknown.aid })",
    ] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
    let plan = Plan {
        filters: vec![Predicate::Eq {
            field: "user".into(),
            value: Scalar::Text("alice".into()),
        }],
        ..Plan::default()
    };
    let result = generate(vec![Stage::Correlate {
        queries: vec![
            NamedPlan {
                name: "A".into(),
                plan: plan.clone(),
            },
            NamedPlan {
                name: "B".into(),
                plan,
            },
        ],
        links: vec![Link {
            from: "B".into(),
            field: "aid".into(),
            to: "A".into(),
            key: "aid".into(),
        }],
        sequence: false,
        within: "5m".into(),
    }]);
    assert_eq!(result.outcome, Outcome::Ready);
    assert!(result.query.is_some());
}

#[test]
fn raw_boolean_composition_cannot_embed_filter_function_calls() {
    for query in [
        r#"user=alice AND in(user, values=["alice"])"#,
        r#"user=bob OR in(user, values=["alice"])"#,
        r#"in(user, values=["alice"]) OR user=bob"#,
        r#"user=alice in(user, values=["alice"])"#,
        r#"user=alice AND not in(user, values=["bob"])"#,
        r#"selfJoinFilter(user, where=[{ user=alice OR in(user, values=["alice"]) }])"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert_eq!(result.validation.status, Acceptance::Rejected);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FUNCTION_FILTER_COMPOSITION"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        r#"user=alice AND (kind=login OR kind=logout)"#,
        r#"user=alice | in(user, values=["alice"]) | !in(user, values=["bob"])"#,
        r#"in(user, values=["alice"])"#,
        r#"not in(user, values=["bob"])"#,
        r#"! (user=alice OR user=bob)"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
    assert_eq!(
        check(r#"! (user=alice OR in(user, values=["alice"]))"#).outcome,
        Outcome::Invalid
    );
}

#[test]
fn regex_capture_markers_under_or_are_explicitly_outside_the_profile() {
    for query in [
        r#"/(?<matched>alice)/ OR user=bob"#,
        r#"user=/(?<matched>alice)/ OR user=bob"#,
        r#"user=alice OR (/(?<matched>alice)/ AND kind=login)"#,
        r#"not /(?<matched>alice)/ OR user=bob"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}");
        assert_eq!(result.validation.status, Acceptance::Unknown);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_REGEX_FILTER_COMPOSITION")
        );
    }
    for query in [
        r#"/(?<matched>alice)/"#,
        r#"/(?<matched>alice)/ AND user=bob"#,
        r#"user=/alice/ OR user=bob"#,
        r#"user=/\(?<literal>/ OR user=bob"#,
        r#"user=/(?:alice|bob)/ OR user=carol"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}
