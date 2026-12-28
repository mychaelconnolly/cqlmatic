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
fn regex_delimiters_respect_character_classes() {
    use cqlmatic::language::parser::parse_with_line_comments;

    for query in [
        r"url=/^https?:[/][/](?<host>[^/]+)/ | select(host)",
        r"path=/[\\/]tmp[\\/]/i",
        r"path=/[\]/]x/",
        r"path=/[//|]x/ | count()",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
    for query in ["x=/[]/]x/", "x=/[^]/]x/"] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
    let query = "path=/[//]x/ // comment";
    let (_, comments) = parse_with_line_comments(query).unwrap();
    assert_eq!(comments.len(), 1);
    assert_eq!(&query[comments[0].clone()], "// comment");
}

#[test]
fn star_prefixed_arguments_are_patterns_and_infix_stars_still_multiply() {
    use cqlmatic::language::parser::parse;

    for (query, equivalent) in [
        (
            "wildcard(pattern=*foo/bar*)",
            r#"wildcard(pattern="*foo/bar*")"#,
        ),
        ("wildcard(pattern=*a+b)", r#"wildcard(pattern="*a+b")"#),
        (
            "in(field=FileName, values=[*shell*, *a*b])",
            r#"in(field=FileName, values=["*shell*", "*a*b"])"#,
        ),
        ("score := units*price", "score := units * price"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert_eq!(
            parse(query).unwrap().render(),
            parse(equivalent).unwrap().render(),
            "{query}"
        );
    }
    for (query, equivalent) in [
        ("select(*)", r#"select("*")"#),
        ("select(*.name)", r#"select("*.name")"#),
        ("selectLast([*])", r#"selectLast(["*"])"#),
        (
            "selectFromMax(@timestamp, include=*)",
            r#"selectFromMax(@timestamp, include="*")"#,
        ),
    ] {
        let report = check(query);
        assert_eq!(report.outcome, Outcome::NeedsFix, "{report:?}");
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_STAR_FIELD"),
            "{report:?}"
        );
        assert_eq!(
            parse(query).unwrap().render(),
            parse(equivalent).unwrap().render(),
            "{query}"
        );
    }
    for query in [
        "select(a*)",
        "select(a*b)",
        "wildcard(a*b)",
        "in(field=x, values=[a*])",
    ] {
        assert_ne!(check(query).outcome, Outcome::Ready, "{query}");
    }

    let result = check("select(host) | selectLast([host]) | table([host])");
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
}

#[test]
fn star_arguments_apply_unquoted_pattern_quote_rules() {
    for query in [
        "in(FileName, values=[*'cmd'*])",
        "select(*'x')",
        "in(FileName, values=[*a`b*])",
        "in(FileName, values=[*a“b*])",
        "in(FileName, values=[*a”b*])",
    ] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
    assert_eq!(
        check("in(FileName, values=[*a’b*])").outcome,
        Outcome::Ready
    );
}

#[test]
fn defaults_in_filters_and_arguments_use_the_supplied_text() {
    use cqlmatic::language::parser::parse;

    for (query, equivalent) in [
        (r#"user=?{actor=""}"#, r#"user="""#),
        (r#"user!=?{actor=""}"#, r#"user!="""#),
        (r#"user=pre?{actor=""}post"#, "user=prepost"),
        (r#"user=?{actor="/alice/"}"#, r#"user="/alice/""#),
        (r#"user=?{actor="prefix//"}"#, r#"user="prefix//""#),
        ("in(user, values=?{actor=*})", r#"in(user, values="*")"#),
        ("in(user, values=?{actor-id=*})", r#"in(user, values="*")"#),
        ("user=?{actor-id=alice}", r#"user="alice""#),
        ("in(user, values=?{actor=a-b})", r#"in(user, values="a-b")"#),
        ("in(user, values=?{actor=a/b})", r#"in(user, values="a/b")"#),
        ("in(user, values=?{actor=a+b})", r#"in(user, values="a+b")"#),
        ("in(user, values=?{actor=a%b})", r#"in(user, values="a%b")"#),
        (
            "in(user, values=[?{actor=part-1/part-2}])",
            r#"in(user, values=["part-1/part-2"])"#,
        ),
        ("test(score > ?{threshold=1e-2})", "test(score > 1e-2)"),
        (
            "in(user, values=?{actor=alice*})",
            r#"in(user, values="alice*")"#,
        ),
        (r#"in(user, values=?{actor=""})"#, r#"in(user, values="")"#),
    ] {
        assert_eq!(
            parse(query).unwrap().render(),
            parse(equivalent).unwrap().render(),
            "{query}"
        );
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
    assert!(
        check(r#"user!=?{actor=""}"#)
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_EMPTY_STRING_NEGATION")
    );
    for query in [
        "user=?{actor=/alice/}",
        "in(user, values=?{actor=/alice/})",
        "user=?{actor=}",
    ] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
    assert_eq!(
        check(r#"in(user, values=?{actor="/alice/"})"#).outcome,
        Outcome::Ready
    );
    for query in [
        "in(user, values=?{actors=[1, 2]})",
        "in(user, values=?{actors=[-1, 1]})",
        "user=?{actor=[alice]}",
        "head(?{rows=(5)})",
        "in(user, values=?{actors={a=1}})",
        "x := ?{actor=lower(user)}",
        "x := ?{rows=1 + 2}",
        "x := ?{flag=!user}",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| d
                .message
                .contains("A parameter default is one word, number or quoted text.")),
            "{query}: {result:?}"
        );
    }
    for query in [
        r#"in(user, values=[?{actor="alice"}, "bob"])"#,
        "x := ?{rows=-5}",
        "x := ?{flag=true}",
        "x := ?{actor=user.name}",
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn unresolved_parameters_name_a_complete_example() {
    use cqlmatic::language::parser::parse;

    for (query, example) in [
        ("user=?actor", r#"?{actor="*"}"#),
        ("in(user, values=?actor)", "?{actor=VALUE}"),
        ("user=?actor-id", r#"?{actor-id="*"}"#),
        ("in(user, values=?actor-id)", "?{actor-id=VALUE}"),
        (r#"user=?"Search Text""#, r#"?{"Search Text"="*"}"#),
        ("x > ?limit", "?{limit=VALUE}"),
        ("head(?n)", "?{n=VALUE}"),
        ("regex(?p, field=x)", "?{p=VALUE}"),
        ("bucket(span=?p)", "?{p=VALUE}"),
        ("cidr(x, subnet=?net)", "?{net=VALUE}"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}");
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_UNSUPPORTED_PARAMETER")
            .unwrap();
        assert!(
            diagnostic.message.contains(example),
            "{query}: {diagnostic:?}"
        );
        if example.contains("=VALUE") {
            assert!(
                diagnostic.message.contains("replace VALUE"),
                "{diagnostic:?}"
            );
        }
    }
    let query = r#"user=?"Search Text""#;
    assert_eq!(parse(query).unwrap().render(), r#"user = ?"Search Text""#);
}

#[test]
fn correlation_links_are_not_scalar_comparisons() {
    for query in ["test(a <=> b)", "same := a <=> b", "same := (a <=> b)"] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains("==")),
            "{query}: {result:?}"
        );
    }
    for query in [
        "test(a == b)",
        "correlate(A: { x=1 }, B: { y=2 | aid <=> A.aid }, sequence=true, within=10m)",
    ] {
        assert_eq!(
            check(query).validation.status,
            Acceptance::Accepted,
            "{query}"
        );
    }
}

#[test]
fn match_predicates_read_the_arm_field_and_do_not_catch_every_event() {
    for query in [
        "port match { in(values=[22, 3389]) => result := 1 }",
        r#"ip match { cidr(subnet="192.0.2.0/24") => result := 1 }"#,
        "port match { !in(values=[22, 3389]) => result := 1 }",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_CASE_NO_DEFAULT"),
            "{query}: {result:?}"
        );
    }
    for query in [
        "port match { in(port, values=[22]) => * }",
        "port match { count() => * }",
        r#"port match { regex("x") => * }"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
    for (query, outcome) in [
        (
            "select(host) | port match { in(values=[22]) => * }",
            Outcome::NeedsFix,
        ),
        (
            "select(port) | port match { in(values=[22]) => * }",
            Outcome::Ready,
        ),
        (
            "select(port) | host match { in(field=port, values=[22]) => * }",
            Outcome::Ready,
        ),
    ] {
        assert_eq!(check(query).outcome, outcome, "{query}");
    }
    let query = "port match { in(values=[22]) => * }";
    let canonical = cqlmatic::language::parser::parse(query).unwrap().render();
    assert!(!canonical.contains("field="), "{canonical}");
    assert_eq!(check(&canonical).outcome, Outcome::Ready, "{canonical}");
}

#[test]
fn match_guard_calls_allow_negation_and_require_an_attached_parenthesis() {
    use cqlmatic::language::parser::parse;

    for call in [r#"in(values=["a"])"#, r#"cidr(subnet="192.0.2.0/24")"#] {
        let query = |prefix: &str| format!("x match {{ {prefix}{call} => y:=1; * => y:=2 }}");
        let canonical = parse(&query("!")).unwrap().render();
        for prefix in ["not ", "NOT "] {
            let query = query(prefix);
            assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
            assert_eq!(parse(&query).unwrap().render(), canonical, "{query}");
        }
    }
    for prefix in ["", "! ", "not ", "NOT "] {
        let query = format!(r#"x match {{ {prefix}in (values=["a"]) => y:=1; * => y:=2 }}"#);
        assert_eq!(check(&query).outcome, Outcome::Invalid, "{query}");
    }
}

#[test]
fn a_negated_match_guard_does_not_prove_field_presence() {
    let result = check(r#"x match { !in(values=["a"]) => x != ""; * => * }"#);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_EMPTY_STRING_NEGATION")
    );
}

#[test]
fn a_match_guard_proves_the_field_that_it_names() {
    for (guard, warns) in [
        (r#"in(field=user, values=["a"])"#, false),
        (r#"!in(field=user, values=["a"])"#, true),
        (r#"in(values=["a"])"#, true),
    ] {
        let query = format!(r#"x match {{ {guard} => user != ""; * => * }}"#);
        let found = check(&query).diagnostics;
        let found = found.iter().any(|d| d.code == "CQL_EMPTY_STRING_NEGATION");
        assert_eq!(found, warns, "{query}");
    }
}

#[test]
fn a_selection_by_pattern_keeps_only_the_names_that_fit() {
    for (query, dropped) in [
        (
            r#"select([host, user]) | selectLast(["host", "host????"]) | user=*"#,
            true,
        ),
        (
            r#"select([host, hostname]) | selectLast(["host", "host????"]) | hostname=*"#,
            false,
        ),
        (r#"selectLast(["host", "host????"]) | user=*"#, true),
        (
            r#"selectFromMax(@timestamp, include=["host*"]) | user=*"#,
            true,
        ),
        (
            r#"selectFromMin(@timestamp, include=["host*"]) | hostname=*"#,
            false,
        ),
        // Which names the pattern adds to a group is unknown.
        (
            r#"select([host, user]) | groupBy(host, function=[count(), selectLast(["u???"])], limit=max) | _count>1"#,
            false,
        ),
    ] {
        let found = check(query).diagnostics;
        let found = found.iter().any(|d| d.code == "CQL_DROPPED_FIELD");
        assert_eq!(found, dropped, "{query}");
    }
}

#[test]
fn split_accepts_an_empty_root_array_field() {
    let query = r#"parseJson() | split(field="")"#;
    assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    assert_eq!(check(r#"select(field="")"#).outcome, Outcome::Invalid);
}

#[test]
fn only_unquoted_true_is_a_match_fallback() {
    for (guard, warns) in [("true", false), ("*", false), (r#""true""#, true)] {
        let query =
            format!(r#"event.action match {{ "deny" => result := 1; {guard} => result := 2 }}"#);
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_CASE_NO_DEFAULT"),
            warns,
            "{query}"
        );
    }
}

#[test]
fn free_text_must_precede_the_first_aggregate() {
    for query in [
        r#""Lorem ipsum dolor" | tail(200) | "sit amet, consectetur""#,
        "x=1 | groupBy(y) | head 10",
        "x=1 | groupBy(y) | sort -_count | head 10",
        "x=1 | count() | foo",
        "x=1 | sort(y) | foo",
        "x=1 | table([a]) | foo",
        "x=1 | groupBy(y) | /foo/",
        "x=1 | groupBy(y) | NOT foo",
        "x=1 | groupBy(y) | a=1 OR foo",
        r#"x=1 | count() | wildcard("a*")"#,
        "groupBy(k) | case { foo; * }",
        "head(1) | series(user, startmatch={foo})",
        r#"createEvents(["a=1"]) | foo"#,
        "count() | a=1 AND (b=2 OR NOT /foo/)",
        "count() | k match { a => foo; * => * }",
        r#"readFile("lookup.csv") | foo"#,
        r#"readPersistedAggregation("hourly", view="synthetic_repo") | foo"#,
        "correlate(A: { x=1 }) | foo",
        "n := count() | foo",
        "count() | wildcard(\"a*\", field=y) | foo",
        "count() | selfJoinFilter(field=k, where=[{foo}])",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Rejected,
            "{query}: {result:?}"
        );
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "CQL_FREE_TEXT_AFTER_AGGREGATE"
                    && diagnostic.severity == Severity::Error
                    && (diagnostic.message.contains("Free-text")
                        || diagnostic.message.contains("cannot follow an aggregate"))
            }),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        r#""Lorem ipsum dolor" | "sit amet" | tail(200)"#,
        "x=1 | eval(z=1) | foo",
        "x=1 | tail(200) | y=2",
        "count() | *",
        "count() | _count=*",
        "count() | case { _count>1; * }",
        "x=1 | groupBy(y) | @rawstring=/foo/",
        "groupBy(k) | join({foo}, field=k)",
        r#"x=1 | count() | wildcard("a*", field=y)"#,
        r#"count() | wildcard("a*", field=[])"#,
        "foo | groupBy(k)",
        r#"wildcard("a*") | count()"#,
        r#"createEvents(["a=1"]) | a=1"#,
        "case { a=1 | v:=1; foo } | count()",
        "defineTable(name=t, query={foo | select(x)}, include=[x]) | foo | match(table=t, field=x, strict=true)",
        "groupBy(k) | join({foo}, field=k) | _count=*",
        "head(1) | series(user, startmatch={user=*})",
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
fn saved_query_calls_require_resource_resolution() {
    for query in [
        "$helper()",
        "$helper(field=ProductType)",
        "$falcon/helper:notAFunction(field=ProductType)",
        "$falcon/helper:count(field=ProductType)",
        "$\"Saved Query\"()",
        "$query://helper()",
        "$query://other/falcon/helper:saved()",
        "$parser://other/falcon/helper:parser()",
        "$\"query://other/falcon/helper:Saved Query\"()",
        "$helper /* a comment */ ()",
        "#repo=events | $falcon/helper:notAFunction(field=ProductType)",
        "#repo=events $falcon/helper:notAFunction(field=ProductType)",
        "NOT $helper()",
        "message=$helper()",
        "result := $helper()",
        "result := 1 + $\"Saved Query\"()",
        "test($helper())",
        "groupBy(host, function=[count(), {id=42 | $\"Saved Query\"()}])",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Unsupported,
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(result.validation.status, Acceptance::Unknown, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_SYNTAX"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn saved_query_steps_keep_independent_diagnostics() {
    for (query, code) in [
        (
            "$decorate(label=blue) | top(key, extra=1)",
            "CQL_ARGUMENT_UNKNOWN",
        ),
        (
            "top(key, extra=1) | $\"helpers:decorate\"()",
            "CQL_ARGUMENT_UNKNOWN",
        ),
        (
            "$helpers/decorate:fields() | head(limit=0)",
            "CQL_ARGUMENT_RANGE",
        ),
        (
            "case { device=oak | $decorate() | sum(); * }",
            "CQL_ARGUMENT_REQUIRED",
        ),
        (
            "if(array:exists(\"items[]\", condition={ $decorate() | test() }), then=1, else=0)",
            "CQL_ARGUMENT_REQUIRED",
        ),
        (
            "defineTable(name=\"t\", query={ $decorate() | sum() }, include=[key]) | match(file=\"t\", field=key)",
            "CQL_ARGUMENT_REQUIRED",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {result:?}"
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .filter(|d| d.code == "CQL_UNSUPPORTED_SYNTAX")
                .count(),
            1
        );
    }
    assert_eq!(check("$decorate(blue) | count()").outcome, Outcome::Invalid);
}

#[test]
fn repeated_saved_query_arguments_leave_the_call_unsupported() {
    for query in [
        "$decorate(label=blue, label=red)",
        "$decorate(label=blue, label=blue)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
        assert_eq!(result.diagnostics.len(), 1, "{result:?}");
        assert_eq!(result.diagnostics[0].code, "CQL_UNSUPPORTED_SYNTAX");
    }
}

#[test]
fn unknown_pipeline_steps_erase_incoming_field_and_row_assumptions() {
    for (call, code) in [
        ("$decorate(label=blue)", "CQL_UNSUPPORTED_SYNTAX"),
        ("newFunction(as=restored)", "CQL_UNSUPPORTED_FUNCTION"),
    ] {
        for query in [
            format!("select([other]) | {call} | restored=oak | tail(limit=5)"),
            format!("count() | {call} | blue | count()"),
            format!("{call} | neighbor(key)"),
        ] {
            let result = check(&query);
            assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
            assert!(
                result.diagnostics.iter().any(|d| d.code == code),
                "{query}: {result:?}"
            );
            for false_diagnostic in [
                "CQL_DROPPED_FIELD",
                "CQL_TAIL_WITHOUT_TIMESTAMP",
                "CQL_FREE_TEXT_AFTER_AGGREGATE",
                "CQL_NEIGHBOR_ORDER",
                "CQL_NEIGHBOR_UNORDERED",
            ] {
                assert!(
                    result
                        .diagnostics
                        .iter()
                        .all(|d| d.code != false_diagnostic),
                    "{query}: {result:?}"
                );
            }
        }
        let result = check(&format!("{call} | groupBy(key) | restored=oak"));
        assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD"),
            "{result:?}"
        );
    }
}

#[test]
fn a_saved_query_does_not_establish_mapped_fields_or_tables() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    let request = serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "query": "$decorate() | region=oak | match(table=machineOwners, field=machine, strict=true)",
        "context": {"require_observed": true}
    })).unwrap();
    let result = app::check(request, Some(&pack));
    assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_SYNTAX")
    );
    assert!(
        result.diagnostics.iter().all(|d| !matches!(
            d.code.as_str(),
            "CQL_UNMAPPED_FIELD" | "CQL_DROPPED_FIELD" | "CQL_TABLE_NOT_DEFINED"
        )),
        "{result:?}"
    );
}

#[test]
fn a_saved_query_leaves_the_correlation_link_graph_unresolved() {
    let result = check("correlate(A: { * }, B: { $decorate() })");
    assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_CORRELATION_UNLINKED"),
        "{result:?}"
    );
}

#[test]
fn dollar_text_in_patterns_strings_regex_and_comments_remains_supported() {
    for query in [
        "$helper",
        "$100",
        "message=$helper",
        "message=$falcon/helper:saved",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(result.diagnostics.iter().any(|d| d.code == "CQL_SYNTAX"));
    }
    for query in [
        "\"$helper()\"",
        "message=\"$falcon/helper:notAFunction(field=ProductType)\"",
        "result := \"$helper()\"",
        r"message=/\$helper\(\)/",
        "/* $falcon/helper:notAFunction(field=ProductType) */ count()",
        "// $\"Saved Query\"()\ncount()",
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
fn unresolved_parameters_are_coverage_gaps_in_typed_and_nested_arguments() {
    for query in [
        "host=?host",
        "size > ?threshold",
        "result := ?value + 1",
        "count(field=?field)",
        "count(distinct=?distinct)",
        "in(field=host, values=?values)",
        "in(field=host, values=[?value])",
        "in(field=host, values=[?value + 1])",
        "sort(field=[host, ?field], order=?order, limit=?limit)",
        "test(size > ?threshold)",
        "test(size > (?threshold + 1))",
        "groupBy([host], function=[sum(?field)])",
        "rename(field=?fields)",
        "rename(field=[[host, ?\"#output\"]])",
        "match(file=\"lookup.csv\", field=[host], column=[host], mode=?glob)",
        "join(query={type=login}, field=?field, key=host)",
        "series(collect=host, memlimit=?memory)",
        "kvParse(separator=?separator)",
        "array:eval(array=?array, var=?binding, function={x := 1})",
        "findTimestamp(as=?\"#output\")",
        "sort(order=?\"not an order\")",
        "head(?0)",
        "percentile(value,percentiles=[?percentile,99])",
        "bitfield:extractFlags(field=flags,output=[[?bit,\"flag\"]])",
        "bitfield:extractFlags(field=flags,output=[[0,?\"#output\"]])",
        "bitfield:extractFlags(field=flags,output=[?pair])",
        "rename([?pair])",
        "correlate(query=?query)",
        "correlate(A: {type=login}, B:{@timestamp <=> A.@timestamp}, root=?root)",
        "correlate(A: {type=login}, B:{@ingesttimestamp <=> A.@ingesttimestamp}, sequence=?sequence, sequenceBy=[@timestamp])",
        "correlate(A: {type=login} include:?fields, B:{@timestamp <=> A.@timestamp})",
        "correlate(A: {type=login}, aggregation=[B: {count()} after:?anchor])",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Unsupported,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_PARAMETER"),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.severity != Severity::Error || d.is_unsupported()),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn parameter_defaults_supply_complete_values() {
    for query in [
        "?{text=\"*\"}",
        "host=?{host=\"alpha\"}",
        "groupBy(field=?{field=\"host\"})",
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
fn parameters_preserve_independent_errors() {
    for (query, code) in [
        ("count(field=?field, field=host)", "CQL_DUPLICATE_ARGUMENT"),
        ("count(field=?field, unknown=true)", "CQL_ARGUMENT_UNKNOWN"),
        ("in(values=?values)", "CQL_ARGUMENT_REQUIRED"),
        ("sort(field=?field, limit=false)", "CQL_ARGUMENT_TYPE"),
        ("sort(order=[?order, invalid])", "CQL_ARGUMENT_VALUE"),
        (
            "bucket(span=\"1m\",function=window(count(),span=?s,buckets=2))",
            "CQL_WINDOW_WIDTH",
        ),
        ("rename([[?old,new],[host]])", "CQL_ARGUMENT_TYPE"),
        (
            "bitfield:extractFlags(field=flags,output=[[?bit,x],[1]])",
            "CQL_ARGUMENT_TYPE",
        ),
        (
            "groupBy(host, function=[lower(?field)])",
            "CQL_AGGREGATE_REQUIRED",
        ),
        ("count(field=?field,", "CQL_SYNTAX"),
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn bound_values_and_parameter_text_remain_supported() {
    for query in [
        "count(field=host)",
        "in(field=host, values=[\"alpha\", \"beta\"])",
        "test(size > (10 + 1))",
        "message=\"?value\"",
        "result := \"?value\"",
        "/* ?value */ count()",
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
fn documented_bare_wildcard_patterns_remain_literal_function_arguments() {
    use cqlmatic::language::{
        ast::{Step, Value},
        parser,
    };
    for (query, expected) in [
        ("wildcard(field=UserName,pattern=*foo*)", "*foo*"),
        (r#"wildcard(field=UserName,pattern="foo*")"#, "foo*"),
        (
            "wildcard(field=animal,pattern=*h*rse*,ignoreCase=true)",
            "*h*rse*",
        ),
        (
            "wildcard(field=animal,pattern=*,includeEverythingOnAsterisk=true)",
            "*",
        ),
        ("wildcard(*foo*,field=UserName)", "*foo*"),
        ("wildcard(field=UserName,*foo*)", "*foo*"),
        ("UserName =~ wildcard(*foo*)", "*foo*"),
        (
            "wildcard(pattern=*foo* /* ignored ) */ ,field=UserName)",
            "*foo*",
        ),
        (
            "wildcard(pattern=*foo* // ignored )\n,field=UserName)",
            "*foo*",
        ),
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        let parsed = parser::parse(query).unwrap();
        let Step::Call(call) = &parsed.steps[0] else {
            panic!("expected function call")
        };
        let resolved = cqlmatic::catalog::resolve(call).unwrap();
        assert!(
            matches!(resolved.arguments.get("pattern"), Some(Value::String(value)) if value==expected)
        );
        let rendered = parsed.render();
        assert_eq!(parser::parse(&rendered).unwrap().render(), rendered);
    }
}

#[test]
fn standalone_and_field_shorthand_negation_use_the_existing_filter_ast() {
    use cqlmatic::language::{
        ast::{Filter, Step},
        parser,
    };
    for query in [
        "!wildcard(field=UserName,pattern=*foo*)",
        "not wildcard(field=UserName,pattern=*foo*)",
        "NOT wildcard(field=UserName,pattern=\"*foo*\")",
        "!in(field=UserName,values=[\"ERROR\",\"WARN\"])",
        "not in(UserName,values=[\"ERROR\",\"WARN\"])",
        "NOT in(UserName,values=[\"ERROR\",\"WARN\"])",
        "UserName =~ !wildcard(*foo*)",
        "UserName =~ !in(values=[\"ERROR\",\"WARN\"])",
        "\"User Name\" =~ !in(values=[\"ERROR\"])",
        "UserName =~ /* ignored */ ! /* ignored */ wildcard(*foo*)",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        let parsed = parser::parse(query).unwrap();
        let Step::Filter(Filter::Not(inner)) = &parsed.steps[0] else {
            panic!("expected negated filter: {query}")
        };
        assert!(matches!(inner.as_ref(), Filter::Call(_)));
        let rendered = parsed.render();
        assert!(rendered.starts_with('!'));
        assert_eq!(check(&rendered).outcome, Outcome::Ready, "{rendered}");
    }
    assert_eq!(
        parser::parse("UserName =~ !wildcard(*foo*)")
            .unwrap()
            .render(),
        parser::parse("!wildcard(\"*foo*\",field=\"UserName\")")
            .unwrap()
            .render()
    );
}

#[test]
fn wildcard_shorthand_does_not_change_other_argument_or_literal_boundaries() {
    for query in [
        "value := 2 * 3",
        "in(field=UserName,values=[*foo*])",
        "*foo*",
        "message=*foo*",
        "\"!wildcard(pattern=*foo*)\"",
        "wildcard(pattern=\"*foo/bar*\",field=UserName)",
        "wildcard(pattern=\"*foo* /* text */\",field=UserName)",
        r#"regex("foo.*",field=UserName)"#,
        r"message=/foo.*/",
        "wildcard(pattern=*foo*,field=UserName) // !in(unknown=true)",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let field = check(r#"wildcard(field=*foo*,pattern="foo")"#);
    assert_eq!(field.outcome, Outcome::NeedsFix, "{:?}", field.diagnostics);
    assert!(field.diagnostics.iter().any(|d| d.code == "CQL_STAR_FIELD"));
    for query in [
        "in(field=UserName,values=[foo*])",
        "wildcard(pattern=*foo*// comment\n,field=UserName)",
        "sum(field=foo*bar)",
        "wildcard(pattern=*foo* | count())",
        "wildcard(pattern=*foo*,field=UserName) OR !in(UserName,values=[\"ERROR\"])",
        "wildcard(pattern=?pattern)",
        "wildcard(pattern=$helper())",
    ] {
        assert_ne!(check(query).outcome, Outcome::Ready, "{query}");
    }
    for (query, code) in [
        (
            "wildcard(pattern=*foo*,pattern=\"bar\")",
            "CQL_DUPLICATE_ARGUMENT",
        ),
        (
            "wildcard(pattern=*foo*,unknown=true)",
            "CQL_ARGUMENT_UNKNOWN",
        ),
        (
            "UserName =~ !in(field=other,values=[\"ERROR\"])",
            "CQL_DUPLICATE_ARGUMENT",
        ),
        ("UserName =~ !count()", "CQL_FILTER_FUNCTION"),
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn typed_negated_function_predicates_keep_literals_quoted_and_recheck_raw_forms() {
    use cqlmatic::language::parser;
    use serde_json::json;
    for (function, argument) in [
        (
            "wildcard",
            json!({"name":"pattern","value":{"kind":"literal","value":"*foo*"}}),
        ),
        (
            "wildcard",
            json!({"name":"pattern","value":{"kind":"literal","value":"*foo*) | count()"}}),
        ),
        (
            "in",
            json!({"name":"values","value":{"kind":"array","items":[{"kind":"literal","value":"ERROR"},{"kind":"literal","value":"WARN"}]}}),
        ),
    ] {
        let request: GenerateRequest =
            serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{
            "source":{},"filters":[{"op":"call","function":function,"negate":true,"args":[
                {"name":"field","value":{"kind":"literal","value":"UserName"}},argument]}]}}}))
            .unwrap();
        let generated = app::generate(request, None);
        assert_eq!(
            generated.outcome,
            Outcome::Ready,
            "{function}: {:?}",
            generated.diagnostics
        );
        let query = generated.query.unwrap();
        assert!(query.starts_with(&format!("!{function}(")), "{query}");
        assert_eq!(parser::parse(&query).unwrap().steps.len(), 1, "{query}");
        assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn parameterized_aggregate_children_are_checked_once_in_their_parent_scope() {
    for query in [
        "bucket(span=\"1m\",function=window(count(),span=?s))",
        "timeChart(span=\"1m\",function=window(sum(value),buckets=?n))",
        "head(10)|accumulate(sum(?field))",
        "array:reduceRow(\"a[]\",var=x,function=sum(?field))",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
        assert_eq!(
            result
                .diagnostics
                .iter()
                .filter(|d| d.code == "CQL_UNSUPPORTED_PARAMETER")
                .count(),
            1,
            "{query}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.severity != Severity::Error || d.is_unsupported()),
            "{query}: {result:?}"
        );
    }
    for (query, code) in [
        (
            "bucket(span=\"1m\",function=window(count(unknown=true),span=?s))",
            "CQL_ARGUMENT_UNKNOWN",
        ),
        (
            "bucket(span=\"1m\",function=[window(count(),span=?s),lower(user)])",
            "CQL_AGGREGATE_REQUIRED",
        ),
        ("window(count(),span=?s)", "CQL_WINDOW_PLACEMENT"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_PARAMETER"),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn time_declarations_are_metadata_only_and_require_a_top_level_preamble() {
    use serde_json::json;
    for query in [
        "setTimeInterval(start=\"7d\")|defineTable(name=t,query={count(as=n)},include=[n])|readFile(t)",
        "SETTIMEINTERVAL(start=\"7d\")|defineTable(name=t,query={count(as=n)},include=[n])|readFile(t)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TABLE_PLACEMENT" || d.code == "CQL_SOURCE_DISCARDS_INPUT")
        );
    }
    for query in [
        "!setTimeInterval(start=\"7d\")",
        "(setTimeInterval(start=\"7d\"))",
        "case {setTimeInterval(start=\"7d\")}",
        "n:=setTimeInterval(start=\"7d\")",
        "eval(n=setTimeInterval(start=\"7d\"))",
        "defineTable(name=t,query={setTimeInterval(start=\"7d\")|count()},include=[_count])",
        "host=x|setTimeInterval(start=\"7d\")",
        "count()|setTimeInterval(start=\"7d\")",
        "setTimeInterval(start=\"7d\")|setTimeInterval(start=\"1d\")",
        "defineTable(name=t,query={count()},include=[_count])|setTimeInterval(start=\"7d\")",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let code = if query.starts_with('(') {
            "CQL_SYNTAX"
        } else {
            "CQL_TIME_INTERVAL_PLACEMENT"
        };
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {result:?}"
        );
    }
    let interval = json!({"op":"call","function":"setTimeInterval","args":[
        {"name":"start","value":{"kind":"literal","value":"7d"}}
    ]});
    let table = json!({"op":"call","function":"defineTable","args":[
        {"name":"name","value":{"kind":"literal","value":"t"}},
        {"name":"query","value":{"kind":"query","plan":{"source":{},"steps":[
            {"op":"count","as":"n"}
        ]}}},
        {"name":"include","value":{"kind":"array","items":[{"kind":"literal","value":"n"}]}}
    ]});
    let read = json!({"op":"call","function":"readFile","args":[{"value":{"kind":"literal","value":"t"}}]});
    let generate = |plan| {
        let request =
            serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":plan}}))
                .unwrap();
        app::generate(request, None)
    };
    let good = generate(json!({"source":{},"steps":[interval.clone(),table,read]}));
    assert_eq!(good.outcome, Outcome::Ready, "{good:?}");
    for negate in [false, true] {
        let result = generate(
            json!({"source":{},"filters":[{"op":"call","function":"setTimeInterval","negate":negate,"args":[
                {"name":"start","value":{"kind":"literal","value":"7d"}}
            ]}]}),
        );
        assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    }
    for steps in [
        json!([{"op":"case","branches":[{"source":{},"steps":[interval.clone()]}]}]),
        json!([{"op":"assign","field":"n","expression":{"kind":"call","function":"setTimeInterval","args":[
            {"name":"start","value":{"kind":"literal","value":"7d"}}
        ]}}]),
        json!([interval.clone(), interval]),
    ] {
        let result = generate(json!({"source":{},"steps":steps}));
        assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TIME_INTERVAL_PLACEMENT"),
            "{result:?}"
        );
    }
}

#[test]
fn unquoted_colon_in_an_argument_needs_quotes() {
    for query in [
        "in(address, values=[10.0.0.1:443])",
        "in(x, values=[a:b])",
        r#"in(x, values=["a:b", c:d])"#,
        "default(field=x, value=a:b)",
        r#"replace("x", with=a:b, field=y)"#,
        "splitString(x, by=a:b)",
        "regex(a:b, field=x)",
        "wildcard(field=x, pattern=a:b)",
        r#"array:contains("x[]", value=a:b)"#,
        "parseJson(prefix=a:b)",
        "parseXml(prefix=a:b)",
        "collect(a, separator=a:b)",
        "unit:convert(field=x, from=a:b, to=c)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FIELD_NAME_COLON" && d.message.contains("double quotes")),
            "{query}: {result:?}"
        );
    }
    for query in [
        "x=a:b",
        "x=10.0.0.1:443",
        "x=fe80::1",
        "case { x=a:b | y:=1; * }",
        "x match { a:b => y:=1; * => * }",
        "x=?{p=a:b}",
        "in(x, values=[?{p=a:b}])",
        "default(field=x, value=?{p=a:b})",
        "eval(a:b=1)",
        "test(text:length(a)==1)",
        r#"in(x, values=["a:b"])"#,
        r#"default(field=x,value="a:b")"#,
        "wildcard(field=x,pattern=*a:b*)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
    let result = check("correlate(q1:{x=*})");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_CORRELATION_BINDINGS"),
        "{result:?}"
    );
}

#[test]
fn colon_diagnostics_quote_the_whole_unquoted_timestamp() {
    for (query, text) in [
        (
            "test(@timestamp > 2026-01-01T10:00:00)",
            "2026-01-01T10:00:00",
        ),
        (
            "in(ts, values=[2026-01-01T10:00:00])",
            "2026-01-01T10:00:00",
        ),
        (
            "in(ts, values=[2026-01-01T10:00:00.123+01:00])",
            "2026-01-01T10:00:00.123+01:00",
        ),
        (
            "in(ts, values=[2026-01-01T10:00:00-05:00])",
            "2026-01-01T10:00:00-05:00",
        ),
        (
            "test(@timestamp > 2026-01-01T10:00:00.123+1)",
            "2026-01-01T10:00:00.123",
        ),
        ("test(@timestamp > 2026-01-01T10:00Z)", "2026-01-01T10:00Z"),
        (
            "in(ts, values=[2026-01-01T10:00+01:00])",
            "2026-01-01T10:00+01:00",
        ),
        ("in(ts, values=[2026-01-01T10:000])", "01T10:000"),
        ("test(a - b:c > 0)", "b:c"),
        ("test(2026-01- 01T10:00:00 > 0)", "01T10:00:00"),
        ("in(ts, values=[12026-01-01T10:00:00])", "01T10:00:00"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_FIELD_NAME_COLON")
            .unwrap_or_else(|| panic!("{query}: {result:?}"));
        let quotes =
            format!("Unquoted text '{text}' contains ':'. Put it in double quotes: \"{text}\".");
        let milliseconds = match (query.starts_with("test"), text) {
            (true, "2026-01-01T10:00:00") => {
                " For 2026-01-01T10:00:00 in UTC, write 1767261600000 if the field holds epoch milliseconds."
            }
            (true, "2026-01-01T10:00:00.123") => {
                " For 2026-01-01T10:00:00.123 in UTC, write 1767261600123 if the field holds epoch milliseconds."
            }
            (true, "2026-01-01T10:00Z") => {
                " For 2026-01-01T10:00Z, write 1767261600000 if the field holds epoch milliseconds."
            }
            _ => "",
        };
        assert_eq!(diagnostic.message, quotes + milliseconds, "{query}");
        let span = diagnostic.span.as_ref().expect("colon diagnostic span");
        let start = query.find(text).unwrap();
        assert_eq!(
            (span.start, span.end),
            (start, start + text.len()),
            "{query}"
        );
    }
    let arithmetic = check("test(x-10:00 > 0)");
    assert_eq!(arithmetic.outcome, Outcome::Invalid, "{arithmetic:?}");
    assert!(
        arithmetic
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_SYNTAX" && d.message == "Expected ','."),
        "{arithmetic:?}"
    );
}

#[test]
fn an_index_stands_inside_the_quotes_of_a_field_name() {
    for (query, name) in [
        (r#""user roles"[0]="admin""#, r#""user roles[0]""#),
        (
            r#"a=1 "user roles"[12]=/admin/ | count()"#,
            r#""user roles[12]""#,
        ),
        (r#"case { "x-y"[0]>0 | z:=1; * }"#, r#""x-y[0]""#),
        (r#""user roles"[0].name="admin""#, r#""user roles[0].name""#),
        (
            r#""user roles"[0].rights[12].name=/admin/"#,
            r#""user roles[0].rights[12].name""#,
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let message = format!("Write the index inside the double quotes: {name}.");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SYNTAX" && d.message == message),
            "{query}: {result:?}"
        );
    }
    for query in ["a [0]=1", r#""a" [0]=1"#, r#"a="b"[0]"#, "a=1 [0]=1"] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
    }
    for query in [
        r#""user roles[0]"="admin""#,
        "roles[0]=admin",
        "roles[0].name=admin",
        r#"groupBy("user roles[0]", limit=max)"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn a_function_call_in_a_filter_takes_one_negation() {
    let doubled = |query: &str| {
        let result = check(query);
        let found = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_FUNCTION_FILTER_COMPOSITION")
            .count();
        (result.outcome, found)
    };
    for query in [
        "!!in(a, values=[1])",
        r#"not not cidr(ip, subnet="10.0.0.0/8")"#,
        r#"a=1 | not !regex("x", field=a)"#,
        "!!!in(a, values=[1])",
        "case { !!in(a, values=[1]) | x:=1; * }",
    ] {
        assert_eq!(doubled(query), (Outcome::Invalid, 1), "{query}");
    }
    for query in [
        "!in(a, values=[1])",
        "!!a=1",
        "not (not a=1)",
        "test(!!in(a, values=[1]))",
        "x := !!in(a, values=[1])",
    ] {
        assert_eq!(doubled(query), (Outcome::Ready, 0), "{query}");
    }
}

#[test]
fn a_list_of_aggregates_holds_no_other_list() {
    for query in [
        "groupBy(a, function=[[count()]], limit=max)",
        "groupBy(a, function=[count(), [sum(b)]], limit=max)",
        "timeChart(function=[[count()]])",
        "stats([[count(), sum(b)]])",
        "[[count()]]",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().any(
                |d| d.code == "CQL_AGGREGATE_REQUIRED" && d.message.contains("without a list")
            ),
            "{query}: {result:?}"
        );
    }
    for query in [
        "groupBy(a, function=[count(), sum(b)], limit=max)",
        "groupBy(a, function=[{count()}], limit=max)",
        "groupBy(a, function={[count(), sum(b)]}, limit=max)",
        "groupBy(a, function=[stats([count(), sum(b)])], limit=max)",
        "groupBy(a, function=[], limit=max)",
        "[count(), sum(b)]",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn bare_boolean_is_not_a_filter_comparison_field() {
    for (query, example) in [
        ("true = a", "sampleFlag=true"),
        ("false != a", "sampleFlag=false"),
        ("case { true < 5 | x := 1; * }", "sampleFlag=true"),
        ("not (true /* gap */ >= 5)", "sampleFlag=true"),
        ("!false\n<= 5", "sampleFlag=false"),
        ("true like a", "sampleFlag like \"true\""),
        ("!(true\nlike a)", "sampleFlag like \"true\""),
        (
            "join({ false // gap\nlike a }, field=k, key=k)",
            "sampleFlag like \"false\"",
        ),
        ("!(true=~/x/)", "sampleFlag=true"),
        ("false=~/x/ and c=1", "sampleFlag=false"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SYNTAX" && d.message.contains(&format!("`{example}`"))),
            "{query}: {result:?}"
        );
        assert_eq!(check(example).outcome, Outcome::Ready, "{example}");
    }
    for query in [
        "true",
        "not true",
        "true and a=5",
        "not (true /* gap */ and a=5)",
        "TRUE = a",
        "true.x = a",
        r#""true" = a"#,
        "a = true",
        "test(true == a)",
        "true=~/x/ | count()",
        "false =~ regex(\"x\")",
        "a =~ /x/ and c=1",
        "groupBy(a) | !a =~ /x/",
        "join({ a=true }, field=k, key=k)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn negative_operands_need_parentheses_or_spacing_in_expressions() {
    let converted = "x := -if(!a, then=1, else=0)";
    for (query, example) in [
        ("test(- !a)", converted),
        ("x := -!a", converted),
        ("x := if(- /* gap */ !a, then=1, else=2)", converted),
        ("test(-\n!a)", converted),
        ("test(-5+a[0])", "x := -5 + now()"),
        (r#"x := -5+"5""#, "x := -5 + now()"),
        ("x := if(-5+now(), then=1, else=2)", "x := -5 + now()"),
        ("test(-5+/* gap */a[0])", "x := -5 + now()"),
        ("test(!(-5+\na[0]))", "x := -5 + now()"),
        ("test(-5*(a+1))", "x := -5 * now()"),
        (r#"eval(x = -5/?{n="5"})"#, "x := -5 / now()"),
        ("test(-5-!a)", "x := -5 - now()"),
        ("x := -5+ a", "x := -5 + now()"),
        ("x := -5+b+(a)", "x := -5 + now()"),
        ("x := -5+b*now()", "x := -5 + now()"),
        ("join({ test(-5+a[0]) }, field=k, key=k)", "x := -5 + now()"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SYNTAX" && d.message.contains(&format!("`{example}`"))),
            "{query}: {result:?}"
        );
        assert_eq!(check(example).outcome, Outcome::Ready, "{example}");
    }
    for query in [
        "test(-5 == a)",
        "test(-5 + a[0] != 0)",
        "x := -5 + now()",
        r#"x := -5 + "5""#,
        "test(-5 /* gap */+a[0] != 0)",
        "test((-5)+a[0] != 0)",
        "test(- 5+a[0] != 0)",
        "test(-.5+a[0] != 0)",
        "test(5+now() != 0)",
        "join({ test(-5 + a[0] != 0) }, field=k, key=k)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
    for query in ["test(-5)", "test(-(!a))", "test(-5 + a[0])"] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TRUTH_OPERAND"),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn tight_arithmetic_after_a_negative_number_reads_one_field() {
    for (query, written, spaced) in [
        ("x := -1*b", "-1*b", "-1 * b"),
        ("x := -5+2", "-5+2", "-5 + 2"),
        ("test(-5+a != 0)", "-5+a", "-5 + a"),
        ("x := -5+-b", "-5+-b", "-5 + -b"),
        ("x := a*-5+b*2", "-5+b*2", "-5 + b * 2"),
        ("test(a > -1*b)", "-1*b", "-1 * b"),
        ("x := -5%2", "-5%2", "-5 % 2"),
        ("x := coalesce([-5/b, 0])", "-5/b", "-5 / b"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_OPERATOR_SPACING"
                    && d.message.contains(spaced)
                    && d.span
                        .as_ref()
                        .is_some_and(|span| &query[span.start..span.end] == written)),
            "{query}: {result:?}"
        );
        let fixed = query.replace(written, spaced);
        assert_eq!(check(&fixed).outcome, Outcome::Ready, "{fixed}");
    }
    for query in [
        "x := -5 +b",
        "x := -(5)+b",
        "x := a*-5",
        "x := -a+b",
        "x := 0-5+b",
        "x := -5==b",
        "x := -1.5e-3",
        r#""-1*b" := 3 | x := -1*b"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
    assert_eq!(check("test(-5&&a-b)").outcome, Outcome::Invalid);
    assert_eq!(check("test(-5+*)").outcome, Outcome::NeedsFix);
}

#[test]
fn generated_expression_numbers_use_decimal_spelling() {
    let request = serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "input": {"mode": "plan", "plan": {"source": {}, "steps": [{
            "op": "assign", "field": "score", "expression": {"kind": "literal", "value": 1e-8}
        }]}}
    }))
    .unwrap();
    let result = app::generate(request, None);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert_eq!(result.query.as_deref(), Some("score := 0.00000001"));
}

#[test]
fn a_percent_sign_after_a_word_belongs_to_the_name() {
    for query in [
        "cpu%used=5",
        "cpu%=5",
        "cpu%used>5 | groupBy([host, cpu%used], limit=max)",
        "cpu%used := 5 | x := cpu%used",
        r#""cpu%used" := 5 | x := cpu%used * 2"#,
        r#""cpu%" := 40 | x := cpu% - 5"#,
        "eval(cpu%used = 5, x = 1)",
        "x := cpu%/5",
        "x := %5",
        "correlate(A: {a=1} include: [cpu%used], B: {b=1 | u <=> A.u} include: *)",
        "x := (100 - cpu%) / 2",
        "rename(cpu, as=cpu%)",
        "count(as=cpu%)",
        "count(as=cpu%) | sort(cpu%, limit=max)",
        "table([user, load%], limit=max)",
        "in(load, values=[5%, 10%])",
        "in(load, values=[5%2, a%b])",
        "splitString(line, by=%)",
        r#"replace(%20, with=" ", field=url)"#,
        "a=5%2",
        r#"x := format("%s%d", field=[a, b])"#,
        "x := format(%s, field=a)",
        r#"in(load, values=["5%", "10%"])"#,
        "x := bytes % 1024",
        "x := bytes %1024",
        "x := (bytes)%1024",
        "x := now()%(60*1000)",
        "100%(cpu)",
        "error (cpu) 100%(cpu)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_MODULO_SPACING"),
            "{query}: {result:?}"
        );
    }
    for (query, field) in [
        ("cpu%used=5", "cpu%used"),
        ("x := cpu% - 5", "cpu%"),
        ("groupBy([host, cpu%used], limit=max)", "cpu%used"),
    ] {
        let result = check(query);
        assert!(
            result.grounding.basis.contains_key(&format!("*:*:{field}")),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn a_remainder_needs_spaces_around_the_percent_sign() {
    for (query, name, remainder) in [
        ("x := bytes%1024", "bytes%1024", "bytes % 1024"),
        (
            "test(@timestamp%1000 == 0)",
            "@timestamp%1000",
            "@timestamp % 1000",
        ),
        ("eval(x = a * b[0]%c)", "b[0]%c", "b[0] % c"),
        ("x := if(5%n == 0, then=1, else=2)", "5%n", "5 % n"),
        ("x := coalesce([a%b[0], 0])", "a%b[0]", "a % b[0]"),
        ("x := a%b%c + 1", "a%b%c", "a % b % c"),
        ("x := -a%2", "a%2", "a % 2"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let found: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_MODULO_SPACING")
            .collect();
        let [diagnostic] = found[..] else {
            panic!("{query}: {result:?}");
        };
        let field = format!("getField(\"{name}\")");
        assert_eq!(
            diagnostic.message,
            format!(
                "{name} is one field name here, so this calculates no remainder. Put spaces around %: {remainder}. To read a field with this name, write {field}."
            ),
            "{query}"
        );
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], name, "{query}");
        for fixed in [query.replace(name, remainder), query.replace(name, &field)] {
            let result = check(&fixed);
            assert_eq!(result.outcome, Outcome::Ready, "{fixed}: {result:?}");
        }
    }
    for (query, name, remainder) in [
        ("bytes%1024=0", "bytes%1024", "bytes % 1024"),
        ("a=1 and bytes%2>0 | count()", "bytes%2", "bytes % 2"),
        ("not bytes%2=0", "bytes%2", "bytes % 2"),
        (
            "groupBy([host, bytes%1024], limit=max)",
            "bytes%1024",
            "bytes % 1024",
        ),
        ("round(bytes%7)", "bytes%7", "bytes % 7"),
        (
            "bytes%2 match { 0 => x := 1; * => * }",
            "bytes%2",
            "bytes % 2",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_MODULO_SPACING")
            .unwrap_or_else(|| panic!("{query}: {result:?}"));
        assert_eq!(
            diagnostic.message,
            format!(
                "{name} is one field name here, so this calculates no remainder. Calculate it in a step before, as in remainder := {remainder}. To use a field with this name, write \"{name}\"."
            ),
            "{query}"
        );
        for fixed in [
            query.replace(name, &format!("\"{name}\"")),
            format!(
                "remainder := {remainder} | {}",
                query.replace(name, "remainder")
            ),
        ] {
            let result = check(&fixed);
            assert_eq!(result.outcome, Outcome::Ready, "{fixed}: {result:?}");
        }
    }
    for query in [
        "x := a%(b + 1)",
        "x := a% b",
        r#"x := a%"b""#,
        "x := a%lower(b)",
        "x := 5% 2",
        "groupBy(a% 2, limit=max)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SYNTAX" && d.message.contains("Put spaces around %")),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn unknown_calls_still_end_the_preamble() {
    for (query, code) in [
        (
            "#repo=orchard | futureFunction() | setTimeInterval(start=1d) | count()",
            "CQL_TIME_INTERVAL_PLACEMENT",
        ),
        (
            "futureFunction() | setTimeInterval(start=1d) | count()",
            "CQL_TIME_INTERVAL_PLACEMENT",
        ),
        (
            "$summary() | defineTable(name=lookup, query={count(as=n)}, include=[n]) | count()",
            "CQL_TABLE_PLACEMENT",
        ),
    ] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}
