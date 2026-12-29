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

fn rejected(query: &str, code: &str) {
    let result = check(query);
    assert_eq!(
        result.validation.status,
        Acceptance::Rejected,
        "{query}: {result:?}"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == code && d.severity == Severity::Error),
        "{query}: {result:?}"
    );
}

fn accepted(query: &str) {
    let result = check(query);
    assert_eq!(
        result.validation.status,
        Acceptance::Accepted,
        "{query}: {result:?}"
    );
}

#[test]
fn conditional_branches_are_filter_queries() {
    for query in [
        "x=1 | case { count(); * }",
        "x=1 | k match { a => count(); * => * }",
        "x=1 | case { y=1 | n := count(); * }",
        "x=1 | case { groupBy(k); * }",
        "x=1 | case { head(10); * }",
        "x=1 | case { y=1 | sort(z); * }",
        r#"case { createEvents(["a=1"]); * }"#,
        "x=1 | case { y=1 | case { count(); * }; * }",
        "x=1 | case { join({y=1}, field=k); * }",
        "x=1 | case { !join({y=1}, field=k); * }",
        "x=1 | k match { a => join({y=1}, field=k); * => * }",
        "x=1 | case { selfJoinFilter([k], where=[{a=1},{b=2}]); * }",
        "x=1 | case { selfJoin([k], where=[{a=1},{b=2}]); * }",
        "x=1 | case { k =~ join({y=1}, field=k); * }",
        r#"case { readFile("a.csv"); * }"#,
        r#"case { readPersistedAggregation("a", view="synthetic_repo"); * }"#,
        "case { correlate(A:{x=1}); * }",
        "case { k match { a => count(); * => * }; * }",
    ] {
        rejected(query, "CQL_BRANCH_FUNCTION");
        let result = check(query);
        assert_eq!(
            result
                .diagnostics
                .iter()
                .filter(|d| d.code == "CQL_BRANCH_FUNCTION")
                .count(),
            1,
            "{query}: {result:?}"
        );
    }
    for query in [
        "x=1 | case { y=1 | v := 1; * }",
        "x=1 | k match { a => v := 1; * => * }",
        "x=1 | case { y=1 | lower(z); * } | count()",
        r#"x=1 | count() | case { _count>1 | v := "many"; * | v := "few" }"#,
        r#"x=1 | case { wildcard("a*", field=y); * }"#,
        r#"x=1 | case { in(y, values=["a"]); * }"#,
        "x=1 | case { y=1 | case { z=1 | v := 1; * }; * }",
        "x=1 | groupBy(k) | join({y=1}, field=k)",
        r#"x=1 | case { regex("a(?<b>.)", field=y); * }"#,
        "case { array:reduceRow(\"v[]\", var=v, function=sum(v)); * }",
    ] {
        accepted(query);
    }
    let result = check("case { count() | n:=count(); * }");
    assert_eq!(
        result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_BRANCH_FUNCTION")
            .count(),
        2
    );
}

#[test]
fn quoted_star_is_free_text() {
    for query in [
        r#"count() | "*""#,
        r#"x=1 | groupBy(y) | "*""#,
        r#"count() | NOT "*""#,
    ] {
        rejected(query, "CQL_FREE_TEXT_AFTER_AGGREGATE");
    }
    for query in [
        "count() | *",
        r#""*" | count()"#,
        "* | count()",
        r#"count() | _count="*""#,
    ] {
        accepted(query);
    }
}

#[test]
fn modulo_requires_named_divisor() {
    for query in ["x=1 | math:mod(y, 3)", "x=1 | math:mod(y, 3, as=r)"] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Rejected,
            "{query}: {result:?}"
        );
    }
    for query in [
        "x=1 | math:mod(y, divisor=3)",
        "x=1 | math:mod(field=y, divisor=3, as=r)",
        "x=1 | r := math:mod(y, divisor=3)",
    ] {
        accepted(query);
    }
}

#[test]
fn string_arrays_accept_numeric_literals() {
    for query in [
        "in(a, values=[3, 6])",
        r#"in(a, values=[3, "x", y])"#,
        "in(a, values=[3.5, -2])",
        "not in(a, values=[1]) | b=2",
        "x=1 | !in(a, values=[1, 2])",
        r#"in(a, values=["500", "404"])"#,
        "in(a, values=[x0, x1])",
        "parseJson(removePrefixes=[3])",
        "createEvents([3])",
    ] {
        accepted(query);
    }
    rejected("in(a, values=[count()])", "CQL_ARGUMENT_TYPE");
    rejected("ioc:lookup(a, include=[3])", "CQL_ARGUMENT_VALUE");
    rejected("ioc:lookup(a, include=[-2])", "CQL_ARGUMENT_VALUE");
    assert_eq!(check(r#"in(a, values="alice")"#).outcome, Outcome::Ready);
}

#[test]
fn match_all_preserves_filter_cost_and_assessment() {
    use cqlmatic::{
        assess::{self, AssessRequest},
        language::parser,
    };
    use serde_json::json;
    for query in ["*", "count() | *", "* | count()"] {
        let pipeline = parser::parse(query).unwrap();
        let canonical = pipeline.render();
        assert_eq!(canonical, query);
        accepted(&canonical);
        assert!(
            !check(query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_RAW_SCAN_COST")
        );
        let result = assess::assess(
            AssessRequest {
                schema_version: 1,
                id: None,
                query: query.into(),
                result: json!({"result":[{"_count":1}]}),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            result.outcome,
            assess::AssessOutcome::NoFindings,
            "{query}: {result:?}"
        );
    }
    assert!(
        check("* | regex(\"needle\")")
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_RAW_SCAN_COST")
    );
    assert!(
        !check("#repo=example | * | regex(\"needle\")")
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_RAW_SCAN_COST")
    );
}

#[test]
fn numeric_membership_generation_and_assessment_share_the_contract() {
    use cqlmatic::assess::{self, AssessRequest};
    use serde_json::json;
    let request: GenerateRequest = serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":{},"steps":[{"op":"call","function":"in","args":[{"value":{"kind":"literal","value":"a"}},{"name":"values","value":{"kind":"array","items":[{"kind":"literal","value":3},{"kind":"literal","value":-2}]}}]}]}}})).unwrap();
    let generated = app::generate(request, None);
    assert_eq!(generated.outcome, Outcome::Ready, "{generated:?}");
    let query = generated.query.unwrap();
    accepted(&query);
    let result = assess::assess(
        AssessRequest {
            schema_version: 1,
            id: None,
            query,
            result: json!({"result":[{"a":3}]}),
            context: Context::default(),
        },
        None,
    );
    assert_eq!(
        result.outcome,
        assess::AssessOutcome::NoFindings,
        "{result:?}"
    );
}

#[test]
fn join_functions_are_top_level_in_their_own_query() {
    for query in [
        "x=1 | groupBy(k, function={join({y=1}, field=k) | count()})",
        "x=1 | groupBy(k, function={count() | join({y=1}, field=k)})",
        "x=1 | groupBy(k, function=[count(), {join({y=1}, field=k) | count()}])",
        "x=1 | groupBy(k, function={groupBy(j, function={join({y=1}, field=k) | count()})})",
        "x=1 | groupBy(k, function={!join({y=1}, field=k) | count()})",
        "x=1 | stats({join({y=1}, field=k) | count()})",
        "x=1 | bucket(function={join({y=1}, field=k) | count()})",
        "x=1 | groupBy(k, function=selfJoin(k, where=[{a=1},{b=2}]))",
        "x=1 | stats([count(), selfJoin(k, where=[{a=1},{b=2}])])",
        "x=1 | groupBy(k, function={selfJoinFilter(k, where=[{a=1},{b=2}]) | count()})",
        "x=1 | selfJoinFilter(k, where=[{a=1 | join({z=1}, field=k)},{b=2}])",
        "x=1 | selfJoin(k, where=[{a=1 | join({z=1}, field=k)},{b=2}])",
        "x=1 | series(collect=a, startmatch={a=1 | join({y=1}, field=k)})",
        r#"x=1 | array:eval("a[]", function={join({y=1}, field=k)})"#,
    ] {
        rejected(query, "CQL_JOIN_PLACEMENT");
    }
    // A join subquery is its own query: the rule applies inside it afresh.
    let nested =
        "x=1 | join({y=1 | groupBy(k, function={join({z=1}, field=k) | count()})}, field=k)";
    rejected(nested, "CQL_JOIN_PLACEMENT");
    // A table query is no place for any join function.
    rejected(
        r#"defineTable({selfJoin(k, where=[{a=1},{b=2}])}, name="t", include=k) | match(table=t, field=k)"#,
        "CQL_TABLE_JOIN_CONFLICT",
    );
    rejected(
        r#"defineTable({a=1}, name="t", include=k) | selfJoin(k, where=[{a=1},{b=2}]) | match(table=t, field=k)"#,
        "CQL_TABLE_JOIN_CONFLICT",
    );
    // correlate excludes every join function, wherever either one appears.
    let correlation = "correlate(a: { #repo=x } include: [k], b: { #repo=z | k <=> a.k } include: [k], within=1h)";
    for query in [
        format!("{correlation} | join({{y=1}}, field=k)"),
        format!("{correlation} | selfJoin(k, where=[{{a=1}},{{b=2}}])"),
        format!("{correlation} | selfJoinFilter(k, where=[{{a=1}},{{b=2}}])"),
        format!("selfJoinFilter(k, where=[{{a=1}},{{b=2}}]) | {correlation}"),
        "correlate(a: { #repo=x | selfJoinFilter(k, where=[{a=1},{b=2}]) } include: [k], b: { #repo=z | k <=> a.k } include: [k], within=1h)".into(),
    ] {
        rejected(&query, "CQL_CORRELATION_JOIN_CONFLICT");
    }
    assert!(
        check(correlation)
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_CORRELATION_JOIN_CONFLICT")
    );
    assert_eq!(
        check(nested)
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_JOIN_PLACEMENT")
            .count(),
        1
    );
    for query in [
        "x=1 | join({y=1}, field=k)",
        "x=1 | !join({y=1}, field=k)",
        "x=1 | count() | join({y=1}, field=k)",
        "x=1 | join({y=1 | join({z=1}, field=k)}, field=k)",
        "x=1 | join({y=1 | selfJoinFilter(k, where=[{a=1},{b=2}])}, field=k)",
        "x=1 | join({y=1 | selfJoin(k, where=[{a=1},{b=2}])}, field=k)",
        "x=1 | join({y=1 | groupBy(k, function=count())}, field=k) | groupBy(k)",
        "x=1 | selfJoin(k, where=[{a=1},{b=2}])",
        "x=1 | selfJoinFilter(k, where=[{a=1},{b=2}])",
        "x=1 | select([k]) | selfJoin(k, where=[{a=1},{b=2}])",
        "x=1 | kvParse() | selfJoin(k, where=[{a=1},{b=2}])",
    ] {
        accepted(query);
    }
    for query in [
        "x=1 | count() | selfJoin(k, where=[{a=1},{b=2}])",
        "x=1 | groupBy([k], function=count()) | selfJoin(k, where=[{a=1},{b=2}])",
        "x=1 | head(10) | selfJoin(k, where=[{a=1},{b=2}])",
        "x=1 | head(10) | selfJoinFilter(k, where=[{a=1},{b=2}])",
        "x=1 | tail(10) | selfJoin(k, where=[{a=1},{b=2}])",
        "x=1 | sort(k, limit=10) | selfJoin(k, where=[{a=1},{b=2}])",
        r#"createEvents(["k=a s=1","k=a s=2"]) | selfJoin(field=@rawstring, where=[{@rawstring=*},{@rawstring=*}])"#,
        r#"createEvents(["k=a s=1","k=a s=2"]) | kvParse() | selfJoinFilter(field=k, where=[{s=1},{s=2}])"#,
        r#"readFile("hosts.csv") | selfJoin(field=host, where=[{host=*},{host=*}])"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_JOIN_PLACEMENT" && d.severity == Severity::Error),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn no_self_join_follows_self_join_but_other_join_chains_are_accepted() {
    let self_join = "selfJoin(k, where=[{a=1},{b=2}])";
    let self_join_filter = "selfJoinFilter(k, where=[{a=1},{b=2}])";
    let join = "join({y=1}, field=k)";
    for later in [self_join, self_join_filter] {
        rejected(
            &format!("x=1 | {self_join} | {later}"),
            "CQL_JOIN_PLACEMENT",
        );
    }
    for (earlier, later) in [
        (self_join_filter, self_join),
        (self_join_filter, self_join_filter),
        (join, self_join),
        (join, self_join_filter),
        (self_join, join),
    ] {
        accepted(&format!("x=1 | {earlier} | {later}"));
    }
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
fn a_row_preserving_default_makes_later_branches_unreachable() {
    for query in [
        r#"case { * | result := "other"; action=deny | result := "blocked" }"#,
        r#"case { true; action=deny | result := "blocked" }"#,
        r#"case { parseXml(field=payload); * | result := "other" }"#,
        r#"action match { * => result := "other"; "deny" => result := "blocked" }"#,
        r#"action match { * => result := "other"; true => result := "x"; "deny" => result := "blocked" }"#,
        // The first arm takes every event, also those that its own filter drops.
        r#"action match { * => action=other; "deny" => result := "blocked" }"#,
    ] {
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
                .any(|d| d.code == "CQL_UNREACHABLE_BRANCH"
                    && d.message.contains("first branch")
                    && d.message.contains("last")),
            "{query}: {result:?}"
        );
    }
    // An unquoted true in match keeps every event. Moving it last would keep that mistake.
    for query in [
        r#"is_admin match { true => role := "admin"; false => role := "user" }"#,
        r#"is_admin match { false => role := "user"; true => role := "admin"; * => role := "none" }"#,
        r#"action match { true => action=other; "deny" => result := "blocked" }"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let messages: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_UNREACHABLE_BRANCH")
            .map(|d| d.message.as_str())
            .collect();
        assert!(
            matches!(messages[..], [message] if message.contains(r#"write "true""#)
                && !message.contains("last")),
            "{query}: {messages:?}"
        );
    }
    for query in [
        r#"case { action=deny | result := "blocked"; * | result := "other" }"#,
        r#"case { * | action=other | result := "other"; action=deny | result := "blocked" }"#,
        r#"case { * | dropEvent(); action=deny | result := "blocked" }"#,
        // This argument removes the events without valid XML.
        r#"case { parseXml(field=payload, strict=true); * | result := "other" }"#,
        // An event that a filter drops inside match goes on to the next branch of the case.
        r#"case { action match { "deny" => port=22 | result := "blocked"; * => result := "other" }; * | result := "rest" }"#,
        r#"is_admin match { "true" => role := "admin"; false => role := "user" }"#,
        r#"action match { "true" => result := "other"; "deny" => result := "blocked" }"#,
        r#"action match { "*" => result := "other"; "deny" => result := "blocked" }"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNREACHABLE_BRANCH"),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn a_case_branch_that_ends_in_false_drops_nothing() {
    let warnings = |query: &str| -> Vec<String> {
        let result = check(query);
        assert_eq!(result.validation.status, Acceptance::Accepted, "{query}");
        let found: Vec<_> = result
            .diagnostics
            .into_iter()
            .filter(|d| d.code == "CQL_FILTER_NO_EFFECT")
            .map(|d| d.message)
            .collect();
        assert_eq!(
            result.outcome == Outcome::NeedsFix,
            !found.is_empty(),
            "{query}: {found:?}"
        );
        found
    };
    for (query, branch) in [
        ("case { action=deny | false; * } | count()", 1),
        ("case { false; * } | count()", 1),
        (
            r#"case { action=allow | seen := 1; action=deny | seen := 2 | false; * } | count()"#,
            2,
        ),
        (
            "host match { web1 => case { action=deny | false; * }; * => * } | count()",
            1,
        ),
    ] {
        assert_eq!(
            warnings(query),
            [format!(
                "Branch {branch} of this case ends in false and drops nothing: an event that a branch filters out goes on to the next branch. To leave these events out, filter them out before the case."
            )],
            "{query}"
        );
    }
    for query in [
        // An arm of a match takes the events that it matches, also if it drops them.
        "action match { deny => false; * => * } | count()",
        // Behind the last branch, no branch is left to take the events.
        "case { action=allow; * | false } | count()",
        "case { action=allow; false } | count()",
        "action!=deny | case { action=allow | seen := 1; * } | count()",
    ] {
        assert!(warnings(query).is_empty(), "{query}");
    }
}

#[test]
fn case_and_match_without_a_catch_all_warn_that_unmatched_events_drop() {
    assert_eq!(
        advisories(
            r#"x=1 | case { a=1 | v:="a"; b=2 | v:="b" }"#,
            "CQL_CASE_NO_DEFAULT"
        )[0]
        .message,
        "case block has no catch-all (*) branch and drops events that match no clause. Add a '*' branch if unmatched events should be kept."
    );
    assert_eq!(
        advisories(
            r#"x=1 | k match { "a" => v:="1"; "b" => v:="2" }"#,
            "CQL_CASE_NO_DEFAULT"
        )[0]
        .message,
        "match block has no catch-all (*) arm and drops events that match no arm. Add a '*' arm if unmatched events should be kept."
    );
    for query in [
        r#"x=1 | case { regex("(?<user>.+)@", field=email); kind=service }"#,
        r#"x=1 | case { email=/(?<user>.+)@/; kind=service }"#,
        r#"x=1 | case { match(file="hosts.csv", field=host); kind=service }"#,
        r#"x=1 | k match { "a" => v:="1"; "*" => v:="2" }"#,
        "x=1 | case { a=1 | lower(v, as=w); b=2 }",
        "x=1 | case { a=1 | drop([v]) | w:=1; b=2 }",
    ] {
        assert_eq!(advisories(query, "CQL_CASE_NO_DEFAULT").len(), 1, "{query}");
    }
    for query in [
        r#"x=1 | case { a=1 | v:="a"; * | b=2 | v:="b" }"#,
        r#"x=1 | case { a=1 | v:=1; * | regex("(?<u>x)", field=y) }"#,
        r#"x=1 | k match { "a" => v:="1"; * => b=2 }"#,
        r#"case { kind=open | label := "direct"; * | label := "other" | match(file="nodes.csv", field=node, strict=true) }"#,
        r#"actor match { "sam" => level := 2; * => kind=open | level := 1 }"#,
        r#"x=1 | case { a=1 | v:="a"; * | v:="b" }"#,
        r#"x=1 | case { a=1 | v:="a"; * }"#,
        r#"x=1 | case { a=1 | v:="a"; true }"#,
        r#"x=1 | case { a=1 | v:=1; v:=2 }"#,
        r#"x=1 | case { a=1 | v:=1; * | regex("(?<u>x)", field=y, strict=false) }"#,
        r#"x=1 | case { a=1 | v:=1; * | case { b=2 | w:=1; * } }"#,
        r#"x=1 | k match { "a" => v:="1"; * => * }"#,
        r#"x=1 | k match { "a" => v:="1"; * => v:="2" }"#,
        "x=1 | case { a=1; b=2 }",
        "x=1 | case { case { a=1; b=2 }; c=3 }",
        r#"x=1 | case { match(file="hosts.csv", field=host, include=[]); kind=service }"#,
        r#"x=1 | k match { "a" => true; "b" => true }"#,
        "x=1 | case { a=1 | drop([v]); b=2 }",
        "x=1 | case { a=1 | select([v]); b=2 }",
        r#"x=1 | k match { "a" => drop([v]); "b" => true }"#,
    ] {
        assert!(
            advisories(query, "CQL_CASE_NO_DEFAULT").is_empty(),
            "{query}"
        );
    }
}

#[test]
fn match_arm_patterns_reject_named_capture_groups() {
    use serde_json::json;
    let code = "CQL_MATCH_ARM_CAPTURE";
    for query in [
        r#"user match { /(?<n>x)/ => k := n; * => k := "0" }"#,
        r#"user match { /(?<n>x)/ => k := "hit"; * => * }"#,
        "user match { /a(b(?<n>c))/ => *; * => * }",
        "user match { /a/ => *; /(?<n>b)/i => * }",
        "user match { /(?<n>a)/ => *; /(?<m>b)/ => * }",
        r#"createEvents(["user=x"]) | @rawstring match { /user=(?<n>\w+)/ => k := n; * => * }"#,
        "case { user match { /(?<n>a)/ => k := n; * => * }; * }",
        "user match { /a/ => host match { /(?<n>b)/ => *; * => * }; * => * }",
        "groupBy(a, function={ user match { /(?<n>a)/ => *; * => * } | count() })",
        "join({ user match { /(?<n>a)/ => *; * => * } }, field=k, max=10)",
        r#"defineTable(name="t", query={ user match { /(?<n>a)/ => *; * => * } }, include=[k]) | match(table="t", field=k)"#,
    ] {
        rejected(query, code);
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert_eq!(
            result.diagnostics.iter().filter(|d| d.code == code).count(),
            1,
            "{query}: {result:?}"
        );
    }
    let result = check(r#""user:name" match { /(?<n>x)/ => k := n; * => * }"#);
    let message = &result
        .diagnostics
        .iter()
        .find(|d| d.code == code)
        .unwrap()
        .message;
    assert!(message.contains("(?<n>...)"), "{message}");
    assert!(
        message.contains(r#"case { "user:name" = /(?<n>...)/ | ... }"#),
        "{message}"
    );

    for query in [
        "user match { /x/ => k := 1; * => * }",
        "user match { /(x)/ => k := 1; * => * }",
        "user match { /(?:x)/ => k := 1; * => * }",
        "user match { /(?i)x/ => k := 1; * => * }",
        r"user match { /\(\?<n>x\)/ => k := 1; * => * }",
        "user match { /[(?<n>]x/ => k := 1; * => * }",
        r#"user match { "(?<n>x)" => k := 1; * => * }"#,
        r#"case { user = /(?<n>x)/ | k := n; * | k := "0" }"#,
        "user = /(?<n>x)/ | k := n",
    ] {
        accepted(query);
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }

    let generate = |pattern: &str| {
        app::generate(
            serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":{},"steps":[{"op":"match","field":"user","arms":[
                {"pattern":{"kind":"regex","pattern":pattern},"plan":{"source":{},"steps":[{"op":"assign","field":"k","expression":{"kind":"literal","value":1}}]}},
                {"pattern":{"kind":"any"},"plan":{"source":{}}}
            ]}]}}}))
            .unwrap(),
            None,
        )
    };
    let named = generate("(?<n>x)");
    assert_eq!(named.outcome, Outcome::Invalid, "{named:?}");
    assert!(named.query.is_none());
    assert!(named.diagnostics.iter().any(|d| d.code == code));
    let unnamed = generate("(x)");
    assert_eq!(unnamed.outcome, Outcome::Ready, "{unnamed:?}");
    assert_eq!(
        unnamed.query.as_deref(),
        Some("user match { /(x)/ => k := 1; * => true }")
    );
}

#[test]
fn wildcard_match_guard_uses_the_subject_field() {
    for guard in [
        r#"wildcard(pattern="hello*world")"#,
        r#"wildcard("hello*world", ignoreCase=true, includeEverythingOnAsterisk=true)"#,
        r#"!wildcard(pattern="hello*world")"#,
        r#"not wildcard(pattern="(?<name>*)")"#,
    ] {
        let query = format!(
            r#"createEvents(["example"]) | user := "hello world" | user match {{ {guard} => kind := "wild"; * => * }}"#
        );
        let checked = check(&query);
        assert_eq!(checked.outcome, Outcome::Ready, "{query}: {checked:?}");
    }
    let checked =
        check(r#"createEvents(["example"]) | user match { wildcard("hello*world") => *; * => * }"#);
    assert!(
        checked
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_SYNTHETIC_FIELD_BEFORE_PARSE" && d.message.contains("user")),
        "{checked:?}"
    );
    rejected(
        r#"user match { wildcard(ignoreCase=true) => *; * => * }"#,
        "CQL_ARGUMENT_REQUIRED",
    );
    rejected(
        r#"user match { /(?<name>hello)/ => *; * => * }"#,
        "CQL_MATCH_ARM_CAPTURE",
    );
}
