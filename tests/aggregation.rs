use cqlmatic::{app, contracts::*, environment::Pack};
use serde_json::{Value, json};

fn check(query: &str, strict: bool) -> Analysis {
    let pack: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed: strict,
                ..Context::default()
            },
        },
        Some(&pack),
    )
}

fn check_without_pack(query: &str) -> Analysis {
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

#[test]
fn aggregate_fields_are_shared_by_grounding_and_projection() {
    for query in [
        "#repo=example | collect(fields=[user],multival=false) | user=*",
        "#repo=example | selectLast([user]) | user=*",
        "#repo=example | selectFromMax(user,include=[user]) | user=*",
        "#repo=example | selectFromMin(user,include=[user]) | user=*",
        "#repo=example | groupBy(user,function=[count(as=n),collect([user]),selectLast([user])],limit=max) | n=* | user=*",
        "#repo=example | groupBy(user,function=head(1),limit=max) | user=*",
        "#repo=example | stats() | _count=*",
        "#repo=example | top(user,percent=true) | _count=* | percent=*",
    ] {
        let r = check(query, true);
        assert_eq!(
            r.outcome,
            accepted_outcome(&r),
            "{query}: {:?}",
            r.grounding
        );
    }
    for query in [
        "#repo=example | collect([user]) | _collect=*",
        "#repo=example | selectFromMax(user,include=[user]) | unmeasured=*",
        "#repo=example | stats() | user=*",
        "#repo=example | fieldset() | user=*",
        "#repo=example | groupBy(user,function=[head(1),count(as=x)]) | x=*",
    ] {
        assert_eq!(check(query, true).outcome, Outcome::NeedsContext, "{query}");
    }
}

#[test]
fn argument_types_and_context_do_not_silently_widen() {
    for query in [
        "stats()",
        "collect(fields=user,limit=10)",
        "select(user)",
        "top(user,max=user,limit=5,error=5,rest=\"true\")",
        r#"adjusted:=epoch+1 | formatted:=formatTime("%F",field=adjusted,unit=milliseconds,timezone=UTC)"#,
        r#"formatTime("%F",as=formatted,unit=auto,locale=en_US)"#,
        "round(user,how=ceil,as=rounded)",
        "sort(user,limit=max,type=hex)",
        "table([user],type=hex)",
    ] {
        let r = check(query, false);
        assert_eq!(
            r.outcome,
            accepted_outcome(&r),
            "{query}: {:?}",
            r.diagnostics
        );
    }
    for query in [
        "head(0)",
        "collect(field=user)",
        "collect([user],as=names)",
        "collect([user],limit=max)",
        "selectFromMax(user)",
        "selectLast(user,other)",
        "top(user,limit=max)",
        r#"formatTime("%F")"#,
        r#"formatTime("%F",as=x,unit=hours)"#,
        "round(user+1)",
        "round(user,how=truncate)",
    ] {
        assert_ne!(check(query, false).outcome, Outcome::Ready, "{query}");
    }
    assert_eq!(check("top(user,error=2.5)", false).outcome, Outcome::Ready);
    assert_eq!(
        check("top(user,sum=user,max=user)", false).outcome,
        Outcome::Unsupported
    );
}

#[test]
fn max_row_limits_are_supported_for_ordered_row_selectors() {
    for query in [
        "head(max)",
        "tail(max)",
        "table([user], limit=max)",
        "table([user], limit=10)",
        "head(10)",
        "sort(user,limit=max)",
    ] {
        let result = check(query, false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in ["top(user,limit=max)", "collect([user],limit=max)"] {
        let result = check(query, false);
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
                .any(|d| { d.code == "CQL_ARGUMENT_TYPE" && d.severity == Severity::Error }),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn group_by_limit_is_informational_for_every_limit() {
    for (query, message) in [
        (
            "groupBy([user], function=count(), limit=max)",
            "limit=max still has group and memory ceilings",
        ),
        (
            "groupBy([user], function=count())",
            "groupBy without limit defaults to 20,000 groups",
        ),
        (
            "groupBy([user], function=count(), limit=100)",
            "groupBy(limit=100) keeps at most 100 groups, not the largest ones, and drops the rest without a warning. Use limit=max.",
        ),
    ] {
        let result = check(query, false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_GROUPBY_LIMIT")
            .unwrap_or_else(|| panic!("{query}: missing CQL_GROUPBY_LIMIT"));
        assert_eq!(diagnostic.severity, Severity::Info, "{query}");
        assert!(
            diagnostic.message.starts_with(message),
            "{query}: {}",
            diagnostic.message
        );
        assert_eq!(result.exit_code(true), 0, "{query}");
    }
}

#[test]
fn approximate_and_bounded_results_keep_their_diagnostics() {
    for (query, code) in [
        ("top(user)", "CQL_APPROXIMATE_TOP"),
        ("top(user, limit=7)", "CQL_APPROXIMATE_TOP"),
        ("collect([user])", "CQL_COLLECT_LIMIT"),
        ("selectFromMin(user,include=user)", "CQL_SELECTOR_TIES"),
        ("selectFromMax(user,include=user)", "CQL_SELECTOR_TIES"),
        ("selectLast([user])", "CQL_LAST_EVENT_ORDER"),
    ] {
        let r = check_without_pack(query);
        assert_eq!(r.outcome, Outcome::Ready, "{query}: {:?}", r.diagnostics);
        let severities: Vec<_> = r
            .diagnostics
            .iter()
            .filter(|d| d.code == code)
            .map(|d| d.severity.clone())
            .collect();
        assert_eq!(severities, [Severity::Info], "{query}");
        assert_eq!(r.exit_code(true), 0, "{query}: {:?}", r.diagnostics);
    }
    let fractional = check_without_pack("top(user,error=0.01)");
    assert_eq!(fractional.outcome, Outcome::Ready);
    assert!(
        fractional
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TOP_ERROR_CONTRACT" && d.severity == Severity::Warning),
        "{:?}",
        fractional.diagnostics
    );
    assert_eq!(fractional.exit_code(true), 1);
    assert!(
        check("groupBy(user,limit=max)", false)
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_GROUPBY_LIMIT")
    );
}

#[test]
fn aggregate_outputs_written_twice_warn_and_fail_strict_checks() {
    for (query, field) in [
        ("stats([n:=count(), n:=sum(points)])", "n"),
        ("stats([count(as=n), sum(points,as=n)])", "n"),
        ("[n:=count(), n:=sum(points)]", "n"),
        ("stats([count(), sum(points, as=_count)])", "_count"),
        ("groupBy([k], function=[k:=count()], limit=2)", "k"),
        (
            "groupBy([k], function={k:=1 | selectLast(k)}, limit=2)",
            "k",
        ),
        ("stats([selectLast(b), selectFromMax(x, include=[b])])", "b"),
        ("groupBy(_count)", "_count"),
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let collisions: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_ALIAS_COLLISION")
            .collect();
        assert_eq!(collisions.len(), 1, "{query}: {:?}", result.diagnostics);
        assert_eq!(collisions[0].severity, Severity::Warning, "{query}");
        assert!(
            collisions[0].message.contains(&format!("'{field}'")),
            "{query}: {}",
            collisions[0].message
        );
        assert_eq!(result.exit_code(true), 1, "{query}");
        assert_eq!(result.exit_code(false), 1, "{query}");
    }
    for query in [
        "stats([n:=count(), total:=sum(points)])",
        "stats([n:=count(), N:=sum(points)])",
        "stats([n:=count()]) | stats([n:=sum(n)])",
        // Two equal counts leave one value for the field.
        "stats([count(), count(as=_count)])",
        "groupBy(k, function=[collect([b, x]), collect(b)], limit=2)",
        "groupBy([k], function=[n:=count()], limit=2)",
        "groupBy([k], limit=2)",
        "groupBy([k], function=[selectLast(k), selectFromMax(x, include=[k])], limit=2)",
        "groupBy(k, function={selectLast(k)}, limit=2)",
        "groupBy(k, function=[{status=200 | selectLast(k)}, {selectFromMax(x, include=[k])}], limit=2)",
    ] {
        let result = check_without_pack(query);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ALIAS_COLLISION"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn public_calls_compose_conditions_aggregation_rates_and_presentation() {
    let lit = |value: Value| json!({"kind":"literal","value":value});
    let arg = |name: &str, value: Value| json!({"name":name,"value":value});
    let expr_call =
        |name: &str, args: Vec<Value>| json!({"kind":"call","function":name,"args":args});
    let plan = json!({"source":{},"steps":[
        {"op":"assign","field":"hit","expression":expr_call("if",vec![arg("condition",expr_call("regex",vec![arg("regex",lit(json!("fail"))),arg("field",lit(json!("status")))])),arg("then",lit(json!(1))),arg("else",lit(json!(0)))])},
        {"op":"call","function":"groupBy","args":[arg("field",json!({"kind":"array","items":[lit(json!("host"))]})),arg("limit",json!({"kind":"field","name":"max"})),arg("function",json!({"kind":"array","items":[expr_call("count",vec![arg("as",lit(json!("n")))]),expr_call("sum",vec![arg("field",lit(json!("hit"))),arg("as",lit(json!("failed")))]),expr_call("collect",vec![arg("fields",json!({"kind":"array","items":[lit(json!("user"))]}))])]}))]},
        {"op":"assign","field":"rate","expression":{"kind":"binary","operator":"divide","left":{"kind":"field","name":"failed"},"right":{"kind":"field","name":"n"}}},
        {"op":"filter","predicate":{"op":"compare","field":"rate","operator":"ge","value":0.5}},
        {"op":"sort","fields":["rate"],"order":"desc","type":"number","limit":10},
        {"op":"select","fields":["host","n","failed","rate","user"]}
    ]});
    let request: GenerateRequest =
        serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":plan}}))
            .unwrap();
    let r = app::generate(request, None);
    assert_eq!(r.outcome, Outcome::Ready, "{:?}", r.diagnostics);
    let q = r.query.unwrap();
    assert!(q.contains("collect(fields="));
    assert!(q.contains("sum(field="));
    assert!(!q.contains("top("));
}

#[test]
fn nested_calls_keep_accuracy_requirements_and_ordering_expires() {
    for q in ["count(distinct=true)", "stats(count(distinct=true))"] {
        assert_eq!(check(q, false).outcome, Outcome::Invalid, "{q}");
    }
    for (q, code, outcome) in [
        (
            "stats(count(user,distinct=true))",
            "CQL_APPROXIMATE_DISTINCT",
            Outcome::Ready,
        ),
        ("stats(groupBy(user))", "CQL_GROUPBY_LIMIT", Outcome::Ready),
        (
            "stats(groupBy([],function=count()))",
            "CQL_EMPTY_GROUP_KEYS",
            Outcome::NeedsFix,
        ),
    ] {
        let r = check(q, false);
        assert_eq!(r.outcome, outcome);
        assert!(r.diagnostics.iter().any(|d| d.code == code), "{q}");
    }
    for aggregate in [
        "collect([user],multival=false)",
        "groupBy(user)",
        "stats([collect([user],multival=false)])",
    ] {
        let q = format!("sort(user,type=string,limit=max) | {aggregate} | neighbor(user)");
        let r = check(&q, false);
        assert_eq!(r.outcome, Outcome::Ready, "{q}");
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_NEIGHBOR_UNORDERED")
        );
        let q = format!(
            "sort(user,type=string,limit=max) | {aggregate} | sort(user,type=string,limit=max) | neighbor(user)"
        );
        assert_eq!(check(&q, false).outcome, Outcome::Ready, "{q}");
    }
    for q in [
        r#"formatTime("%F",as=t,field=1.5,unit=seconds)"#,
        r#"t:=formatTime("%F",field=-1.5,unit=milliseconds)"#,
    ] {
        let r = check(q, false);
        assert_eq!(r.outcome, Outcome::Invalid);
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_TIME_INTEGER_INPUT")
        );
    }
    let r = check(
        r#"t:=formatTime("%F",field=epoch,unit=milliseconds)"#,
        false,
    );
    assert_eq!(r.outcome, accepted_outcome(&r));
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.code == "CQL_TIME_INTEGER_INPUT")
    );
    for (function, args, expected, code) in [
        (
            "count",
            json!([{"name":"distinct","value":{"kind":"literal","value":true}}]),
            Outcome::Invalid,
            "CQL_ARGUMENT_REQUIRED",
        ),
        (
            "stats",
            json!([{"value":{"kind":"call","function":"count","args":[{"name":"field","value":{"kind":"literal","value":"user"}},{"name":"distinct","value":{"kind":"literal","value":true}}]}}]),
            Outcome::Ready,
            "CQL_APPROXIMATE_DISTINCT",
        ),
        (
            "formatTime",
            json!([{"value":{"kind":"literal","value":"%F"}},{"name":"as","value":{"kind":"literal","value":"t"}},{"name":"field","value":{"kind":"literal","value":1.5}},{"name":"unit","value":{"kind":"literal","value":"seconds"}}]),
            Outcome::Invalid,
            "CQL_TIME_INTEGER_INPUT",
        ),
    ] {
        let req:GenerateRequest=serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":{},"steps":[{"op":"call","function":function,"args":args}]}}})).unwrap();
        let r = app::generate(req, None);
        assert_eq!(r.outcome, expected);
        assert!(r.diagnostics.iter().any(|d| d.code == code));
    }
}

#[test]
fn neighbor_inside_an_aggregate_needs_a_preceding_aggregate() {
    for query in [
        "#repo=alpha | groupBy([aid], function=neighbor(FileName, prefix=prev)) | count()",
        "#repo=alpha | stats(function=neighbor(FileName))",
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_NEIGHBOR_ORDER" && d.severity == Severity::Error),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "#repo=alpha | head(10) | groupBy([aid], function=neighbor(FileName))",
        "#repo=alpha | groupBy([aid], function=session(maxpause=15m))",
        "#repo=alpha | groupBy([aid], function=series(FileName, maxpause=5m))",
    ] {
        let result = check_without_pack(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn neighbor_after_an_unordered_aggregate_warns_once_in_every_spelling() {
    for query in [
        "groupBy(k) | neighbor(_count)",
        "groupBy(k) | groupBy(k, function=neighbor(_count))",
        "groupBy(k) | groupBy(k, function={neighbor(_count)})",
    ] {
        let result = check_without_pack(query);
        assert_eq!(
            result
                .diagnostics
                .iter()
                .filter(|d| d.code == "CQL_NEIGHBOR_UNORDERED")
                .count(),
            1,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn create_events_satisfies_sequence_neighbor_and_reverse_dns_input_requirements() {
    for (query, forbidden_code) in [
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | neighbor(v)"#,
            "CQL_NEIGHBOR_ORDER",
        ),
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | groupBy([k], function=neighbor(v))"#,
            "CQL_NEIGHBOR_ORDER",
        ),
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | groupBy([k], function={neighbor(v)})"#,
            "CQL_NEIGHBOR_ORDER",
        ),
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | groupBy([k], function={v > 0 | neighbor(v)})"#,
            "CQL_NEIGHBOR_ORDER",
        ),
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | accumulate(sum(v))"#,
            "CQL_SEQUENCE_PLACEMENT",
        ),
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | partition(condition={k=b}, function=count())"#,
            "CQL_SEQUENCE_PLACEMENT",
        ),
        (
            r#"createEvents(["ip=127.0.0.1"]) | kvParse() | reverseDns(ip)"#,
            "CQL_REVERSE_DNS_PLACEMENT",
        ),
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().all(|d| d.code != forbidden_code),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        r#"readFile("hosts.csv") | neighbor(k)"#,
        r#"readFile("hosts.csv") | k=a | accumulate(count())"#,
        r#"readFile("hosts.csv") | slidingWindow(count(), events=2)"#,
        r#"readFile("hosts.csv") | partition(condition={k=b}, function=count())"#,
        r#"readFile("hosts.csv") | reverseDns(ip)"#,
        r#"defineTable(query={x=1 | groupBy(ip)}, name="t", include=[ip]) | readFile("t") | reverseDns(ip)"#,
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.severity == Severity::Info),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let nested_join =
        check_without_pack(r#"createEvents(["k=a"]) | join({neighbor(k)}, field=k, max=1)"#);
    assert_eq!(nested_join.outcome, Outcome::Invalid, "{nested_join:?}");
    assert!(
        nested_join
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_NEIGHBOR_ORDER")
    );
}

#[test]
fn reverse_dns_follows_an_aggregate_in_the_same_query() {
    let codes = |query: &str| -> Vec<String> {
        check_without_pack(query)
            .diagnostics
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.code)
            .collect()
    };
    for query in [
        "x=1 | groupBy(ip) | reverseDns(ip)",
        r#"defineTable(query={x=1 | groupBy(ip) | reverseDns(ip)}, name="t", include=[ip, _hostname]) | match(table="t", field=ip)"#,
        "x=1 | join({x=2 | groupBy(ip) | reverseDns(ip)}, field=ip, include=[_hostname])",
    ] {
        assert_eq!(codes(query), Vec::<String>::new(), "{query}");
    }
    for query in [
        "x=1 | reverseDns(ip)",
        r#"defineTable(query={x=1 | reverseDns(ip)}, name="t", include=[ip]) | groupBy(ip) | match(table="t", field=ip)"#,
        "x=1 | groupBy(ip) | join({x=2 | reverseDns(ip)}, field=ip)",
        "x=1 | groupBy(ip) | case { ip=1 | reverseDns(ip); * }",
        "x=1 | groupBy(ip, function={count() | reverseDns(ip)})",
    ] {
        assert_eq!(codes(query), ["CQL_REVERSE_DNS_PLACEMENT"], "{query}");
    }
}

#[test]
fn filters_inside_an_aggregate_function_after_create_events_are_not_called_unparsed() {
    for query in [
        r#"createEvents(["a=1"]) | regex("a=(?<a>\\d+)") | groupBy([a], function={ a = 1 | count() })"#,
        r#"createEvents(["a=1 b=2"]) | count() | groupBy([_count], function={ _count > 0 | count(as=n) })"#,
        r#"createEvents(["a,b"]) | parseCsv(columns=[x, y]) | groupBy([x], function={ y = "b" | count() })"#,
        r#"createEvents(["a=1"]) | groupBy([@rawstring], function={ b := 1 | b = 1 | count() })"#,
        r#"createEvents(["a=1"]) | groupBy([@rawstring], function={ regex("a=(?<a>\\d+)") | a = 1 | count() })"#,
    ] {
        let result = check_without_pack(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_SYNTHETIC_FIELD_BEFORE_PARSE"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn a_filter_inside_an_aggregate_function_reports_a_field_create_events_rows_lack() {
    let query = r#"createEvents(["a=1"]) | groupBy([@rawstring], function=[count(), { a = 1 | count(as=long) }])"#;
    let result = check_without_pack(query);
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    let reported: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_SYNTHETIC_FIELD_BEFORE_PARSE")
        .collect();
    assert_eq!(reported.len(), 1, "{:?}", result.diagnostics);
    assert!(reported[0].message.contains("'a'"), "{:?}", reported[0]);
}

#[test]
fn order_advisories_name_create_events_only_when_no_aggregate_precedes() {
    for (query, code, subject) in [
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | neighbor(v)"#,
            "CQL_NEIGHBOR_UNORDERED",
            "createEvents output",
        ),
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | groupBy([k], function=neighbor(v))"#,
            "CQL_NEIGHBOR_UNORDERED",
            "createEvents output",
        ),
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | accumulate(sum(v))"#,
            "CQL_SEQUENCE_ORDER",
            "createEvents output",
        ),
        (
            r#"createEvents(["k=a v=1", "k=a v=2"]) | kvParse() | groupBy(k) | neighbor(_count)"#,
            "CQL_NEIGHBOR_UNORDERED",
            "The preceding aggregate",
        ),
        (
            "groupBy(k) | neighbor(_count)",
            "CQL_NEIGHBOR_UNORDERED",
            "The preceding aggregate",
        ),
        (
            "groupBy(k) | accumulate(sum(_count))",
            "CQL_SEQUENCE_ORDER",
            "The preceding aggregate",
        ),
    ] {
        let result = check_without_pack(query);
        let messages: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == code)
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(messages.len(), 1, "{query}: {:?}", result.diagnostics);
        assert!(
            messages[0].starts_with(&format!("{subject} has no ")),
            "{query}: {}",
            messages[0]
        );
    }
}

#[test]
fn timestamp_literal_checks_keep_decimal_precision_and_signed_long_bounds() {
    for literal in [
        "1700000000000.00001",
        "1e-400",
        "9223372036854775808",
        "-9223372036854775809",
        "1e999",
        "-1e-999",
    ] {
        let query = format!("formatTime(\"%F\",as=t,field={literal},unit=milliseconds)");
        let r = check(&query, false);
        assert_eq!(r.outcome, Outcome::Invalid, "{query}");
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_TIME_INTEGER_INPUT")
        );
    }
    for literal in [
        "9223372036854775807",
        "-9223372036854775808",
        "+1",
        "1e3",
        "1000e-3",
        "1.0000",
        "0.0",
        "0e-400",
    ] {
        let query = format!("t:=formatTime(\"%F\",field={literal},unit=seconds)");
        assert_eq!(
            check(&query, false).outcome,
            Outcome::Ready,
            "{query}: {:?}",
            check(&query, false).diagnostics
        );
    }
}
