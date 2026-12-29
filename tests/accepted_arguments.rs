use cqlmatic::{
    app,
    contracts::{Acceptance, Analysis, CheckRequest, Context, Outcome, Severity},
};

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

fn ready(query: &str) -> Analysis {
    let result = check(query);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{query}: {:?}",
        result.diagnostics
    );
    result
}

#[test]
fn reference_advice_keeps_close_misspellings_and_known_replacements() {
    for name in ["lead", "map", "sorte", "isnull"] {
        let result = check(&format!("value := {name}(metric)"));
        assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("Did you mean")),
            "{result:?}"
        );
    }
    for (old, advice) in [
        ("sqrt", "Write math:sqrt(metric)."),
        ("sin", "Write math:sin(metric)."),
        ("md5", "Write crypto:md5(metric)."),
        ("trim", "Write text:trim(metric)."),
        ("reversDns", "Did you mean 'reverseDns()'?"),
    ] {
        let result = check(&format!("{old}(metric)"));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(advice)),
            "{result:?}"
        );
    }
    let result = check("rename(filed=source, as=dest)");
    let errors: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].message.ends_with("Did you mean 'field'?"),
        "{errors:?}"
    );
}

#[test]
fn legacy_function_names_keep_their_semantics_and_offer_current_spellings() {
    for (query, replacement) in [
        ("result := pow(metric, exponent=2)", "math:pow"),
        ("result := mod(metric, divisor=2)", "math:mod"),
        ("rdns(address)", "reverseDns"),
        ("result := shannon_entropy(label)", "shannonEntropy"),
        ("result := to_radix_10(metric, radix=16)", "parseInt"),
    ] {
        let result = ready(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Info
                    && d.message.contains("older name")
                    && d.message.contains(replacement)),
            "{result:?}"
        );
    }
    let result = ready("rdns(address) | groupBy(hostname, limit=max)");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("writes _hostname")),
        "{result:?}"
    );
    for query in [
        "groupBy(address, limit=max) | rdns(address) | select([address, hostname])",
        "groupBy(kind, function={rdns(address) | count(hostname, distinct=true)}, limit=max)",
        "name := rdns(address) | name=*",
    ] {
        ready(query);
    }
    let result = check("groupBy(address, limit=max) | rdns(address) | _hostname=*");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD"),
        "{result:?}"
    );
    for query in [
        "rdns(address) | \"free text\"",
        "case { x=1 | rdns(address); * }",
        "rdns(address, limit=20001)",
        "rdns(address, server=\"resolver\")",
    ] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
    assert_eq!(check("result := pow(metric)").outcome, Outcome::Invalid);
    assert_eq!(check("reverseDns(address)").outcome, Outcome::Invalid);
    let request = serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "input": {
            "mode": "plan",
            "plan": {
                "source": {},
                "steps": [{
                    "op": "call",
                    "function": "pow",
                    "args": [
                        {"name": "field", "value": {"kind": "field", "name": "metric"}},
                        {"name": "exponent", "value": {"kind": "literal", "value": 2}}
                    ]
                }]
            }
        }
    }))
    .unwrap();
    let generated = app::generate(request, None);
    assert_eq!(generated.outcome, Outcome::Ready, "{generated:?}");
    assert!(generated.query.unwrap().contains("math:pow("));
}

#[test]
fn top_checks_the_limit_boundary_and_explains_sketch_precision() {
    ready("top(value, limit=1)");
    for limit in [10, 24576] {
        let result = ready(&format!("top(value, limit={limit})"));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_APPROXIMATE_TOP"
                    && d.message.contains("24,576")
                    && d.message.contains("6,144 in live searches")
                    && d.message.contains("can miss rows and overestimate counts"))
        );
    }
    for limit in [
        "0",
        "max",
        "1.5",
        "24577",
        "30000",
        "2147483647",
        "2147483648",
    ] {
        assert_eq!(
            check(&format!("top(value, limit={limit})")).outcome,
            Outcome::Invalid
        );
    }
}

#[test]
fn reverse_dns_checks_the_explicit_limit_after_aggregation() {
    ready("groupBy(address) | reverseDns(address, limit=20000)");
    let refused = check("groupBy(address) | reverseDns(address, limit=20001)");
    assert_eq!(
        refused.outcome,
        Outcome::Invalid,
        "{:?}",
        refused.diagnostics
    );
    assert!(
        refused
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_ARGUMENT_RANGE")
    );
}

#[test]
fn sliding_time_window_requires_the_timestamp_field_spelling() {
    ready("table([when], limit=max) | slidingTimeWindow(count(), span=1h, timestampField=when)");
    for arguments in [
        "timestampfield=when",
        "timestampField=when, timestampfield=other",
    ] {
        let wrong = check(&format!(
            "table([when], limit=max) | slidingTimeWindow(count(), span=1h, {arguments})"
        ));
        assert_eq!(wrong.outcome, Outcome::Invalid);
        assert!(
            wrong
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_UNKNOWN" && d.message.contains("timestampField"))
        );
    }
    let missing = check(
        "table([when], limit=max) | slidingTimeWindow(count(), span=1h, timestampField=missing)",
    );
    assert!(
        missing
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD")
    );
}

#[test]
fn collecting_or_grouping_again_can_copy_an_existing_group_key() {
    for function in [
        "collect([key, payload])",
        "{payload=* | collect([key, payload])}",
        "groupBy(key, function=count(), limit=max)",
    ] {
        ready(&format!(
            "groupBy(key, function={function}, limit=max) | key=*"
        ));
    }
    for function in [
        "[key:=count()]",
        "{key:=\"different\" | collect([key])}",
        "{payload=/(?<key>.*)/ | collect([key])}",
        "groupBy(key, function=count(as=key), limit=max)",
    ] {
        let query = format!("groupBy(key, function={function}, limit=max)");
        assert!(
            check(&query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ALIAS_COLLISION"),
            "{query}",
        );
    }
}

#[test]
fn replacing_aggregates_supply_their_own_columns() {
    for query in [
        "groupBy([src, dst], function=sum(bytes, as=b), limit=max) | sankey(source=src, target=dst, weight=sum(b)) | weight>1000 | source=* | target=*",
        "select([a,b]) | fieldstats() | distinct>100 | field=* | _count>0 | #type=*",
        "groupBy(user, limit=max) | transpose(header=user) | column=\"_count\"",
        // column and the unnamed argument name the column that holds the old field names.
        "groupBy(user, limit=max) | transpose(header=user, column=measure) | measure=\"_count\"",
        "table([a, c], limit=max) | transpose(labels)",
        "table([a, c], limit=max) | transpose(column=\"Field name\")",
        "select([a]) | drop(\"row[1]\") | transpose() | \"row[1]\"=*",
        "groupBy(ip, limit=max) | drop(magnitude) | worldMap(ip=ip) | magnitude>1",
    ] {
        ready(query);
    }
    for query in [
        "select([a,b]) | fieldstats() | a=*",
        "select([src,dst]) | sankey(source=src, target=dst) | dst=*",
        "select([a]) | transpose() | select(column) | typo=*",
    ] {
        assert!(
            check(query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD"),
            "{query}"
        );
    }
}

#[test]
fn field_statistics_can_copy_a_grouped_parser_name() {
    ready("groupBy(#type, function=fieldstats(), limit=max) | #type=*");
    for function in [
        r##"{#type:="other" | fieldstats()}"##,
        r##"[fieldstats(), count(as="#type")]"##,
    ] {
        let query = format!("groupBy(#type, function={function}, limit=max)");
        assert!(
            check(&query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ALIAS_COLLISION"),
            "{query}"
        );
    }
}

#[test]
fn field_statistics_outputs_follow_explicit_groups() {
    for query in [
        "select([station, shift, volume]) | fieldstats(groupBy=[station, shift]) | select([station, shift, field, _count, distinct])",
        "select([station, volume]) | fieldstats(groupBy=\"station\", limit=5) | station=*",
        "select([station, volume]) | fieldstats(groupBy=[]) | select([field, _count, distinct])",
        "groupBy(station, function=fieldstats(groupBy=[station]), limit=max) | station=*",
    ] {
        ready(query);
    }
    for query in [
        "select([station, volume]) | fieldstats(groupBy=[station]) | volume=*",
        "select([station, volume]) | fieldstats(groupBy=[]) | #type=*",
        "select([station, volume]) | fieldstats(groupBy=[]) | station=*",
    ] {
        assert!(
            check(query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD"),
            "{query}"
        );
    }
    for (query, code) in [
        ("fieldstats([station])", "CQL_ARGUMENT_COUNT"),
        ("fieldstats(station)", "CQL_ARGUMENT_COUNT"),
        (
            "fieldstats(groupBy=[station], as=label)",
            "CQL_ARGUMENT_UNKNOWN",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert!(result.diagnostics.iter().any(|d| d.code == code), "{query}");
    }
}

#[test]
fn leading_hash_output_names_survive_projection_and_grounding() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for query in [
        r##"#Vendor := "example" | select(#Vendor) | #Vendor="example""##,
        r##"eval("#type"="example") | #type="example""##,
        r##"key:=1 | groupBy(key, function=count(as="# of Queries"), limit=max) | "# of Queries">0"##,
        r##"a:=1 | rename([[a,#Vendor]]) | #Vendor=*"##,
    ] {
        ready(query);
        let grounded = app::check(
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
        );
        assert_eq!(
            grounded.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            grounded.diagnostics
        );
    }
    let dropped = check(r##"count(as="# of Queries") | drop("# of Queries") | "# of Queries">0"##);
    assert!(
        dropped
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD")
    );
}

#[test]
fn an_empty_output_name_is_accepted_with_a_warning() {
    for query in [
        r#"rename(old, as="")"#,
        r#"rename([old], as="")"#,
        r#"rename([[old, ""], [b, c]])"#,
        r#"count(as="")"#,
        r#"groupBy(a, function=count(as="  "))"#,
        r#""" := lower(a)"#,
        r#"eval(""=lower(a))"#,
        r#"groupBy(a) | rename(a, as="") | table(["", _count])"#,
        r#"rename(old, as="") | rename("", as=b) | b=1"#,
        r#"rename(old, as="") | rename([["", b]]) | b=1"#,
        r#"rename(old, as="") | count("")"#,
        r#"rename(old, as="") | drop([""])"#,
        r#"bitfield:extractFlags(field=flags, output=[[1, ""]])"#,
        r#"parseFixedWidth(field=line, columns=[a, ""], widths=[1, 2])"#,
        r#"parseCsv(field=line, columns=[a, " "])"#,
        r#"count(as="") | rename([""], as=total) | total>1"#,
        r#"rename(old, as="") | match(file="map.csv", field=[a, ""], strict=false)"#,
    ] {
        let result = ready(query);
        let warnings: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .collect();
        assert_eq!(warnings.len(), 1, "{query}: {:?}", result.diagnostics);
        assert_eq!(warnings[0].code, "CQL_OUTPUT_FIELD", "{query}");
        assert!(warnings[0].message.contains("blank name"), "{warnings:?}");
    }
    for (query, code) in [
        (
            r#"parseCsv(field=line, columns=[a, "", b])"#,
            "CQL_OUTPUT_FIELD",
        ),
        (r#"parseCsv(field=line, columns="")"#, "CQL_OUTPUT_FIELD"),
        // A lookup needs a name for a single key, even if the query wrote an empty one.
        (
            r#"rename(old, as="") | match(file="map.csv", field="", strict=false)"#,
            "CQL_ARGUMENT_TYPE",
        ),
        (
            r#"rename(old, as="") | match(file="map.csv", field=[""], strict=false)"#,
            "CQL_ARGUMENT_TYPE",
        ),
        (
            r#"rename(old, as="") | match(file="map.csv", field=a, column="", strict=false)"#,
            "CQL_ARGUMENT_TYPE",
        ),
        (
            r#"rename(old, as="") | matchAsArray(file="map.csv", field="", asArray="b[]", nrows=2)"#,
            "CQL_ARGUMENT_TYPE",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        let errors = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error);
        assert_eq!(
            errors.map(|d| d.code.as_str()).collect::<Vec<_>>(),
            [code],
            "{query}: {:?}",
            result.diagnostics
        );
    }
    // Nothing in these queries writes the empty name that they read, and one field is not a list.
    for query in [
        r#"count("")"#,
        r#"groupBy([a, ""])"#,
        r#"table([""])"#,
        r#"drop([""])"#,
        r#"rename("", as=b)"#,
        r#"rename([["", b]])"#,
        r#"rename([[a, b, ""]])"#,
        r#"rename(old, as="") | lower([""])"#,
        r#"rename(old, as="") | groupBy([[""]])"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_TYPE"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn a_sort_order_may_be_any_beginning_of_its_word() {
    for query in [
        "sort(a, order=des)",
        "sort(a, order=D)",
        "sort(a, order=descend)",
        "sort([a, b], order=[ASCEND, d])",
        "table(a, sortby=a, order=a)",
    ] {
        ready(query);
    }
    for query in [
        r#"sort(a, order="")"#,
        "sort(a, order=down)",
        "sort(a, order=descendingly)",
        "sort(a, order=scending)",
        "sort([a, b], order=[asc, up])",
        r#"array:sort("a[]", order=des)"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_VALUE"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn an_element_name_that_nothing_reads_may_be_empty() {
    for query in [
        r#"array:filter(array="a[]", function={false}, var="")"#,
        r#"array:filter(array="a[]", function={true}, var="", asArray="b[]")"#,
        r#"array:exists(array="a[]", var="", condition={kind=login})"#,
    ] {
        ready(query);
    }
    for name in ["a.b", "a[0]", "@a"] {
        let query = format!(r#"array:exists(array="a[]", condition={{b=1}}, var="{name}")"#);
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARRAY_BINDING")
        );
    }
}

#[test]
fn parentheses_around_a_named_argument_change_nothing() {
    for (query, plain) in [
        ("count((as=n)) | n>1", "count(as=n) | n>1"),
        ("count(((as=n))) | n>1", "count(as=n) | n>1"),
        (
            r#"bucket(span=1day, ( field="Tactic" ), function=count(), limit=50)"#,
            r#"bucket(span=1day, field="Tactic", function=count(), limit=50)"#,
        ),
        (
            "groupBy([a], (function=[count(), max(b)]), limit=max)",
            "groupBy([a], function=[count(), max(b)], limit=max)",
        ),
        ("eval((x=1), ((y=x+1))) | y=2", "eval(x=1, y=x+1) | y=2"),
    ] {
        let result = ready(query);
        assert_eq!(result.exit_code(true), 0, "{query}");
        let codes = |analysis: &Analysis| {
            let mut codes: Vec<_> = analysis
                .diagnostics
                .iter()
                .map(|d| d.code.clone())
                .collect();
            codes.sort();
            codes
        };
        assert_eq!(codes(&result), codes(&ready(plain)), "{query}");
    }
    for (query, code) in [
        ("count((as=n)", "CQL_SYNTAX"),
        ("count((as=n)))", "CQL_SYNTAX"),
        ("count((as=n), (as=m))", "CQL_DUPLICATE_ARGUMENT"),
        ("count((as==n))", "CQL_UNSUPPORTED_ARGUMENT_EXPRESSION"),
        // The name is no argument of the function, so this is a condition in parentheses.
        ("test((kind=login))", "CQL_SYNTAX"),
        ("eval((x==1))", "CQL_ARGUMENT_COUNT"),
    ] {
        let result = check(query);
        assert_ne!(result.outcome, Outcome::Ready, "{query}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn direct_function_assignment_matches_an_explicit_alias() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for (input, assigned, explicit, output, absent) in [
        (
            r#"value:="2026-01-02" | select(value)"#,
            r#"parsed := parseTimestamp("yyyy-MM-dd", field=value, timezone="UTC")"#,
            r#"parseTimestamp("yyyy-MM-dd", field=value, timezone="UTC", as=parsed)"#,
            "parsed",
            None,
        ),
        (
            r#"ip:="192.0.2.1" | select(ip)"#,
            "network := asn(ip)",
            "asn(ip, as=network)",
            "network.asn",
            Some("network"),
        ),
        (
            r#"ip:="192.0.2.1" | select(ip)"#,
            "location := ipLocation(ip)",
            "ipLocation(ip, as=location)",
            "location.country",
            Some("location"),
        ),
        (
            "value:=1",
            "rank := percentile(value)",
            "percentile(value, as=rank)",
            "rank_50",
            Some("value"),
        ),
        (
            "value:=1",
            "rank := top(value, limit=1)",
            "top(value, limit=1, as=rank)",
            "rank",
            Some("_count"),
        ),
    ] {
        let mut grounding = Vec::new();
        for call in [assigned, explicit] {
            let query = format!("{input} | {call} | select({output})");
            ready(&query);
            let mut request = CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.clone(),
                context: Context::default(),
            };
            let compared = app::check(request.clone(), Some(&pack));
            let basis = &compared.grounding.basis;
            assert!(
                basis.iter().any(|(name, source)| {
                    name.ends_with(&format!(":{output}")) && source.starts_with("query-produced")
                }),
                "{query}: {basis:?}"
            );
            request.context.require_observed = true;
            let strict = app::check(request, Some(&pack));
            grounding.push((strict.outcome, strict.grounding.basis));
            let removed = check(&format!(
                "{input} | {call} | drop({output}) | select({output})"
            ));
            assert!(
                removed
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_DROPPED_FIELD"),
                "{removed:?}"
            );
            if let Some(absent) = absent {
                let missing = check(&format!("{input} | {call} | select({absent})"));
                assert!(
                    missing
                        .diagnostics
                        .iter()
                        .any(|d| d.code == "CQL_DROPPED_FIELD"),
                    "{missing:?}"
                );
            }
        }
        assert_eq!(grounding[0], grounding[1], "{assigned}");
    }
    for query in [
        "x := count(as=other)",
        "x := now(other)",
        "x := regex(\"x\", field=value)",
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
                .any(|d| d.code == "CQL_ASSIGN_ALIAS"),
            "{query}"
        );
    }
}

#[test]
fn only_ioc_type_and_confidence_choices_ignore_case() {
    for type_ in ["DoMain", "IP_ADDRESS", "Url"] {
        for confidence in ["Unverified", "LOW", "mEDIUM", "High"] {
            ready(&format!(
                "ioc:lookup(field=value, type={type_}, confidenceThreshold={confidence}, include=[indicator])"
            ));
        }
    }
    for query in [
        "ioc:lookup(field=value, type=Wrong)",
        "ioc:lookup(field=value, type=Url, confidenceThreshold=Wrong)",
        "ioc:lookup(field=value, type=Url, include=[INDICATOR])",
        "join({#repo=example}, field=key, mode=Inner)",
        "sort(type=Number)",
    ] {
        let rejected = check(query);
        assert_eq!(
            rejected.outcome,
            Outcome::Invalid,
            "{query}: {:?}",
            rejected.diagnostics
        );
        assert!(
            rejected
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_VALUE"),
            "{query}"
        );
    }
}

#[test]
fn rename_supports_singleton_sources_and_repeated_destinations() {
    ready("source:=1 | select(source) | rename([source], as=target) | select(target)");
    ready("a:=1 | b:=2 | select([a,b]) | rename([[a,target],[b,target]]) | select(target)");
    let retired = check("select(source) | rename([source], as=target) | select(source)");
    assert!(
        retired
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD")
    );
    for query in [
        "rename([a,b], as=c)",
        "rename([], as=b)",
        "rename([a])",
        "rename([[a,b]], as=c)",
    ] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
}

#[test]
fn glob_lookup_accepts_one_key_in_scalar_or_array_form() {
    for field in ["a", "[a]"] {
        for column in ["b", "[b]"] {
            ready(&format!(
                "match(file=\"example.csv\", field={field}, column={column}, mode=glob, strict=true)"
            ));
        }
    }
    let multi =
        check("match(file=\"example.csv\", field=[a,b], column=[c,d], mode=glob, strict=true)");
    assert_eq!(multi.outcome, Outcome::Invalid);
    assert!(
        multi
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_GLOB_MATCH_KEYS")
    );
}

#[test]
fn comparisons_accept_signed_and_fractional_decimal_spelling() {
    for number in [".5", "+5", "-.5", "5.", "01", "1e2", "\"+.5\""] {
        ready(&format!("score>{number}"));
    }
    for number in [".", "-", "1_0", "1.2.3", "0x10"] {
        assert_eq!(check(&format!("score>{number}")).outcome, Outcome::Invalid);
    }
}

#[test]
fn fixed_month_quarter_and_year_spans_are_allowed_for_time_buckets() {
    for unit in [
        "mon", "month", "months", "q", "qtr", "qtrs", "quarter", "quarters", "y", "yr", "year",
        "years",
    ] {
        ready(&format!("timeChart(span=1{unit})"));
        ready(&format!("bucket(minSpan=\"2 {unit}\")"));
    }
    for span in [
        "calendar:1mon",
        "0mon",
        "-1mon",
        "1MON",
        "1mo",
        "1mon2d",
        "1mon@start",
        "0.5mon",
    ] {
        assert_ne!(
            check(&format!("timeChart(span=\"{span}\")")).outcome,
            Outcome::Ready
        );
    }
}

#[test]
fn binding_regex_literals_filters_and_names_captures() {
    ready("path=~/example/i");
    ready("select(path) | path =~ /(?<name>example)/i | select(name)");
    ready("path=~/x/ or score=1");
    for query in ["path=~!/x/", "path=~/[/"] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
}

#[test]
fn source_filters_ignore_query_written_selector_names() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    let grounded = |query: &str, require_observed| {
        app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.into(),
                context: Context {
                    require_observed,
                    ..Context::default()
                },
            },
            Some(&pack),
        )
    };
    for strict in [false, true] {
        let original = grounded("#repo=example | user=*", strict);
        let basis = &original.grounding.basis["example:*:user"];
        for query in [
            r##"#repo := "zzz" | #repo=zzz | user=*"##,
            r##"#repo=example | #type := "a" | #type=a | user=*"##,
            r##"#repo=example | eval("#type"="a") | #type!=b | user=*"##,
            r##"#repo=example | #type := "a" | in(field=#type, values=[a]) | user=*"##,
            r##"#repo=example | default(field=#type, value="a") | #type=a | user=*"##,
            r##"#repo=example | lower(user,as="#type") | #type=a | user=*"##,
            r##"#repo=example | value:=1 | rename(value,as="#type") | #type=a | user=*"##,
            r##"#repo=example | payload:="{}" | parseJson(payload,prefix="#") | #type=a | user=*"##,
            r##"defineTable({key:=1 | #type:="a" | table([key,#type], limit=max)},name="t",include=*) | #repo=example | key:=1 | match(table="t",field=key,include=[#type]) | #type=a | user=*"##,
        ] {
            let result = grounded(query, strict);
            assert!(
                !result.diagnostics.iter().any(
                    |d| d.code == "CQL_UNMAPPED_SOURCE" || d.code == "CQL_PARTIAL_SOURCE_MATCH"
                ),
                "{query}: {:?}",
                result.diagnostics,
            );
            let user = if query.starts_with("#repo :=") {
                "*:*:user"
            } else {
                "example:*:user"
            };
            assert_eq!(
                result.grounding.basis.get(user),
                Some(basis),
                "{query}: {:?}",
                result.grounding
            );
        }
        assert!(
            grounded("#repo=zzz | user=*", strict)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNMAPPED_SOURCE")
        );
    }
}

#[test]
fn computed_set_field_target_accepts_field_name_expressions() {
    let result = check(r#"setField(target=format("%s", field=a), value=1)"#);
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
}

#[test]
fn experimental_column_reduction_cannot_be_assigned() {
    let result = check(r#"x := array:reduceColumn("a[]", var=elem, function={n:=count()})"#);
    assert_eq!(result.outcome, Outcome::Unsupported);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_SCALAR_FUNCTION")
    );
}

#[test]
fn an_assigned_rename_retires_the_old_name_for_literal_comparison_advice() {
    let prior = "fieldName:=1 | new := rename(fieldName)";
    for (rhs, warns) in [("fieldName", false), ("new", true)] {
        let result = check(&format!("{prior} | user={rhs}"));
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FIELD_COMPARE_LITERAL"),
            warns,
            "{rhs}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn list_arguments_with_scalar_forms_keep_their_input_and_output_semantics() {
    for query in [
        "selfJoin(field=a, where={b=1})",
        "selfJoinFilter(field=a, where={b=1})",
        "percentile(field=x, percentiles=50) | select(_50)",
        r#"rank := percentile(field=x, percentiles="50") | select(rank_50)"#,
        r#"array:append(array="a[]", values=4)"#,
        "text:editDistanceAsArray(maxDistance=2,references=a,target=x)",
        "coalesce(expressions=a+b)",
        "parseFixedWidth(columns=a,widths=1)",
        "correlate(query=[A:{a=*},B:{a <=> A.a}], aggregation=Agg:{count()}) | select(Agg._count)",
        "parseJson([@rawstring])",
        "parseJson(field=[a,b])",
    ] {
        ready(query);
    }
    for (query, code) in [
        (
            "count() | selfJoinFilter(field=a, where={b=1})",
            "CQL_JOIN_PLACEMENT",
        ),
        ("percentile(field=x, percentiles=101)", "CQL_ARGUMENT_RANGE"),
        (
            "parseFixedWidth(columns=[a,b],widths=1)",
            "CQL_ARGUMENT_COUNT",
        ),
        (
            "parseFixedWidth(columns=a,widths=[1,2])",
            "CQL_ARGUMENT_COUNT",
        ),
        (
            r#"array:append(array="a[]", values={b=1})"#,
            "CQL_ARGUMENT_TYPE",
        ),
        (
            "select(a) | selfJoinFilter(field=a, where={b=1})",
            "CQL_DROPPED_FIELD",
        ),
        (
            r#"select("a[0]") | array:append(array="a[]", values=b)"#,
            "CQL_DROPPED_FIELD",
        ),
        ("select(a) | parseJson(field=[a,b])", "CQL_DROPPED_FIELD"),
        (
            "percentile(field=x, percentiles=50) | select(_75)",
            "CQL_DROPPED_FIELD",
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

#[test]
fn fixed_width_arity_needs_a_known_shape_on_both_sides() {
    for query in [
        "parseFixedWidth(columns=[a,b],widths=?widths)",
        "parseFixedWidth(columns=?columns,widths=[1,2])",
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
                .any(|d| d.code == "CQL_UNSUPPORTED_PARAMETER")
        );
    }
}

#[test]
fn format_accepts_bare_format_tokens_without_reading_them_as_fields() {
    for query in [
        "select(value) | format(%.2f, field=value) | select(_format)",
        "select(value) | format(format = foo%s, field=value, as=label) | select(label)",
        "format(format = %.2f /* precision */, field=value)",
        "format(%s%s,field=[a,b])",
        "format(%%,field=[])",
        "format(%n%tF,field=a)",
        "format(%.19f,field=a)",
        "formatTime(%F,field=@timestamp,as=date)",
    ] {
        ready(query);
    }
    let parsed = check("parseTimestamp(%F,field=t)");
    assert_eq!(parsed.outcome, Outcome::NeedsFix);
    assert!(
        parsed
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TIME_FORMAT_LITERAL")
    );
    for query in [
        "format(%+2.3f, field=value)",
        "format(%.2f%,field=value)",
        "format(%s%s,field=a)",
        "format(%s,field=[a,b])",
        "format(%%,field=value)",
        "format(%z,field=a)",
        "format(%t,field=a)",
        "format(%.20f,field=a)",
    ] {
        assert_ne!(check(query).outcome, Outcome::Ready);
    }
}

#[test]
fn time_windows_accept_fixed_month_quarter_and_year_spans() {
    for span in ["3mon", "1q", "1y"] {
        ready(&format!(
            "count() | slidingTimeWindow(count(), span={span})"
        ));
        ready(&format!(
            "bucket(function=window(count(), span={span}), span=1d)"
        ));
    }
    for (query, code) in [
        (
            r#"count() | slidingTimeWindow(count(), span="calendar:1mon")"#,
            "CQL_UNSUPPORTED_DURATION",
        ),
        (
            r#"bucket(function=window(count(), span="calendar:1mon"), span=1d)"#,
            "CQL_UNSUPPORTED_DURATION",
        ),
        ("window(count(), span=3mon)", "CQL_WINDOW_PLACEMENT"),
    ] {
        assert!(
            check(query).diagnostics.iter().any(|d| d.code == code),
            "{query}"
        );
    }
}

#[test]
fn filter_calls_can_supply_scalar_booleans() {
    for call in [
        r#"text:contains(string=CommandLine, substring="-enc")"#,
        r#"text:startsWith(user, substring="a")"#,
        r#"text:endsWith(user, substring="a")"#,
        "test(score>1)",
        r#"match(file="example.csv", field=user, include=[detail])"#,
        r#"array:exists("items[]", condition={test(items>1)})"#,
        r#"array:regex(array="items[]", regex="abc")"#,
        "ioc:lookup(field=domain, type=domain, strict=true)",
        r#"hashMatch(input="user", salt="example")"#,
        "sample(1)",
        "dropEvent()",
    ] {
        for query in [
            format!("if({call}, then=1, else=0)"),
            format!("if(!{call}, then=1, else=0)"),
            format!("test({call} == true)"),
            format!("eval(result={call})"),
            format!("coalesce([{call}, false])"),
            format!("if(true, then={call}, else=false)"),
            format!("if(false, then=false, else={call})"),
        ] {
            ready(&query);
        }
    }
}

#[test]
fn scalar_booleans_keep_effect_and_assignment_constraints() {
    for (query, code) in [
        (
            r#"x := text:contains(user, substring="x")"#,
            "CQL_ASSIGN_ALIAS",
        ),
        (
            r#"lower(text:contains(user, substring="x"))"#,
            "CQL_UNSUPPORTED_ARGUMENT_EXPRESSION",
        ),
        (
            r#"if(join({a=*},field=a),then=1,else=0)"#,
            "CQL_UNSUPPORTED_SCALAR_FUNCTION",
        ),
        (
            r#"if(selfJoinFilter(field=user,where={user=*}),then=1,else=0)"#,
            "CQL_UNSUPPORTED_SCALAR_FUNCTION",
        ),
        (
            r#"if(match(file="example.csv",field=user,strict=false),then=1,else=0)"#,
            "CQL_UNSUPPORTED_SCALAR_EFFECT",
        ),
        (
            r#"if(!ioc:lookup(field=domain,type=domain,strict=false),then=1,else=0)"#,
            "CQL_UNSUPPORTED_SCALAR_EFFECT",
        ),
        (
            r#"if(not match(file="example.csv",field=user,strict=false),then=1,else=0)"#,
            "CQL_UNSUPPORTED_SCALAR_EFFECT",
        ),
        (
            r#"eval(result=regex("(?<name>abc)",field=user) + 1)"#,
            "CQL_UNSUPPORTED_SCALAR_EFFECT",
        ),
        (
            r#"test(regex("abc",field=user,repeat=true) > 1)"#,
            "CQL_UNSUPPORTED_SCALAR_EFFECT",
        ),
        (
            "if(drop(user),then=1,else=0)",
            "CQL_UNSUPPORTED_SCALAR_FUNCTION",
        ),
    ] {
        let result = check(query);
        assert_ne!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn not_before_a_call_is_supported_in_expression_arguments() {
    for query in [
        "if(not in(a,values=[1]),then=1,else=0)",
        "if(NOT in(a,values=[1]),then=1,else=0)",
        "test(not in(a,values=[1]))",
        "test(not in(a,values=[1]) == true)",
        "eval(p=not in(a,values=[1]))",
        "coalesce([not in(a,values=[1]), false])",
        "if(true,then=not in(a,values=[1]),else=false)",
        "if(false,then=true,else=not in(a,values=[1]))",
        "x := 1 + if(not in(a,values=[1]),then=1,else=0)",
        "x := (not in(a,values=[1])) == true",
        "x := not in(a,values=[1]) == true",
        "x := !in(a,values=[1])",
        r#"array:exists("items[]",condition=not test(items>1))"#,
        r#"array:exists("items[]",condition=(not test(items>1)))"#,
        r#"objectArray:exists("items[]",condition=not test(items.name=="a"))"#,
    ] {
        ready(query);
    }
    let result = check("x := 1 + not in(a,values=[1])");
    assert_eq!(result.validation.status, Acceptance::Accepted, "{result:?}");
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TRUTH_OPERAND"),
        "{result:?}"
    );
}

#[test]
fn not_requires_a_call_and_cannot_start_a_direct_assignment() {
    for query in [
        "if(not a,then=1,else=0)",
        "if(not (a>1),then=1,else=0)",
        "if(not(in(a,values=[1])),then=1,else=0)",
        "if(not (in(a,values=[1])),then=1,else=0)",
        "test(not a > 1)",
        "x := not in(a,values=[1])",
        "x := (not in(a,values=[1]))",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SYNTAX" && d.message.contains('!')),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    assert_ne!(
        check(r#"array:exists("items[]",condition=!test(items>1))"#).outcome,
        Outcome::Ready
    );
}

#[test]
fn scalar_lookup_outputs_are_unverified_after_projection() {
    for (prefix, field) in [
        (
            r#"select(user) | eval(pred=match(file="example.csv",field=user,include=[detail]))"#,
            "detail",
        ),
        (
            r#"select(user) | x := if(match(file="example.csv",field=user,include=[detail]), then=1, else=0)"#,
            "detail",
        ),
        (
            r#"select(user) | eval(pred=match(file="example.csv",field=user))"#,
            "detail",
        ),
        (
            "select(domain) | eval(pred=ioc:lookup(field=domain,type=domain,strict=true))",
            "ioc.detected",
        ),
        (
            "select(domain) | eval(pred=ioc:lookup(field=domain,type=domain,strict=true))",
            "ioc[0].indicator",
        ),
        (
            r#"createEvents(["example"]) | test(match(file="example.csv",field=@rawstring,include=[detail]))"#,
            "detail",
        ),
    ] {
        let query = format!("{prefix} | select({field})");
        let checked = ready(&query);
        assert!(
            checked
                .grounding
                .basis
                .get(&format!("*:*:{field}"))
                .is_some_and(|basis| {
                    basis.contains("source or field selection unresolved; unverified")
                        && !basis.contains("query-produced")
                }),
            "{query}: {:?}",
            checked.grounding
        );
        let after_drop = check(&format!("{prefix} | drop({field}) | select({field})"));
        assert!(
            after_drop
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD"),
            "{query}: {after_drop:?}"
        );
    }
    let unrelated = check(
        r#"select(user) | eval(pred=match(file="example.csv",field=user,include=[detail])) | select(other)"#,
    );
    assert!(
        unrelated
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD"),
        "{unrelated:?}"
    );
}

#[test]
fn directly_negated_scalar_lookups_do_not_open_or_add_result_columns() {
    for (query, field) in [
        (
            r#"groupBy(user) | x := if(not match(file="example.csv", field=user), then="new", else="known") | select([usr,x])"#,
            "usr",
        ),
        (
            r#"groupBy(user) | test(!match(file="example.csv", field=user, include=[detail])) | select(detail)"#,
            "detail",
        ),
        (
            r#"groupBy(domain) | test(not ioc:lookup(field=domain,type=domain,strict=true)) | select(ioc.detected)"#,
            "ioc.detected",
        ),
    ] {
        let checked = check(query);
        assert!(
            checked
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains(field)),
            "{query}: {checked:?}"
        );
    }
    ready(
        r#"groupBy(user) | x := if(not test(match(file="example.csv", field=user)),then=1,else=0) | select(detail)"#,
    );
    for wrapper in ["test", "not test"] {
        ready(&format!(
            r#"groupBy(user) | {wrapper}(match(file="example.csv",field=user)) | select(detail)"#,
        ));
    }
}

#[test]
fn negated_scalar_lookup_grounding_matches_the_negated_filter_form() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for strict in [false, true] {
        for include in ["", ",include=[detail]"] {
            let call = format!(r#"match(file="example.csv",field=user{include})"#);
            let grounded = |filter: &str| {
                app::check(
                    CheckRequest {
                        parameters: Default::default(),
                        schema_version: 1,
                        id: None,
                        query: format!("#repo=example | {filter} | groupBy(user,limit=max)"),
                        context: Context {
                            require_observed: strict,
                            ..Context::default()
                        },
                    },
                    Some(&pack),
                )
            };
            let stage = grounded(&format!("!{call}"));
            let scalar = grounded(&format!("test(!{call})"));
            assert_eq!(
                scalar.grounding.basis, stage.grounding.basis,
                "{call}, strict={strict}"
            );
            assert_eq!(
                scalar.grounding.missing, stage.grounding.missing,
                "{call}, strict={strict}"
            );
        }
    }
}

#[test]
fn a_scalar_lookup_can_supply_a_column_read_in_its_own_step() {
    for query in [
        r#"groupBy(user) | y := if(match(file="example.csv", field=user, include=[d]), then=d, else="none")"#,
        r#"groupBy(user) | eval(p=match(file="example.csv",field=user,include=[d]), q=d)"#,
        r#"groupBy(user) | drop(d) | y := if(match(file="example.csv",field=user,include=[d]),then=d,else="none")"#,
        r#"groupBy(domain) | y := if(ioc:lookup(field=domain,type=domain,strict=true), then=ioc.detected, else=false)"#,
    ] {
        ready(query);
    }
    let query = r#"groupBy(user) | y := if(match(file="example.csv",field=user,include=[d]),then=dd,else="none")"#;
    let checked = check(query);
    assert!(
        checked
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("'dd'")),
        "{checked:?}"
    );
}

#[test]
fn scalar_lookup_keys_must_be_available_before_the_step() {
    for (query, key) in [
        (
            r#"groupBy(x) | y := if(match(file="example.csv",field=user),then=1,else=0)"#,
            "user",
        ),
        (
            r#"groupBy(x) | test(match(file="example.csv",field=user))"#,
            "user",
        ),
        (
            r#"groupBy(x) | test(match(file="example.csv",field=[x,user],include=[user]))"#,
            "user",
        ),
        (
            "groupBy(domain) | eval(p=ioc:lookup(field=[domain,ioc.detected],type=domain,strict=true))",
            "ioc.detected",
        ),
        (
            r#"groupBy(x) | eval(p=match(file="example.csv",field=x,include=[user]),q=match(file="example.csv",field=user))"#,
            "user",
        ),
        (
            r#"groupBy(x) | eval(p=match(file="example.csv",field=x,include=[user]),q=!match(file="example.csv",field=user))"#,
            "user",
        ),
    ] {
        let checked = check(query);
        assert_eq!(checked.outcome, Outcome::NeedsFix, "{query}: {checked:?}");
        assert!(
            checked
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains(&format!("'{key}'"))),
            "{query}: {checked:?}"
        );
    }
    for query in [
        r#"groupBy(x) | y := if(match(file="example.csv",field=x),then=user,else=0)"#,
        r#"groupBy(x) | test(match(file="example.csv",field=x,include=[user])) | test(match(file="example.csv",field=user))"#,
        r#"groupBy(x) | eval(user=x, p=match(file="example.csv",field=user))"#,
    ] {
        ready(query);
    }
}

#[test]
fn scalar_lookup_keys_use_the_input_map() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    let grounded = |query: &str| {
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
    for query in [
        r##"#repo=example | test(match(file="example.csv",field=unmapped_key))"##,
        r##"#repo=example | y := if(match(file="example.csv",field=[user,unmapped_key]),then=1,else=0)"##,
    ] {
        let checked = grounded(query);
        assert_eq!(
            checked.outcome,
            Outcome::NeedsContext,
            "{query}: {checked:?}"
        );
        assert!(
            checked
                .grounding
                .missing
                .iter()
                .any(|field| field == "example:*:unmapped_key"),
            "{query}: {checked:?}"
        );
    }
    let query = r##"#repo=example | groupBy(user,limit=max) | test(match(file="example.csv",field=unmapped_key))"##;
    let checked = grounded(query);
    assert!(
        checked
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("'unmapped_key'")),
        "{query}: {checked:?}"
    );

    let query = r##"#repo=example | groupBy(user,limit=max) | eval(lookup_key=user,p=match(file="example.csv",field=lookup_key,column=user,include=[detail]))"##;
    let checked = grounded(query);
    assert!(
        checked
            .grounding
            .basis
            .iter()
            .any(|(field, basis)| field.ends_with(":lookup_key") && basis == "query-produced"),
        "{query}: {checked:?}"
    );
}

#[test]
fn possible_scalar_lookup_writes_invalidate_prior_field_facts() {
    let prefix = r#"test(match(file="example.csv",field=user,include=[d]))"#;
    let result = check(&format!(r#"d=* | {prefix} | d!="" "#));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_EMPTY_STRING_NEGATION"),
        "{result:?}"
    );
    let result = check(&format!("d=one | {prefix} | d=two"));
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_FILTER_CONTRADICTION"),
        "{result:?}"
    );
}

#[test]
fn scalar_lookup_outputs_do_not_act_as_structured_element_writes() {
    for query in [
        r#"objectArray:exists("items[]", var=row, condition={test(match(file="example.csv",field=row.user,include=[row.detail]))})"#,
        r#"objectArray:exists("items[]", var=row, condition={test(ioc:lookup(field=row.domain,type=domain,strict=true,prefix=row))})"#,
    ] {
        ready(query);
    }
}

#[test]
fn scalar_match_does_not_claim_to_write_a_network_field() {
    let query =
        r#"eval(p=match(file="example.csv",field=user,include=[src_ip])) | src_ip=10.0.0.0/8"#;
    let checked = check(query);
    assert!(
        checked
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_PATTERN_AS_TEXT"),
        "{checked:?}"
    );
}

#[test]
fn negated_calls_explain_whitespace_before_the_opening_parenthesis() {
    let result = check("if(not in (a, values=[1]), then=1, else=0)");
    assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    assert!(
        result.diagnostics.iter().any(|d| d.code == "CQL_SYNTAX"
            && d.message == "A function name must be followed immediately by '('."),
        "{result:?}"
    );
}

#[test]
fn regex_conditions_match_without_writing_captures() {
    for query in [
        r#"out := if(regex("(?<initial>[A-Z])", field=label), then=1, else=2)"#,
        r#"out := if(!regex("(?<initial>[A-Z])", field=label, strict=true), then=1, else=2)"#,
        r#"out := if(not regex("(?<initial>[A-Z])(?<rest>.*)", flags=i, repeat=true), then=1, else=2)"#,
        r#"eval(out=if(regex("(?<initial>[A-Z])", field=label), then=if(regex("(?<other>a)", field=label), then=1, else=2), else=3))"#,
        r#"test(regex("(?<initial>[A-Z])", field=label))"#,
    ] {
        let result = ready(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_REGEX_CONDITION_CAPTURE"
                    && d.severity == Severity::Warning
                    && d.message.contains("strict=false")
                    && d.message.contains("its own step")),
            "{query}: {result:?}"
        );
    }
    let result = ready(r#"if(regex("abc", field=label, repeat=true), then=1, else=2)"#);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_REGEX_CONDITION_CAPTURE")
    );
    let result =
        ready(r#"case { regex("(?<initial>[A-Z])", field=label) | out := 1; * | out := 2 }"#);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_REGEX_CONDITION_CAPTURE")
    );
    let result =
        check(r#"select(label) | test(regex("(?<initial>[A-Z])", field=label)) | select(initial)"#);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD"),
        "{result:?}"
    );
    ready(
        r#"select(label) | regex("(?<initial>[A-Z])", field=label, strict=true) | select(initial)"#,
    );
}

#[test]
fn regex_conditions_with_strict_false_are_constant() {
    for query in [
        r#"if(regex("[A-Z]", field=label, strict=false), then=1, else=2)"#,
        r#"if(!regex("(?<initial>[A-Z])", field=label, strict=false), then=1, else=2)"#,
        r#"test(regex("[A-Z]", field=label, strict=false))"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_CONSTANT_TEST" && d.message.contains("every event")),
            "{query}: {result:?}"
        );
    }
}
