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
fn top_limit_is_independent_of_sketch_precision() {
    ready("top(value, limit=1)");
    for limit in [24576, 24577, 30000, 2147483647] {
        let result = ready(&format!("top(value, limit={limit})"));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_APPROXIMATE_TOP" && d.message.contains("24,576"))
        );
    }
    for limit in ["0", "max", "1.5", "2147483648", "9999999999999999"] {
        assert_eq!(
            check(&format!("top(value, limit={limit})")).outcome,
            Outcome::Invalid
        );
    }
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
    assert_eq!(check(r#"count(as="")"#).outcome, Outcome::Invalid);
}

#[test]
fn direct_function_assignment_matches_an_explicit_alias() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for (input, assigned, explicit, output, absent) in [
        (
            r#"value:="2026-01-02" | select(value)"#,
            r#"parsed := parseTimestamp("yyyy-MM-dd", field=value)"#,
            r#"parseTimestamp("yyyy-MM-dd", field=value, as=parsed)"#,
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
        "mon", "month", "months", "q", "qtr", "quarter", "quarters", "y", "yr", "year", "years",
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
    for query in ["path=~!/x/", "path=~/x/ or score=1", "path=~/[/"] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
}

#[test]
fn source_filters_ignore_query_written_selector_names() {
    let pack = serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    let grounded = |query: &str, require_observed| {
        app::check(
            CheckRequest {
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
fn computed_set_field_target_explains_the_output_is_unknown() {
    let result = check(r#"setField(target=format("%s", field=a), value=1)"#);
    assert_eq!(result.outcome, Outcome::Unsupported);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_DYNAMIC_OUTPUT"
                && d.message.contains("unknown until execution"))
    );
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
        "parseTimestamp(%F,field=t)",
    ] {
        ready(query);
    }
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
