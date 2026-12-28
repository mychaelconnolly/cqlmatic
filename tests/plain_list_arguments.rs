use cqlmatic::{
    app,
    contracts::{
        Analysis, Argument, CheckRequest, Cloud, Context, EnvironmentId, Expression, GenerateInput,
        GenerateRequest, Outcome, Plan, Scalar, Severity, Stage,
    },
    environment::{Pack, PackData},
};
use serde_json::json;

fn check(query: &str, pack: Option<&Pack>) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context::default(),
        },
        pack,
    )
}

fn expect(query: &str, outcome: Outcome) -> Analysis {
    let result = check(query, None);
    assert_eq!(result.outcome, outcome, "{query}: {:?}", result.diagnostics);
    result
}

#[test]
fn leading_plain_values_work_like_a_bracketed_list() {
    for query in [
        "groupBy(account, region, function=max(size), limit=max)",
        "select(account, region) | region=*",
        "concat(account, \"zone\", region, as=key) | key=*",
        "output := coalesce(lower(primary_key), spare_key + 1, \"missing\")",
        "value := coalesce(primary_key, 42)",
        "kvParse(left_payload, right_payload)",
        "readFile(\"places.csv\", \"regions.csv\", include=[region]) | region=*",
        "stats(count(as=total), max(size, as=largest)) | largest>0",
        "stats(count(as=total), max(size)) | total>0",
    ] {
        expect(query, Outcome::Ready);
    }
}

#[test]
fn concat_names_literal_separators_as_fields_in_both_forms() {
    for (arguments, replacement) in [
        (
            "account, \"-\", region",
            "format(\"%s-%s\", field=[account, region])",
        ),
        (
            "account, \", \", region",
            "format(\"%s, %s\", field=[account, region])",
        ),
        (
            "account, \" / \", region",
            "format(\"%s / %s\", field=[account, region])",
        ),
        (
            "account, \"@\", region",
            "format(\"%s@%s\", field=[account, region])",
        ),
        (
            "account, \"_\", region",
            "format(\"%s_%s\", field=[account, region])",
        ),
        (
            "account, \" to \", region",
            "format(\"%s to %s\", field=[account, region])",
        ),
        (
            "account, \"%\", region",
            "format(\"%s%%%s\", field=[account, region])",
        ),
    ] {
        for query in [
            format!("joined := concat({arguments})"),
            format!("joined := concat([{arguments}])"),
        ] {
            let result = expect(&query, Outcome::NeedsFix);
            let diagnostic = result
                .diagnostics
                .iter()
                .find(|d| d.code == "CQL_CONCAT_SEPARATOR")
                .unwrap();
            assert!(
                diagnostic.message.contains("as a field name"),
                "{diagnostic:?}"
            );
            assert!(
                diagnostic
                    .message
                    .contains(&format!("joined := {replacement}")),
                "{diagnostic:?}"
            );
        }
        expect(&format!("joined := {replacement}"), Outcome::Ready);
    }
    let result = expect("concat([account, \"-\", region])", Outcome::NeedsFix);
    assert!(result.diagnostics.iter().any(|d| {
        d.message
            .contains("_concat := format(\"%s-%s\", field=[account, region])")
    }));
    let known = expect(
        r#""region label" := "west" | concat(account, "region label", region)"#,
        Outcome::Ready,
    );
    assert!(
        known
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_CONCAT_SEPARATOR")
    );
    let separator = "-".repeat(121);
    let long = expect(
        &format!("concat(account, \"{separator}\", region)"),
        Outcome::NeedsFix,
    );
    assert!(long.diagnostics.iter().any(|d| {
        d.code == "CQL_CONCAT_SEPARATOR"
            && d.message
                .contains("a form such as format(\"%s-%s\", field=[account, region])")
            && !d.message.contains(&separator)
    }));
}

fn generate_call(function: &str, values: Vec<Expression>) -> Analysis {
    app::generate(
        GenerateRequest {
            schema_version: 1,
            id: None,
            context: Context::default(),
            input: GenerateInput::Plan {
                plan: Plan {
                    steps: vec![Stage::Call {
                        function: function.into(),
                        args: values
                            .into_iter()
                            .map(|value| Argument { name: None, value })
                            .collect(),
                    }],
                    ..Plan::default()
                },
            },
        },
        None,
    )
}

#[test]
fn typed_plans_keep_their_list_contract_and_generate_brackets() {
    let fields = ["account", "region"]
        .map(|name| Expression::Field { name: name.into() })
        .to_vec();
    let bad = generate_call("groupBy", fields.clone());
    assert_eq!(bad.outcome, Outcome::Invalid, "{:?}", bad.diagnostics);
    assert!(
        bad.diagnostics
            .iter()
            .any(|d| d.code == "CQL_ARGUMENT_COUNT")
    );
    let good = generate_call("groupBy", vec![Expression::Array { items: fields }]);
    assert_eq!(good.outcome, Outcome::Ready, "{:?}", good.diagnostics);
    assert_eq!(good.query.as_deref(), Some("groupBy([account, region])"));

    let files = ["places.csv", "regions.csv"].map(|name| Expression::Literal {
        value: Scalar::Text(name.into()),
    });
    let good = generate_call("readFile", files.to_vec());
    assert_eq!(good.outcome, Outcome::Ready, "{:?}", good.diagnostics);
    assert_eq!(
        good.query.as_deref(),
        Some("readFile([\"places.csv\", \"regions.csv\"])")
    );
}

#[test]
fn scalar_arguments_and_mixed_list_forms_remain_invalid() {
    for query in [
        "groupBy(field=account, region)",
        "groupBy(account, limit=max, region)",
        "groupBy(account, [region])",
        "groupBy([account], region)",
        "groupBy(account, count())",
        "select([account], region)",
        "readFile(\"places.csv\", include=[region], \"regions.csv\")",
        "readFile([\"places.csv\"], \"regions.csv\")",
        "text:contains(message, \"needle\")",
        "format(\"%s %s\", account, region)",
        "rename(account, region)",
        "selfJoinFilter(account, region, where=[{region=west}, {region=east}])",
    ] {
        expect(query, Outcome::Invalid);
    }
    let result = expect("lower(account, region)", Outcome::Invalid);
    let diagnostic = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_ARGUMENT_COUNT")
        .unwrap();
    assert!(!diagnostic.message.contains('['), "{diagnostic:?}");
}

fn pack_with_fields(fields: &[&str]) -> Pack {
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic".into(),
        },
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources: vec![json!({
                "id": "env:repo:synthetic",
                "kind": "repo",
                "name": "synthetic",
                "inventory_status": "observed-only",
                "selectors": {"repo": "synthetic"},
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            })],
            fields: fields
                .iter()
                .map(|name| {
                    json!({
                        "id": format!("env:field:synthetic:{name}"),
                        "source_id": "env:repo:synthetic",
                        "path": name,
                        "data_type": "string",
                        "is_tag": false,
                        "evidence_kind": "observed",
                        "coverage": {"observed": true},
                        "provenance_ids": ["prov:synthetic"]
                    })
                })
                .collect(),
            provenance: vec![json!({
                "id": "prov:synthetic",
                "source_type": "mcp-observation",
                "canonical_source": "synthetic grounding",
                "retrieved_at": "2026-01-01T00:00:00Z",
                "redaction_status": "none",
                "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap()
}

#[test]
fn every_list_item_is_checked() {
    for (plain, brackets, code) in [
        (
            "drop(accounts, region) | region=*",
            "drop([accounts, region]) | region=*",
            "CQL_DROPPED_FIELD",
        ),
        (
            "stats(count(as=total), max(size, as=total))",
            "stats([total:=count(), total:=max(size)])",
            "CQL_ALIAS_COLLISION",
        ),
    ] {
        for query in [plain, brackets] {
            let result = expect(query, Outcome::NeedsFix);
            assert!(result.diagnostics.iter().any(|d| d.code == code), "{query}");
        }
    }

    let pack = pack_with_fields(&["known"]);
    for query in [
        "#repo=synthetic | output := coalesce(known, unknown)",
        "#repo=synthetic | output := coalesce([known, unknown])",
    ] {
        let result = check(query, Some(&pack));
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        let fields: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_UNMAPPED_FIELD")
            .collect();
        assert_eq!(fields.len(), 1, "{query}: {fields:?}");
        assert!(fields[0].message.contains("unknown"), "{fields:?}");
    }
}

#[test]
fn a_plain_option_used_as_a_field_warns_and_names_the_argument() {
    for (query, value, rewrite) in [
        ("top(account, 10)", "10", "top(account, limit=10)"),
        (
            r#"top(account, "10")"#,
            r#""10""#,
            r#"top(account, limit="10")"#,
        ),
        (
            r#"collect(account, "12")"#,
            r#""12""#,
            r#"collect(account, limit="12")"#,
        ),
        ("sort(account, DESC)", "DESC", "sort(account, order=DESC)"),
        ("sort(account, true)", "true", "sort(account, reverse=true)"),
        (
            r#"sort(account, "100")"#,
            r#""100""#,
            r#"sort(account, limit="100")"#,
        ),
        (
            "sort(account, region, desc)",
            "desc",
            "sort([account, region], order=desc)",
        ),
        (
            "groupBy(account, max)",
            "max",
            "groupBy(account, limit=max)",
        ),
    ] {
        let result = expect(query, Outcome::NeedsFix);
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_UNNAMED_LIST_OPTION")
            .unwrap();
        assert_eq!(diagnostic.severity, Severity::Warning);
        assert!(
            diagnostic.message.contains("as a field name"),
            "{diagnostic:?}"
        );
        assert!(diagnostic.message.contains(rewrite), "{diagnostic:?}");
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], value);
        expect(rewrite, Outcome::Ready);
    }
    expect("sort([account, desc])", Outcome::Ready);
    expect(r#"top([account, "10"])"#, Outcome::Ready);
    expect(r#"select(account, "10")"#, Outcome::Ready);
    let signed = expect("table(account, -10)", Outcome::NeedsFix);
    assert!(signed.diagnostics.iter().any(|d| {
        d.code == "CQL_UNNAMED_LIST_OPTION" && d.message.contains("reads -10 as a field name")
    }));
    expect(
        "top(account, 10) // cqlmatic accept CQL_UNNAMED_LIST_OPTION: The numeric field is intentional",
        Outcome::Ready,
    );
}

#[test]
fn option_rewrites_preserve_keys_and_move_each_unambiguous_option() {
    for (query, rewrite) in [
        ("sort(total, desc, 10)", "sort(total, order=desc, limit=10)"),
        ("sort(total, 10, asc)", "sort(total, limit=10, order=asc)"),
        (
            r#"sort(total, "10", asc, "hex")"#,
            r#"sort(total, limit="10", order=asc, type="hex")"#,
        ),
        (
            r#"table(account, region, "asc", "number", "10")"#,
            r#"table([account, region], order="asc", type="number", limit="10")"#,
        ),
        (
            "groupBy(region, function=max(size, as=max)) | sort(max, desc)",
            "sort(max, order=desc)",
        ),
        ("sort(max, desc)", "sort(max, order=desc)"),
    ] {
        let result = expect(query, Outcome::NeedsFix);
        let warnings: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_UNNAMED_LIST_OPTION")
            .collect();
        assert_eq!(warnings.len(), 1, "{query}: {warnings:?}");
        let warning = warnings[0];
        assert!(warning.message.contains(rewrite), "{query}: {warning:?}");
        assert!(
            warning.message.contains("bracketed field list"),
            "{query}: {warning:?}"
        );
        expect(rewrite, Outcome::Ready);
    }

    for query in [
        "sort(account, desc, 10, 20)",
        "sort(account, desc, asc)",
        "select(account, 10)",
    ] {
        let result = expect(query, Outcome::NeedsFix);
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_UNNAMED_LIST_OPTION")
            .unwrap();
        assert!(!warning.message.contains("write "), "{query}: {warning:?}");
    }
    for query in [
        "groupBy(account, max, limit=10)",
        "groupBy(region, function=max(size, as=max)) | table(region, max)",
        "max := 5 | table(account, max)",
        "select(account, string) | sort(account, string)",
    ] {
        expect(query, Outcome::Ready);
    }
    let pack = pack_with_fields(&["known", "max"]);
    let mapped = check("#repo=synthetic | table(known, max)", Some(&pack));
    assert_eq!(mapped.outcome, Outcome::Ready, "{:?}", mapped.diagnostics);
}

#[test]
fn sort_advice_names_the_supported_types_for_any() {
    for value in ["any", r#""any""#] {
        let query = format!("sort(account, {value})");
        let result = expect(&query, Outcome::NeedsFix);
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_UNNAMED_LIST_OPTION")
            .unwrap();
        assert!(
            warning.message.contains("hex, number, string"),
            "{warning:?}"
        );
        assert!(!warning.message.contains("type=any"), "{warning:?}");
        expect(&format!("sort(account, type={value})"), Outcome::Invalid);
        expect(&format!("sort([account, {value}])"), Outcome::Ready);
    }
}

#[test]
fn numeric_and_boolean_names_are_fields_in_explicit_lists() {
    for query in [
        "top(10)",
        "top([account, 10, -5, true])",
        "top(field=[account, (-5), 10, false])",
        "sort([account, true, 10])",
        "concat([account, -5])",
    ] {
        expect(query, Outcome::Ready);
    }
    for query in [
        "top([account, - 5])",
        "top([account, -(5)])",
        "top([account, 5+1])",
    ] {
        expect(query, Outcome::Invalid);
    }
    let pack = pack_with_fields(&["known"]);
    let result = check("#repo=synthetic | top([known, -5])", Some(&pack));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| { d.code == "CQL_UNMAPPED_FIELD" && d.message.contains("-5") }),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn quoted_list_option_advice_preserves_real_field_reads() {
    let result = expect(r#"sort(account, "ASC", 10)"#, Outcome::NeedsFix);
    assert!(
        result.diagnostics.iter().any(|d| {
            d.code == "CQL_UNNAMED_LIST_OPTION"
                && d.message
                    .contains(r#"sort(account, order="ASC", limit=10)"#)
        }),
        "{:?}",
        result.diagnostics
    );
    for query in [
        r#"select(account, asc) | sort(account, "asc")"#,
        r#"sort(account, "asc", order=desc)"#,
        r#"sort([account, "number", "hex", "string"])"#,
        r#"table([account, "asc", "number", "hex"])"#,
        r#"number := 4 | sort(account, "number")"#,
        r#"select(account, "10") | top(account, "10")"#,
        r#"sort(account, any, type=hex)"#,
    ] {
        expect(query, Outcome::Ready);
    }
    let pack = pack_with_fields(&["known", "asc", "any", "10"]);
    for query in [
        r#"#repo=synthetic | sort(known, "asc", "any")"#,
        r#"#repo=synthetic | top(known, "10")"#,
    ] {
        let mapped = check(query, Some(&pack));
        assert_eq!(
            mapped.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            mapped.diagnostics
        );
    }

    for (query, missing) in [
        (
            r#"groupBy(account) | sort(account, missing, "asc")"#,
            "missing",
        ),
        (r#"drop(asc) | sort(account, "asc") | asc=*"#, "asc"),
    ] {
        let result = expect(query, Outcome::NeedsFix);
        let drops: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_DROPPED_FIELD")
            .collect();
        assert_eq!(drops.len(), 1, "{query}: {:?}", result.diagnostics);
        assert!(drops[0].message.contains(missing), "{query}: {drops:?}");
    }
    let result = expect(r#"drop(asc) | sort(account, "asc")"#, Outcome::NeedsFix);
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_DROPPED_FIELD"),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn concat_distinguishes_boundaries_and_preserves_known_fields() {
    for (query, rewrite) in [
        (
            r#"concat(["https://", host, "/", path], as=url)"#,
            r#"url := format("https://%s/%s", field=[host, path])"#,
        ),
        (
            r#"concat(account, "CVE-", region)"#,
            r#"_concat := format("%sCVE-%s", field=[account, region])"#,
        ),
        (
            r#"concat(["user:", account])"#,
            r#"_concat := format("user:%s", field=[account])"#,
        ),
        (
            r#"concat([account, " ", region])"#,
            r#"_concat := format("%s %s", field=[account, region])"#,
        ),
    ] {
        let result = expect(query, Outcome::NeedsFix);
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_CONCAT_SEPARATOR")
            .unwrap();
        assert!(warning.message.contains(rewrite), "{query}: {warning:?}");
        expect(rewrite, Outcome::Ready);
    }
    for query in [
        r#"readFile("accounts.csv") | concat(["First Name", "Last Name"])"#,
        r#"concat([account, "443", "corp.example"])"#,
        r#" "Port:" := "443" | concat([account, "Port:"])"#,
    ] {
        expect(query, Outcome::Ready);
    }
    let pack = pack_with_fields(&["known", "Port:"]);
    let mapped = check(r#"#repo=synthetic | concat([known, "Port:"])"#, Some(&pack));
    assert_eq!(mapped.outcome, Outcome::Ready, "{:?}", mapped.diagnostics);

    let result = expect(
        r#"concat(["https://", "corp.example", path], as=url)"#,
        Outcome::NeedsFix,
    );
    let warning = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_CONCAT_SEPARATOR")
        .unwrap();
    assert!(
        warning.message.contains("a form such as format("),
        "{warning:?}"
    );
    assert!(!warning.message.contains("url :="), "{warning:?}");
}

#[test]
fn list_spellings_follow_each_functions_argument_contract() {
    for query in [
        r#"createEvents("region=east", "region=west") | kvParse() | count()"#,
        "parseJson(profile_json, metadata_json)",
        "writeJson(account, region, as=details)",
        "fingerprint := crypto:sha1(account, region)",
        "head(limit=max) | partition(count(as=events), sum(quantity, as=total), condition=test(quantity>0))",
        "sort(@timestamp, order=asc, limit=max) | slidingTimeWindow(count(as=events), sum(quantity, as=total), span=1m)",
        "timeChart(span=6h, function=window(count(as=events), max(quantity, as=peak), span=12h))",
        "selfJoin([account, region], where=[{kind=start}, {kind=end}])",
        "selfJoinFilter([account, region], where=[{kind=start}, {kind=end}])",
        "stats([total:=count(), peak:=max(quantity)]) | peak>0",
        "stats(function=[total:=count()]) | total>0",
        "stats({total:=count()}) | total>0",
    ] {
        expect(query, Outcome::Ready);
    }
    for query in [
        "selfJoin(account, region, where=[{kind=start}, {kind=end}])",
        "selfJoinFilter(account, region, where=[{kind=start}, {kind=end}])",
    ] {
        expect(query, Outcome::Invalid);
    }
}

#[test]
fn an_output_name_before_an_unnamed_aggregate_needs_brackets() {
    let brackets = ", or put brackets around the whole list";
    for (query, rewrite) in [
        ("stats(total:=count())", "stats(count(as=total))".into()),
        ("stats(total := count( ) )", "stats(count(as=total))".into()),
        (
            "stats(total:=count(), peak:=max(quantity))",
            format!("count(as=\"total\"){brackets}"),
        ),
        (
            "stats(total:=count(), max(quantity))",
            "stats(count(as=total), max(quantity))".into(),
        ),
        (
            "stats(count(as=total), peak:=max(quantity))",
            format!("max(quantity, as=\"peak\"){brackets}"),
        ),
        (
            "head(10) | partition(total:=count(), condition=test(quantity>0))",
            "partition(count(as=total), condition=test(quantity>0))".into(),
        ),
        (
            "head(10) | accumulate(total:=sum(quantity))",
            "accumulate(sum(quantity, as=total))".into(),
        ),
    ] {
        let result = expect(query, Outcome::Invalid);
        let message = &result.diagnostics[0].message;
        assert!(
            message.contains(&format!(" Write {rewrite}.")),
            "{query}: {message}"
        );
    }
}

#[test]
fn count_errors_show_a_named_rewrite_only_when_it_fits() {
    let field = || Expression::Field {
        name: "account".into(),
    };
    let sort = generate_call(
        "sort",
        vec![
            field(),
            Expression::Literal {
                value: Scalar::Text("desc".into()),
            },
        ],
    );
    let group = generate_call(
        "groupBy",
        vec![
            field(),
            Expression::Call {
                function: "count".into(),
                args: vec![],
            },
        ],
    );
    for (result, rewrite) in [
        (sort, "sort(account, order=\"desc\")"),
        (group, "groupBy(account, function=count())"),
    ] {
        assert_eq!(result.outcome, Outcome::Invalid, "{:?}", result.diagnostics);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_COUNT" && d.message.contains(rewrite)),
            "{:?}",
            result.diagnostics
        );
    }
    for query in [
        "table([account, region], 100)",
        "sort(account, -region)",
        "groupBy(account, lower(region))",
    ] {
        let result = expect(query, Outcome::Invalid);
        let error = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_ARGUMENT_COUNT")
            .unwrap();
        assert!(!error.message.contains("as one list"), "{query}: {error:?}");
    }
}

#[test]
fn lookup_subquery_writes_do_not_hide_outer_option_advice() {
    let query =
        r#"defineTable(name=lookup, query={desc := "down"}, include=[desc]) | sort(account, desc)"#;
    let result = check(query, None);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNNAMED_LIST_OPTION"
                && d.message.contains("sort(account, order=desc)")),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn accepting_unnamed_option_advice_preserves_dropped_field_findings() {
    let query = "drop(asc) | sort(account, asc) // cqlmatic accept CQL_UNNAMED_LIST_OPTION: asc intentionally names a field";
    let result = expect(query, Outcome::NeedsFix);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("asc")),
        "{:?}",
        result.diagnostics
    );
}
