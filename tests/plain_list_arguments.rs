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
        "stats(count(as=total), largest:=max(size)) | largest>0",
        "stats(total:=count(), max(size)) | total>0",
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

#[test]
fn typed_plans_keep_their_list_contract_and_generate_brackets() {
    let generate = |function: &str, values: Vec<Expression>| {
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
    };
    let fields = ["account", "region"]
        .map(|name| Expression::Field { name: name.into() })
        .to_vec();
    let bad = generate("groupBy", fields.clone());
    assert_eq!(bad.outcome, Outcome::Invalid, "{:?}", bad.diagnostics);
    assert!(
        bad.diagnostics
            .iter()
            .any(|d| d.code == "CQL_ARGUMENT_COUNT")
    );
    let good = generate("groupBy", vec![Expression::Array { items: fields }]);
    assert_eq!(good.outcome, Outcome::Ready, "{:?}", good.diagnostics);
    assert_eq!(good.query.as_deref(), Some("groupBy([account, region])"));

    let files = ["places.csv", "regions.csv"].map(|name| Expression::Literal {
        value: Scalar::Text(name.into()),
    });
    let good = generate("readFile", files.to_vec());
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

#[test]
fn every_list_item_is_checked() {
    for (plain, brackets, code) in [
        (
            "drop(accounts, region) | region=*",
            "drop([accounts, region]) | region=*",
            "CQL_DROPPED_FIELD",
        ),
        (
            "stats(total:=count(), total:=max(size))",
            "stats([total:=count(), total:=max(size)])",
            "CQL_ALIAS_COLLISION",
        ),
    ] {
        for query in [plain, brackets] {
            let result = expect(query, Outcome::NeedsFix);
            assert!(result.diagnostics.iter().any(|d| d.code == code), "{query}");
        }
    }

    let pack = Pack::new(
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
            fields: vec![json!({
                "id": "env:field:synthetic:known",
                "source_id": "env:repo:synthetic",
                "path": "known",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            })],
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
    .unwrap();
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
        ("sort(account, DESC)", "DESC", "sort(account, order=DESC)"),
        ("sort(account, true)", "true", "sort(account, reverse=true)"),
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
    expect("top(account, \"10\")", Outcome::Ready);
    let signed = expect("table(account, -10)", Outcome::NeedsFix);
    assert!(signed.diagnostics.iter().any(|d| {
        d.code == "CQL_UNNAMED_LIST_OPTION" && d.message.contains("reads -10 as a field name")
    }));
    expect(
        "top(account, 10) // cqlmatic accept CQL_UNNAMED_LIST_OPTION: The numeric field is intentional",
        Outcome::Ready,
    );
}
