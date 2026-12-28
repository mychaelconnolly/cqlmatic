use cqlmatic::{app, catalog, contracts::*, environment::Pack};
use serde_json::json;
fn pack() -> Pack {
    let old: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    let mut data = old.data.clone();
    for (index, path) in ["items[]", "items[].k", "items[0].k", "items[0]", "user.k"]
        .into_iter()
        .enumerate()
    {
        let mut field = data.fields[0].clone();
        field["id"] = format!("env:field:example:array-{index}").into();
        field["path"] = path.into();
        if index == 0 {
            field["data_type"] = "array".into();
            field["is_array"] = true.into();
        }
        data.fields.push(field);
    }
    Pack::new(old.environment, "2030-01-01T00:00:00Z".into(), data).unwrap()
}
/// Ready, or needs-fix while a blocking warning is neither fixed nor accepted.
fn accepted_outcome(result: &Analysis) -> Outcome {
    if result.diagnostics.iter().any(app::is_unanswered_blocking) {
        Outcome::NeedsFix
    } else {
        Outcome::Ready
    }
}

fn check(query: &str, strict: bool) -> Analysis {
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
        Some(&pack()),
    )
}
#[test]
fn backtick_array_paths_use_the_physical_names_in_the_map() {
    let base = pack();
    let mut data = base.data;
    for (index, path) in ["custom-tags[0]", "outer.custom-tags[0]"]
        .into_iter()
        .enumerate()
    {
        let mut field = data.fields[0].clone();
        field["id"] = format!("env:field:example:special-array-{index}").into();
        field["path"] = path.into();
        field["data_type"] = "unknown".into();
        field["is_array"] = serde_json::Value::Null;
        data.fields.push(field);
    }
    let pack = Pack::new(base.environment, "2030-01-01T00:00:00Z".into(), data).unwrap();
    for (call, path, missing) in [
        (
            r#"array:contains("ARRAY",value=blue)"#,
            "`custom-tags`[]",
            "custom-tags[]",
        ),
        (r#"array:sort("ARRAY")"#, "`custom-tags`[]", "custom-tags[]"),
        (
            r#"array:regex("ARRAY",regex=blue)"#,
            "outer.`custom-tags`[]",
            "outer.custom-tags[]",
        ),
        (
            r#"objectArray:exists("ARRAY",var=x,condition={true})"#,
            "`custom-tags`[]",
            "custom-tags[]",
        ),
    ] {
        let analyze = |array, require_observed| {
            app::check(
                CheckRequest {
                    schema_version: 1,
                    id: None,
                    query: format!("#repo=example | {}", call.replace("ARRAY", array)),
                    parameters: Default::default(),
                    context: Context {
                        require_observed,
                        ..Context::default()
                    },
                },
                Some(&pack),
            )
        };
        let valid = analyze(path, true);
        assert_eq!(valid.outcome, Outcome::Ready, "{call}: {valid:?}");
        assert!(
            valid
                .grounding
                .basis
                .keys()
                .any(|key| key.ends_with(missing))
        );
        assert_eq!(analyze(path, false).outcome, Outcome::Ready, "{call}");
        let invalid = analyze(missing, false);
        assert_eq!(invalid.outcome, Outcome::Invalid, "{call}: {invalid:?}");
        assert!(
            invalid
                .diagnostics
                .iter()
                .any(|d| d.message.contains("backticks"))
        );
    }
}

#[test]
fn inline_scopes_keep_source_members_shadowing_and_temporaries_distinct() {
    for q in [
        r#"#repo=example | objectArray:exists("items[]",var=user,condition={user.k=*}) | user=*"#,
        r#"#repo=example | select(["items[0].k"]) | objectArray:eval("items[]",asArray="out[]",var=x,function={out:=x.k}) | out[0]=*"#,
        r#"#repo=example | select(["items[0]"]) | array:eval("items[]",asArray="out[]",var=x,function={temp:=1 | out:=x*x}) | out[0]=*"#,
        r#"#repo=example | array:filter("items[]",var=x,function={test(x>1)})"#,
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, accepted_outcome(&r), "{q}: {:?}", r.grounding);
    }
    for q in [
        r#"#repo=example | objectArray:exists("items[]",var=user,condition={user.unknown=*})"#,
        r#"#repo=example | objectArray:exists("items[]",var=x,condition={x.k=*}) | x.k=*"#,
        r#"#repo=example | select(["items[0]"]) | array:eval("items[]",asArray="out[]",var=x,function={temp:=1 | out:=x*x}) | temp=*"#,
        r#"#repo=example | objectArray:exists("items[]",var=x,condition={#repo=other | x.k=*})"#,
        r#"#repo=example | objectArray:eval("items[]",asArray="out[]",var=x,function={out:=x.k}) | out[0]=*"#,
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, Outcome::NeedsContext, "{q}: {:?}", r.grounding);
    }
    let r = check(
        r#"#repo=example | objectArray:exists("items[]",var=user,condition={user.k=*})"#,
        true,
    );
    assert!(r.grounding.basis.keys().any(|k| k.ends_with("items[].k")));
    assert!(!r.grounding.basis.keys().any(|k| k.ends_with(":user.k")));
}
#[test]
fn element_contracts_reject_wrong_effects_bindings_and_missing_outputs() {
    for q in [
        r#"array:eval("v[]",function={v:=v*v})"#,
        r#"array:filter("v[]",var=x,function=test(x>0))"#,
        r#"objectArray:eval("v[]",asArray="out[]",function={out:=true})"#,
        r#"!objectArray:exists("v[]",condition={v.k=*})"#,
    ] {
        let r = check(q, false);
        assert_eq!(r.outcome, accepted_outcome(&r), "{q}: {:?}", r.diagnostics);
    }
    for q in [
        r#"array:eval("v",function={v:=1})"#,
        r#"array:eval("v[]",asArray="out[]",function="out:=1")"#,
        r#"array:eval("v[]",asArray="out[]",function={other:=1})"#,
        r#"array:eval("v[]",asArray="out[]",function={out:=1 | drop([out])})"#,
        r#"array:eval("v[]",asArray="out[]",function={case {v=* | out:=1; * | other:=1}})"#,
        r#"objectArray:eval("v[]",asArray="v[]",function={v:=1})"#,
        r#"objectArray:eval("v[]",asArray="out[]",var="x.k",function={out:=1})"#,
        r#"array:filter("v[]",function={count()})"#,
        r##"array:eval("v[]",asArray="#tag[]",function={out:=1})"##,
        r#"array:filter("v[][]",function={true})"#,
        r#"array:eval("v[]",asArray="out[]",function={case {v=* | count() | out:=1; * | out:=1}})"#,
        r#"objectArray:exists("v[]",condition={createEvents(["v=1"])})"#,
    ] {
        assert_ne!(check(q, false).outcome, Outcome::Ready, "{q}");
    }
}
#[test]
fn typed_inline_queries_and_record_aliases_are_public_and_bounded() {
    let request:GenerateRequest=serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":{},"steps":[{"op":"call","function":"array:eval","args":[{"value":{"kind":"literal","value":"v[]"}},{"name":"asArray","value":{"kind":"literal","value":"out[]"}},{"name":"var","value":{"kind":"literal","value":"x"}},{"name":"function","value":{"kind":"query","plan":{"source":{},"steps":[{"op":"assign","field":"out","expression":{"kind":"binary","operator":"multiply","left":{"kind":"field","name":"x"},"right":{"kind":"field","name":"x"}}}]}}}]}]}}})).unwrap();
    let r = app::generate(request, None);
    assert_eq!(r.outcome, Outcome::Ready, "{:?}", r.diagnostics);
    assert!(r.query.unwrap().contains("function={ out := (x * x) }"));
    for name in [
        "array:eval",
        "array:filter",
        "objectArray:eval",
        "objectArray:exists",
        "array:length",
        "array:contains",
    ] {
        let function = catalog::function(name).unwrap();
        assert!(
            catalog::records()
                .iter()
                .any(|r| r.id == function.reference_id)
        );
        let rows = catalog::search(&format!("cql:function:{name}"), 100, false);
        assert!(
            rows.iter()
                .any(|r| r["id"] == function.reference_id && r["supported"] == true)
        );
    }
    assert!(catalog::function("array.eval").is_none());
    let r = check(r#"array:length("v[]") | _length=*"#, false);
    assert_eq!(r.outcome, accepted_outcome(&r));
}

#[test]
fn implicit_field_selection_cannot_be_qualified_by_a_placeholder_collision() {
    for query in [
        r#"#repo=example | wildcard("x")"#,
        r#"#repo=example | wildcard("x",field=[])"#,
        r#"#repo=example | split()"#,
        r#"#repo=example | "<original-event-fields>":=1 | wildcard("x")"#,
        r#"#repo=example | "<runtime-field-name>":=1 | name:="user" | getField(name)"#,
    ] {
        assert_eq!(check(query, true).outcome, Outcome::NeedsContext, "{query}");
        let r = check(query, false);
        assert_eq!(r.outcome, accepted_outcome(&r), "{query}");
    }
    assert_eq!(
        check(r#"#repo=example | wildcard("x",field=[user])"#, true).outcome,
        Outcome::Ready
    );
}

#[test]
fn repeated_regex_matches_do_not_produce_array_members() {
    for options in ["repeat=true", "repeat=true, strict=false"] {
        let prefix =
            format!(r#"#repo=example | select(user) | regex("(?<hit>.+)", field=user, {options})"#);
        let scalar = check(&format!("{prefix} | table([hit])"), true);
        assert_eq!(scalar.outcome, Outcome::Ready, "{scalar:?}");
        for (read, field) in [
            ("table([hit[0]])", "hit[0]"),
            ("array:length(\"hit[]\")", "hit[]"),
        ] {
            let query = format!("{prefix} | {read}");
            let strict = check(&query, true);
            assert_eq!(strict.outcome, Outcome::NeedsContext, "{query}: {strict:?}");
            assert!(strict.grounding.missing.iter().any(|s| s.contains(field)));
            assert_eq!(check(&query, false).outcome, Outcome::NeedsFix, "{query}");
        }
    }
    let result = check(
        r#"#repo=example | regex("(?<hit>.+)", field=user, repeat=true) | table([hit[0]])"#,
        false,
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNMAPPED_FIELD")
    );
}

#[test]
fn wildcard_projections_keep_only_matching_array_outputs() {
    let open = check(r#"#repo=example | select(["unknown?"])"#, true);
    assert_eq!(open.outcome, Outcome::NeedsContext);
    for projection in [r#"select(["us??"])"#, r#"table(["us??"],limit=max)"#] {
        for earlier in ["", "select(user) | "] {
            let prefix = format!(
                r#"#repo=example | {earlier}parts := splitString(user, by=",") | {projection}"#
            );
            for (read, field) in [
                ("table([user, parts[0]])", "parts[0]"),
                ("array:length(\"parts[]\")", "parts[]"),
            ] {
                let query = format!("{prefix} | {read}");
                let strict = check(&query, true);
                assert_eq!(strict.outcome, Outcome::NeedsContext, "{query}: {strict:?}");
                assert!(
                    strict.grounding.missing.iter().any(|s| s.contains(field)),
                    "{query}: {strict:?}"
                );
                assert_ne!(
                    strict.grounding.basis[&format!("example:*:{field}")],
                    "query-produced"
                );
                let result = check(&query, false);
                assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
                assert!(
                    result
                        .diagnostics
                        .iter()
                        .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("parts"))
                );
            }
        }
    }
    let prefix = r#"#repo=example | select(user) | parts := splitString(user, by=",")"#;
    for tail in [
        r#"select(["parts[?]", "parts[??]"]) | array:length("parts[]")"#,
        r#"select(["parts[?]"]) | array:length("parts[]")"#,
        r#"table(["us??", "parts[?]"],limit=max) | table([user,parts[0]])"#,
        r#"select(["us??",parts[0]]) | table([user,parts[0]])"#,
        r#"select(["us??",parts[0]]) | array:length("parts[]")"#,
    ] {
        let result = check(&format!("{prefix} | {tail}"), true);
        assert_eq!(result.outcome, Outcome::Ready, "{tail}: {result:?}");
    }
    let dropped = check(
        &format!(r#"{prefix} | select(["us??",parts[0]]) | table([parts[1]])"#),
        true,
    );
    assert!(
        dropped
            .grounding
            .missing
            .iter()
            .any(|s| s.contains("parts[1]"))
    );
    let conditional = check(
        r#"#repo=example | parts := splitString(user, by=",") | select(["us??",parts[0]]) | table([parts[0]])"#,
        false,
    );
    assert_eq!(conditional.outcome, Outcome::Ready, "{conditional:?}");
    for projection in [
        r#"select(["us??", "items[?]"])"#,
        r#"table(["us??", "items[?]"],limit=max)"#,
    ] {
        let query = format!("#repo=example | select(user) | {projection} | table([items[0]])");
        assert_eq!(check(&query, false).outcome, Outcome::NeedsFix, "{query}");
    }
}

#[test]
fn successive_wildcard_projections_intersect_even_with_observed_inputs() {
    for first in [r#"select(["us??"])"#, r#"table(["us??"], limit=max)"#] {
        for second in [
            r#"select(["us??", "items[?]"])"#,
            r#"table(["us??", "items[?]"], limit=max)"#,
        ] {
            let prefix = format!("#repo=example | {first} | {second}");
            for strict in [false, true] {
                let dropped = check(&format!("{prefix} | table([items[0]], limit=max)"), strict);
                assert!(
                    dropped
                        .diagnostics
                        .iter()
                        .any(|d| d.code == "CQL_DROPPED_FIELD" && d.message.contains("items[0]")),
                    "{prefix}: {dropped:?}"
                );
                assert_eq!(
                    dropped.grounding.basis["example:*:items[0]"],
                    "not exported by preceding query"
                );
                assert_ne!(dropped.outcome, Outcome::Ready);
                let kept = check(&format!("{prefix} | table([user], limit=max)"), strict);
                assert!(
                    kept.grounding.basis["example:*:user"].starts_with("observed"),
                    "{kept:?}"
                );
            }
        }
    }
    for stages in [
        r#"select(["us??"]) | select(["??er"]) | user=*"#,
        r#"select(["us??"]) | new_field := 1 | select(["new_?????"]) | new_field=1"#,
        r#"select(["us??"]) | select(["us??", "items[?]"]) | "items[0]" := 1 | items[0]=1"#,
        r#"select(["us??"]) | select(["us??", "items[?]"]) | test(user == "items[0]")"#,
        r#"select(["us??"]) | select(["us??", "items[?]"]) | rename(field=user, as=name) | name=*"#,
    ] {
        let result = check(&format!("#repo=example | {stages}"), false);
        assert_eq!(result.outcome, Outcome::Ready, "{stages}: {result:?}");
    }
    let q = r#"#repo=example | select(["us??"]) | select(["us??", "items[?]"]) | table([items[0],user],limit=max)"#;
    let parsed = cqlmatic::language::parser::parse(q).unwrap();
    let inputs = app::query_input_fields(&parsed, q, None);
    assert_eq!(
        inputs.iter().map(|f| f.field.as_str()).collect::<Vec<_>>(),
        ["user"]
    );
}

#[test]
fn indexed_wildcards_preserve_just_the_matching_generated_members() {
    let start = r#"#repo=example | select(user) | parts := splitString(user, by=",")"#;
    for projection in [
        r#"select(["parts[?]"])"#,
        r#"table(["parts[?]"], limit=max) | select(["parts[?]", "parts[??]"])"#,
        r#"select(["parts[?]", "parts[??]"]) | table(["?????[?]"], limit=max)"#,
    ] {
        for strict in [true, false] {
            let prefix = format!("{start} | {projection}");
            let kept = check(&format!("{prefix} | table([parts[0]], limit=max)"), strict);
            assert_eq!(kept.outcome, Outcome::Ready, "{prefix}: {kept:?}");
            assert_eq!(kept.grounding.basis["example:*:parts[0]"], "query-produced");
            let dropped = check(&format!("{prefix} | table([parts[10]], limit=max)"), strict);
            assert!(
                dropped
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_DROPPED_FIELD"),
                "{prefix}: {dropped:?}"
            );
            assert_ne!(dropped.outcome, Outcome::Ready);
        }
    }
    let both = check(
        &format!(
            r#"{start} | select(["parts[??]", parts[3]]) | select(["parts[?]", "parts[??]"]) | table([parts[3],parts[10],parts[9]],limit=max)"#
        ),
        true,
    );
    assert_eq!(both.grounding.basis["example:*:parts[3]"], "query-produced");
    assert_eq!(
        both.grounding.basis["example:*:parts[10]"],
        "query-produced"
    );
    assert_eq!(
        both.grounding.basis["example:*:parts[9]"],
        "not exported by preceding query"
    );
}

#[test]
fn wildcard_array_reads_respect_the_surviving_indices() {
    for projection in [
        "",
        r#"select(["items[?]"]) | "#,
        r#"select(["items[??]"]) | "#,
    ] {
        let q = format!(r#"#repo=example | {projection}array:length("items[]")"#);
        let result = check(&q, false);
        assert_eq!(result.outcome, Outcome::Ready, "{q}");
        assert!(
            result.grounding.basis["example:*:items[]"].starts_with("observed"),
            "{q}: {result:?}"
        );
    }
    let mixed = check(
        r#"#repo=example | select(["items[?]"]) | array:length("items[]") | table([items[0]], limit=max)"#,
        true,
    );
    assert!(
        mixed.grounding.basis["example:*:items[0]"].starts_with("observed"),
        "{mixed:?}"
    );
    let prefix = r#"#repo=example | select(user) | parts := splitString(user, by=",")"#;
    for stages in [
        r#"select(["parts[?]"])"#,
        r#"select(["parts[??]"]) | select(["parts[?]", "parts[??]"])"#,
        r#"select(["parts[?]"]) | hint := "parts[0]""#,
    ] {
        let q = format!("{prefix} | {stages} | array:length(\"parts[]\")");
        let result = check(&q, true);
        assert_eq!(result.outcome, Outcome::Ready, "{q}: {result:?}");
        assert_eq!(
            result.grounding.basis["example:*:parts[]"],
            "query-produced"
        );
    }
    let q = format!(
        r#"{prefix} | select(["parts[?]"]) | select(["parts[??]"]) | array:length("parts[]")"#
    );
    assert_eq!(check(&q, false).outcome, Outcome::NeedsFix);
}

#[test]
fn whole_array_reads_require_a_common_member_across_projections() {
    let start = r#"#repo=example | select(user) | parts := splitString(user, by=",")"#;
    for (stages, survives) in [
        (r#"select(["parts[1?]"]) | select(["parts[?2]"])"#, true),
        (r#"select(["parts[1?]"]) | drop(["parts[10]"])"#, true),
        (r#"select(["parts?1??"]) | select(["???????2]"])"#, true),
        (
            r#"table(["?????[?2]"], limit=max) | select(["p????[1?]"])"#,
            true,
        ),
        (
            r#"select(["parts[1??]"]) | select(["parts[??2]"]) | drop(["parts[102]"])"#,
            true,
        ),
        (
            r#"select(["parts[1??]"]) | select(["parts[?2?]"]) | select(["parts[??3]"])"#,
            true,
        ),
        (
            r#"select(["parts[1?]", "parts[8?]"]) | select(["parts[?2]"]) | drop(["parts[12]"])"#,
            true,
        ),
        (
            r#"select(["parts[1?]"]) | select(["parts[?2]"]) | drop(["parts[12]"])"#,
            false,
        ),
        (
            r#"select(["parts[1?]"]) | select(["parts[2?]"]) | select(["parts[?]", "parts[??]"])"#,
            false,
        ),
        (
            r#"select(["parts[1?]"]) | select(["parts[?2]"]) | select(["parts[?3]"])"#,
            false,
        ),
    ] {
        let q = format!("{start} | {stages} | array:length(\"parts[]\")");
        for strict in [false, true] {
            let result = check(&q, strict);
            assert_eq!(
                result.outcome == Outcome::Ready,
                survives,
                "{q}: {result:?}"
            );
            assert_eq!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_DROPPED_FIELD"),
                !survives,
                "{q}: {result:?}"
            );
            assert_eq!(
                result.grounding.basis["example:*:parts[]"],
                if survives {
                    "query-produced"
                } else {
                    "not exported by preceding query"
                },
                "{q}"
            );
        }
    }
    let q = r#"#repo=example | select(["items[1?]"]) | select(["items[?2]"]) | array:length("items[]")"#;
    let result = check(q, false);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(result.grounding.basis["example:*:items[]"].starts_with("observed"));
    let removed = check(
        &q.replace("array:length", r#"drop(["items[12]"]) | array:length"#),
        false,
    );
    assert_eq!(
        removed.grounding.basis["example:*:items[]"],
        "not exported by preceding query"
    );
}

#[test]
fn intersecting_projections_preserve_conditional_array_origin() {
    let q = r#"#repo=example | parts := splitString(user, by=",") | select(["parts[1?]"]) | select(["parts[?2]"]) | array:length("parts[]")"#;
    let result = check(q, true);
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert_eq!(
        result.grounding.basis["example:*:parts[]"],
        "query-supplied; not measured in selected pack"
    );
    let excluded = check(&q.replace("parts[?2]", "parts[2?]"), true);
    assert_eq!(
        excluded.grounding.basis["example:*:parts[]"],
        "not exported by preceding query"
    );
}

#[test]
fn excessive_index_glob_combinations_are_reported_as_unsupported() {
    let mut q =
        String::from(r#"#repo=example | select(user) | parts := splitString(user, by=",")"#);
    for i in 0..16 {
        let pattern = format!("{}1{}", "?".repeat(i), "?".repeat(15 - i));
        q.push_str(&format!(r#" | select(["parts[{pattern}]"])"#));
    }
    q.push_str(" | array:length(\"parts[]\")");
    let result = check(&q, true);
    assert_eq!(result.outcome, Outcome::Unsupported);
    let pipeline = cqlmatic::language::parser::parse(&q).unwrap();
    assert!(app::query_input_fields(&pipeline, &q, None).is_empty());
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_BUDGET")
    );
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD")
    );
}

#[test]
fn a_fixed_width_glob_cannot_match_the_empty_index_placeholder() {
    for first in [r#"select(["parts??"])"#, r#"table(["parts??"], limit=max)"#] {
        let q = format!(
            r#"#repo=example | select(user) | parts := splitString(user, by=",") | {first} | select(["parts[?]", "parts[??]"]) | table([parts[0]], limit=max)"#
        );
        let result = check(&q, false);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{q}: {result:?}");
        assert_eq!(
            result.grounding.basis["example:*:parts[0]"],
            "not exported by preceding query"
        );
    }
}

#[test]
fn a_whole_array_read_can_follow_an_index_or_name_glob() {
    for mask in ["?????[?]", "p????[??]", "parts[1?]", "parts[??]"] {
        let q = format!(
            r#"#repo=example | select(user) | parts := splitString(user, by=",") | select(["{mask}"]) | array:length("parts[]")"#
        );
        let result = check(&q, true);
        assert_eq!(result.outcome, Outcome::Ready, "{q}: {result:?}");
        assert_eq!(
            result.grounding.basis["example:*:parts[]"],
            "query-produced"
        );
    }
}

#[test]
fn logical_arrays_cannot_be_created_or_retained_by_literal_name_collisions() {
    for query in [
        r#"#repo=example | "spoof[]":=1 | spoof[0]=*"#,
        r#"#repo=example | "spoof[]":=1 | array:length("spoof[]",as=n)"#,
        r#"#repo=example | "items[].unknown":=1 | objectArray:exists("items[]",condition={items.unknown=*})"#,
        r#"#repo=example | select(["items[]"]) | array:length("items[]",as=n)"#,
        r#"#repo=example | select(["items[0]"]) | array:eval("items[]",asArray="out[]",var=x,function={out:=x}) | regex("x",field="out[]")"#,
    ] {
        let r = check(query, true);
        assert_eq!(
            r.outcome,
            Outcome::NeedsContext,
            "{query}: {:?}",
            r.grounding
        );
    }
    let query = r#"#repo=example | select(["items[0]"]) | array:eval("items[]",asArray="out[]",var=x,function={out:=x}) | select(["out[0]"]) | array:length("out[]",as=n)"#;
    let r = check(query, true);
    assert_eq!(r.outcome, accepted_outcome(&r), "{:?}", r.grounding);
}

#[test]
fn pseudo_fields_are_not_linted_as_enclosing_projection_columns() {
    let query = r#"#repo=example | select(["items[0].k"]) | !objectArray:exists("items[]",var=x,condition={x.k=*})"#;
    let r = check(query, true);
    assert_eq!(r.outcome, Outcome::Ready);
    assert!(
        !r.diagnostics.iter().any(|d| d.code == "CQL_DROPPED_FIELD"),
        "{:?}",
        r.diagnostics
    );
}

#[test]
fn array_context_shape_and_binding_controls_cover_raw_and_public_calls() {
    for q in [
        r#"array:filter("v[]",var=x,function=match(table="missing",field=x))"#,
        r#"array:filter("v[]",var=x,function=match())"#,
        r#"array:filter("v[]",var=x,function=neighbor(x))"#,
        r#"array:eval("v[bad][]",asArray="out[]",var=x,function={out:=x})"#,
        r#"array:eval("v[]",asArray="a..b[]",var=x,function={"a..b":=x})"#,
        r#"array:eval("v[]",asArray="out[]",var=x,function={splitString(x,by=",",as=out)})"#,
        r#"objectArray:eval("v[]",asArray="out[]",var=x,function={splitString(x.k,by=",",as=out)})"#,
        r#"objectArray:eval("items[]",asArray="out[]",var=x,function={x.k:=1 | out:=x.k})"#,
        r#"objectArray:eval("items[]",asArray="out[]",var=x,function={drop([x.k]) | out:=x.k})"#,
        r#"objectArray:eval("items[]",asArray="out[]",var=x,function={rename(x.k,as=y) | out:=y})"#,
    ] {
        assert_ne!(check(q, false).outcome, Outcome::Ready, "{q}");
    }
    for q in [
        r#"array:eval("v[]",asArray="out[]",var=x,function={splitString(x,by=",",index=0,as=out)})"#,
        r#"array:eval("v[]",asArray="out[]",var=x,function={out:=1 | splitString(x,by=",",as=out)})"#,
        r##"array:filter("#tag[]",var=x,function=test(x>0))"##,
        r##"array:filter("#tag[]",asArray="out[]",var=x,function=test(x>0))"##,
    ] {
        let r = check(q, false);
        assert_eq!(r.outcome, accepted_outcome(&r), "{q}: {:?}", r.diagnostics);
    }
    let q = r#"#repo=example | x.k:=1 | objectArray:eval("items[]",asArray="out[]",var=x,function={out:=x.k})"#;
    assert_eq!(
        check(q, true).outcome,
        Outcome::NeedsContext,
        "{:?}",
        check(q, true).grounding
    );
    let q = r#"#repo=example | user.k:=1 | array:filter("items[]",var=user,function={user.k=*})"#;
    assert_eq!(
        check(q, true).outcome,
        Outcome::Ready,
        "flat bindings do not remap unrelated physical members: {:?}",
        check(q, true).grounding
    );
    for (function, args) in [
        (
            "array:filter",
            json!([{"value":{"kind":"literal","value":"v[]"}},{"name":"function","value":{"kind":"call","function":"match","args":[{"name":"table","value":{"kind":"literal","value":"missing"}},{"name":"field","value":{"kind":"literal","value":"v"}}]}}]),
        ),
        (
            "array:eval",
            json!([{"value":{"kind":"literal","value":"v[bad][]"}},{"name":"function","value":{"kind":"query","plan":{"source":{},"steps":[{"op":"assign","field":"v[bad]","expression":{"kind":"literal","value":1}}]}}}]),
        ),
    ] {
        let req:GenerateRequest=serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":{},"steps":[{"op":"call","function":function,"args":args}]}}})).unwrap();
        assert_ne!(app::generate(req, None).outcome, Outcome::Ready);
    }
    let req: GenerateRequest = serde_json::from_value(json!({
        "schema_version": 1,
        "input": {"mode": "plan", "plan": {"source": {}, "steps": [{
            "op": "call", "function": "array:filter", "args": [
                {"value": {"kind": "literal", "value": "#tag[]"}},
                {"name": "function", "value": {"kind": "call", "function": "test", "args": [
                    {"value": {"kind": "literal", "value": true}}
                ]}}
            ]
        }]}}
    }))
    .unwrap();
    let result = app::generate(req, None);
    assert_eq!(
        result.outcome,
        accepted_outcome(&result),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn split_uses_native_prefix_default_index_and_known_projection_lineage() {
    for q in [
        r#"#repo=example | select(user) | splitString(user,by=",",as=items) | split(items) | items=* | _index=* | user=*"#,
        r#"#repo=example | select(user) | "items[0].k":=1 | split(items,strip=true) | k=* | _index=* | user=*"#,
        r#"#repo=example | select(user) | splitString(user,by=",",as=_events) | split() | _events=* | _index=*"#,
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, accepted_outcome(&r), "{q}: {:?}", r.grounding);
    }
    let q =
        r#"#repo=example | select(user) | "items[0]":=1 | split(items,strip=true) | items[0]=*"#;
    let r = check(q, true);
    assert_eq!(r.outcome, accepted_outcome(&r));
    let r = check("#repo=example | split()", true);
    assert_eq!(r.outcome, Outcome::NeedsContext);
    assert!(r.grounding.basis.keys().any(|k| k.ends_with("_events[]")));
    assert!(
        !r.grounding
            .basis
            .keys()
            .any(|k| k.contains("<array-fields>"))
    );
    for q in [
        r#"#repo=example | split(items,strip=true) | k=*"#,
        r#"#repo=example | select(user) | splitString(user,by=",",as=items) | split(items) | items[0]=*"#,
    ] {
        assert_eq!(check(q, true).outcome, Outcome::NeedsContext, "{q}");
    }
}

#[test]
fn array_paths_and_scope_resets_preserve_only_current_uncertainty() {
    for q in [
        r#"#repo=example | select(user) | splitString(user,by=",",as=items) | split(items) | select(user) | items.k:=user | items.k=*"#,
        r#"#repo=example | select(user) | splitString(user,by=",",as=items) | split(items) | stats() | items.k:=_count | items.k=*"#,
        r#"#repo=example | select(user) | splitString(user,by=",",as=items) | split(items,strip=true) | count() | default(field=k,value=1) | k=*"#,
        r#"#repo=example | user.k:=1 | array:eval("items[]",asArray="out[]",var=user,function={out:=user.k})"#,
        r#"#repo=example | select(user) | "a[0].v[0]":=1 | array:eval("a[0].v[]",asArray="out[]",var=x,function={out:=x})"#,
        r#"#repo=example | select(user) | "outer[0].items[0]":=1 | array:length("outer[0].items[]",as=n)"#,
        r#"#repo=example | select(user) | "items[0].arr[0]":=1 | objectArray:exists("items[]",var=x,condition={x.arr[0]=*})"#,
        r#"#repo=example | select(user) | "a[0].v[0].k":=1 | split("a[0].v",strip=true) | k=*"#,
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, accepted_outcome(&r), "{q}: {:?}", r.grounding);
    }
    for q in [
        r#"#repo=example | select(user) | "items[0].arr[1]":=1 | objectArray:exists("items[]",var=x,condition={x.arr[0]=*})"#,
        r#"#repo=example | select(user) | "a[1].v[0]":=1 | array:length("a[0].v[]",as=n)"#,
        r#"#repo=example | split(items,strip=true) | k=* | count()"#,
        r#"#repo=example | split(items,strip=true) | select(k) | k=*"#,
    ] {
        assert_eq!(check(q, true).outcome, Outcome::NeedsContext, "{q}");
    }
    let q =
        r#"objectArray:exists("items[]",var=x,condition={join(query={x.k:=1},field=x.k,key=x.k)})"#;
    // The join subquery is its own scope, so the element binding raises nothing inside it;
    // the join itself is misplaced in a function argument.
    let errors: Vec<_> = check(q, false)
        .diagnostics
        .into_iter()
        .filter(|d| d.severity != Severity::Warning && d.severity != Severity::Info)
        .map(|d| d.code)
        .collect();
    assert_eq!(errors, ["CQL_JOIN_PLACEMENT"]);
    let q = r#"objectArray:exists("items[]",var=x,condition={series(x.k,startmatch={x.k:=1})})"#;
    assert!(
        check(q, false)
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_PSEUDO_WRITE")
    );
}

#[test]
fn overwriting_an_array_does_not_promise_prior_member_presence() {
    let q = r#"#repo=example | "v[0]":=1 | array:filter("items[]",asArray="v[]",var=x,function={x=*}) | out:=v[0] | out=*"#;
    assert_eq!(
        check(q, true).outcome,
        Outcome::NeedsContext,
        "{:?}",
        check(q, true).grounding
    );
}

#[test]
fn joins_can_read_fields_kept_by_row_retaining_array_reducers() {
    for (reduce, keeps_rows) in [("head(1)", true), ("tail(1)", true), ("count()", false)] {
        let query = format!(
            r#"#repo=outer_repo | join({{#repo=inner_repo | array:reduceAll("items[]", function=groupBy(x, function={reduce}), var="x")}}, field=join_key, key=x, include=[source.ip])"#
        );
        let result = app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.clone(),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            result.outcome,
            if keeps_rows {
                Outcome::Ready
            } else {
                Outcome::NeedsFix
            },
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNEXPORTED_FIELD" && d.message.contains("source.ip")),
            !keeps_rows,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn an_array_write_can_recreate_explicitly_removed_physical_members() {
    let q = r#"#repo=example | drop(["out[0]"]) | array:eval("items[]",asArray="out[]",var=x,function={out:=1}) | out[0]=*"#;
    assert_eq!(
        check(q, true).outcome,
        Outcome::Ready,
        "{:?}",
        check(q, true).grounding
    );
    let q = r#"#repo=example | drop(["out[0]"]) | array:eval("items[]",asArray="out[]",var=x,function={out:=1}) | out[1]=*"#;
    assert_eq!(check(q, true).outcome, Outcome::NeedsContext);

    let q = r#"#repo=example | select(["items[0]"]) | drop(["out[0]"]) | array:eval("items[]",asArray="out[]",var=x,function={out:=x}) | out[0]=*"#;
    assert_eq!(
        check(q, true).outcome,
        Outcome::Ready,
        "{:?}",
        check(q, true).grounding
    );
}

#[test]
fn an_explicitly_removed_index_stays_absent_until_rewritten() {
    let prefix = r#"createEvents(["alpha,beta"]) | parts := splitString(@rawstring,by=",")"#;
    for strict in [false, true] {
        for removal in [r#"drop(["parts[0]"])"#, "select([parts[1]])"] {
            let query = format!("{prefix} | {removal} | parts[0]=*");
            let result = check(&query, strict);
            assert_ne!(result.outcome, Outcome::Ready, "{query}: {result:?}");
            assert_eq!(
                result.grounding.basis["*:*:parts[0]"], "not exported by preceding query",
                "{query}"
            );
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_DROPPED_FIELD"),
                "{query}: {result:?}"
            );
        }
        for tail in [
            r#"drop(["parts[1]"]) | parts[0]=*"#,
            r#"drop(["parts[0]"]) | "parts[0]" := "alpha" | parts[0]=*"#,
            r#"drop(["parts[0]"]) | parts := splitString(@rawstring,by=",") | parts[0]=*"#,
            r#"drop(["parts[0]"]) | select(["parts[?]", "parts[??]"]) | parts[1]=*"#,
        ] {
            let query = format!("{prefix} | {tail}");
            let result = check(&query, strict);
            assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        }
        let query = format!(
            r#"{prefix} | drop(["parts[0]"]) | select(["parts[?]", "parts[??]"]) | parts[0]=*"#
        );
        assert_ne!(check(&query, strict).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn either_split_string_spelling_restores_only_its_own_array_members() {
    let prefix = r#"createEvents(["alpha,beta"]) | parts := splitString(@rawstring,by=",") | drop(["parts[0]", "other[0]"])"#;
    for write in [
        r#"splitString(@rawstring, by=",", as=parts)"#,
        r#"parts := splitString(@rawstring, by=",")"#,
    ] {
        for strict in [false, true] {
            let restored = format!("{prefix} | {write} | parts[0]=*");
            let result = check(&restored, strict);
            assert_eq!(result.outcome, Outcome::Ready, "{restored}: {result:?}");
            let unrelated = format!("{prefix} | {write} | other[0]=*");
            let result = check(&unrelated, strict);
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_DROPPED_FIELD"),
                "{unrelated}: {result:?}"
            );
        }
    }
}
