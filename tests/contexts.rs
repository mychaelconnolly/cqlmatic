use cqlmatic::{
    app, catalog,
    contracts::*,
    environment::{self, Pack},
    language::parser,
};

fn historical() -> Pack {
    serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap()
}
fn check(query: &str, strict: bool) -> Analysis {
    let pack = historical();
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

#[test]
fn historical_pack_admission_preserves_original_identity_and_digest() {
    let old = historical();
    old.validate().unwrap();
    assert_eq!(old.profile_id, "cqlmatic-ngsiem-core-v1");
    assert_eq!(
        old.content_digest,
        "d7b36c2be21df5082a9a49dfbdabf3bcb87de5b0f59acf6aaa18cadd22fb114d"
    );
    assert_eq!(old.digest().unwrap(), old.content_digest);
    let mut current = Pack::new(
        old.environment.clone(),
        "2030-01-01T00:00:00Z".into(),
        old.data.clone(),
    )
    .unwrap();
    let merged = environment::merge(&old, &current).unwrap();
    assert_ne!(merged.content_digest, old.content_digest);
    assert_eq!(merged.data.provenance[0], old.data.provenance[0]);
    let parent = merged
        .data
        .provenance
        .iter()
        .find(|p| p["source_hash"] == old.content_digest)
        .unwrap();
    assert_eq!(parent["source_type"], "manual-curation");
    assert_eq!(parent["coverage_status"], "declared-only");
    let metadata: serde_json::Value =
        serde_json::from_str(parent["notes"].as_str().unwrap()).unwrap();
    assert_eq!(metadata["profile_id"], old.profile_id);
    assert_eq!(metadata["knowledge_revision"], old.knowledge_revision);
    assert_eq!(
        merged.data.provenance[0]["retrieved_at"],
        "2026-10-01T00:00:00Z"
    );
    let mut previous = current.clone();
    previous.profile_id = "cqlmatic-ngsiem-core-v2".into();
    previous.knowledge_revision = old.knowledge_revision.clone();
    previous.content_digest = previous.digest().unwrap();
    previous.validate().unwrap();
    assert_eq!(previous.digest().unwrap(), previous.content_digest);
    assert_eq!(current.profile_id, "cqlmatic-ngsiem-core-v3");
    current.knowledge_revision = "undeclared".into();
    current.content_digest = current.digest().unwrap();
    assert_eq!(current.validate().unwrap_err().code, "PACK_PROFILE");
    assert_eq!(old.digest().unwrap(), old.content_digest);
}

#[test]
fn bundled_reference_digest_and_legacy_pins_are_separate_identities() {
    let inputs: &[(&str, &[u8])] = &[
        (
            "data/knowledge.json",
            include_bytes!("../data/knowledge.json"),
        ),
        (
            "data/function-parameters.json",
            include_bytes!("../data/function-parameters.json"),
        ),
        (
            "data/function-scope.json",
            include_bytes!("../data/function-scope.json"),
        ),
        (
            "docs/ANALYST-WORKFLOW.md",
            include_bytes!("../docs/ANALYST-WORKFLOW.md"),
        ),
        (
            "data/corpus/standards/cps.jsonl",
            include_bytes!("../data/corpus/standards/cps.jsonl"),
        ),
        (
            "data/corpus/standards/ecs.jsonl",
            include_bytes!("../data/corpus/standards/ecs.jsonl"),
        ),
        (
            "data/corpus/provenance/standards.jsonl",
            include_bytes!("../data/corpus/provenance/standards.jsonl"),
        ),
    ];
    let manifest = inputs
        .iter()
        .map(|(path, bytes)| format!("{}  {path}\n", cqlmatic::sha256_hex(bytes)))
        .collect::<String>();
    let revision = cqlmatic::sha256_hex(manifest.as_bytes());
    assert_eq!(environment::KNOWLEDGE_REVISION, revision);
    let provenance: serde_json::Value =
        serde_json::from_str(include_str!("../data/provenance.json")).unwrap();
    assert_eq!(provenance["knowledge_revision"], revision);
    assert_eq!(
        provenance["knowledge_revision_inputs"],
        serde_json::json!(inputs.iter().map(|(path, _)| path).collect::<Vec<_>>())
    );
    let old = historical();
    assert_eq!(
        provenance["knowledge_ancestry"]["revision"],
        old.knowledge_revision
    );
    for profile in ["cqlmatic-ngsiem-core-v1", "cqlmatic-ngsiem-core-v2"] {
        let mut relabeled = old.clone();
        relabeled.profile_id = profile.into();
        relabeled.knowledge_revision = revision.clone();
        relabeled.content_digest = relabeled.digest().unwrap();
        assert_eq!(relabeled.validate().unwrap_err().code, "PACK_PROFILE");
    }
}

#[test]
fn composite_aggregate_assignments_replace_outputs_and_partition_keeps_retaining_children() {
    for query in [
        "stats({count(as=n)|total:=count()})|select(n)",
        "stats({count(as=n)|count(as=total)})|select(n)",
        "stats({count(as=n)|renamed:=rename(n)})|select(n)",
    ] {
        let result = check(query, true);
        assert_eq!(result.outcome, Outcome::NeedsContext, "{query}: {result:?}");
        assert_ne!(
            result.grounding.basis.get("*:*:n").map(String::as_str),
            Some("query-produced")
        );
    }
    for query in [
        "stats({count(as=n)|total:=count()})|select(total)",
        "stats({count(as=n)|renamed:=rename(n)})|select(renamed)",
        "count(as=x)|partition(accumulate(count()),condition=test(x==1))|select(x)",
    ] {
        let result = check(query, true);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
    let reduced = check(
        "count(as=x)|partition(count(),condition=test(x==1))|select(x)",
        true,
    );
    assert_eq!(reduced.outcome, Outcome::NeedsContext, "{reduced:?}");
}

#[test]
fn composite_dynamic_writes_and_retained_removals_cannot_restore_observations() {
    for query in [
        "#repo=example|stats({head(1)|drop(user)})|select(user)",
        "#repo=example|stats({head(1)|renamed:=rename(user)})|select(user)",
        "stats({count(as=n)|parseJson(field=n)})|select(n)",
    ] {
        let result = check(query, true);
        assert_eq!(result.outcome, Outcome::NeedsContext, "{query}: {result:?}");
        assert!(
            result
                .grounding
                .basis
                .values()
                .any(|value| value.contains("unverified")),
            "{result:?}"
        );
    }
    for query in [
        "stats({parseJson()|count(as=n)})|select(n)",
        "stats({head(1)|drop(user)|count(as=n)})|select(n)",
        "stats({case{*|parseJson()}|count(as=n)})|select(n)",
        "stats({parseJson()|case{*|v:=1}|count(as=n)})|select(n)",
    ] {
        let result = check(query, true);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert_eq!(
            result.grounding.basis.get("*:*:n").map(String::as_str),
            Some("query-produced")
        );
    }
}

#[test]
fn finite_lowercase_keeps_old_names_with_the_new_names() {
    for query in [
        "count(as=N)|lowercase(N,include=fields)|select([N,n])",
        "stats({count(as=N)|lowercase(N,include=fields)})|select([N,n])",
        "stats({count(as=N)|lowercase([N],include=both)})|select([N,n])",
    ] {
        let result = check(query, true);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        for name in ["*:*:N", "*:*:n"] {
            assert_eq!(
                result.grounding.basis.get(name).map(String::as_str),
                Some("query-produced"),
                "{query}: {result:?}"
            );
        }
    }
}

#[test]
fn lowercase_all_values_keeps_names_and_sources() {
    for query in [
        r#"count(as=N)|lowercase("*")|select(N)"#,
        r#"stats({count(as=N)|lowercase("*",include=values)})|select(N)"#,
        r#"#repo=example|lowercase("*",include=values)|select(user)"#,
    ] {
        let result = check(query, true);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            !result.grounding.basis.keys().any(|key| key.ends_with(":*")),
            "{result:?}"
        );
    }
    let result = check(
        r#"count(as=N)|lowercase("*",include=values)|select(n)"#,
        false,
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD"),
        "{result:?}"
    );
}

#[test]
fn lowercase_all_names_opens_the_output_schema() {
    for query in [
        r#"count(as=N)|lowercase("*",include=fields)|select([N,n,other])"#,
        r#"stats({count(as=N)|lowercase("*",include=both)})|select([N,n,other])"#,
        r#"count(as=N)|drop(N)|lowercase("*",include=fields)|select(N)"#,
        r#"count(as=I)|lowercase(I,include=fields,locale="tr")|select([I,"ı"])"#,
        r#"stats({count(as=I)|lowercase(I,include=both,locale="tr")})|select([I,"ı"])"#,
    ] {
        let result = check(query, false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .grounding
                .basis
                .values()
                .all(|value| value.contains("unverified")),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn argument_binding_is_shared_and_never_last_wins() {
    let q = parser::parse("count(user, field=other)").unwrap();
    let c = match &q.steps[0] {
        cqlmatic::language::ast::Step::Call(c) => c,
        _ => panic!(),
    };
    let resolved = catalog::resolve(c).unwrap();
    assert_eq!(resolved.arguments["field"].text(), Some("user"));
    assert_eq!(resolved.diagnostics[0].code, "CQL_DUPLICATE_ARGUMENT");
    let result = check("count(user, field=other)", true);
    assert_eq!(result.outcome, Outcome::Invalid);
    assert!(
        !result
            .grounding
            .basis
            .values()
            .any(|basis| basis.contains("observed"))
    );
}

#[test]
fn nested_expressions_and_leading_source_selectors_ground_their_inputs() {
    let r = check(
        "user=* #repo=example | x := if(true, then=missing, else=user)",
        true,
    );
    assert_eq!(r.outcome, Outcome::NeedsContext);
    assert_eq!(
        r.grounding.basis["example:*:user"],
        "observed in a bounded sample"
    );
    assert!(r.grounding.missing.iter().any(|m| m.contains("missing")));
    let late = check("x := user | count() | #repo=other", false);
    assert!(late.grounding.basis.contains_key("*:*:user"));
    assert!(!late.grounding.basis.contains_key("other:*:user"));
}

#[test]
fn branch_outputs_and_foreign_columns_keep_their_contexts() {
    let r = check(
        "#repo=example | drop([x,y]) | x := user | case { user=a | y := x; * | y := x } | test(y == user)",
        true,
    );
    assert_eq!(r.outcome, Outcome::Ready, "{:?}", r.diagnostics);
    assert_eq!(r.grounding.basis["example:*:x"], "query-produced");
    assert_eq!(r.grounding.basis["example:*:y"], "query-produced");
    let join = check(
        "#repo=example | join({ #repo=example | drop([x]) | x := user }, field=user, key=x, include=[x])",
        true,
    );
    assert_eq!(join.outcome, Outcome::Ready, "{:?}", join.grounding);
    assert_eq!(join.grounding.basis["example:*:x"], "query-produced");
}

#[test]
fn independent_queries_and_replacement_clear_ordering_and_external_evidence() {
    for (query, code) in [
        (
            "head(1) | join({ neighbor(user) }, field=user)",
            "CQL_NEIGHBOR_ORDER",
        ),
        (
            "head(1) | createEvents([\"user=a\"]) | neighbor(user)",
            "CQL_NEIGHBOR_UNORDERED",
        ),
    ] {
        assert!(
            check(query, false)
                .diagnostics
                .iter()
                .any(|d| d.code == code),
            "{query}"
        );
    }
    let external = check("#repo=example | readFile(\"lookup.csv\") | user=*", true);
    assert_eq!(external.outcome, Outcome::NeedsContext);
    assert_eq!(
        external.grounding.basis["*:*:user"],
        "external-source; unverified"
    );
}

#[test]
fn branch_validation_inherits_stream_and_repeated_reads_still_warn() {
    assert!(
        check("createEvents([\"user=a\"]) | case { * | user=a }", false)
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_SYNTHETIC_FIELD_BEFORE_PARSE")
    );
    assert!(
        check("user=* | select([other]) | user=a", false)
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD")
    );
    assert!(
        check("case { * | head(1); * | head(2) } | neighbor(user)", false)
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_NEIGHBOR_UNORDERED")
    );
}

fn unparsed_field_reports(result: &Analysis) -> Vec<&Diagnostic> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_SYNTHETIC_FIELD_BEFORE_PARSE")
        .collect()
}

#[test]
fn fields_extracted_after_create_events_can_be_read() {
    for query in [
        r#"createEvents(["a=1"]) | kvParse() | a = 1"#,
        r#"createEvents(["{\"a\":1}"]) | parseJson() | a = 1"#,
        r#"createEvents(["a=1"]) | regex("a=(?<a>\\d+)") | a = 1"#,
        r#"createEvents(["a=1"]) | @rawstring=/a=(?<a>\d+)/ | a = 1"#,
        r#"createEvents(["a,b"]) | parseCsv(columns=[x, y]) | y = "b""#,
        r#"createEvents(["a=1"]) | a := 1 | a = 1"#,
        r#"createEvents(["a=1"]) | eval(a = 1) | a = 1"#,
        r#"createEvents(["x"]) | eval(a = 1, b = a)"#,
        r#"createEvents(["x"]) | eval(z = 1, a = z) | a = 1"#,
        r#"createEvents(["abc"]) | wildcard("a*", field=[])"#,
        r#"createEvents(["a=1"]) | count() | _count > 0"#,
        r#"createEvents(["a=1"]) | groupBy([@rawstring]) | _count > 0"#,
        r#"createEvents(["a=1"]) | x := count() | x > 0"#,
        r#"createEvents(["a=1"]) | default(field=a, value=0) | a = 0"#,
        r#"createEvents(["a=1"]) | length(@rawstring, as=len) | len > 2"#,
        r#"createEvents(["a=1"]) | rename(field=@rawstring, as=raw) | raw = "a=1""#,
        r#"createEvents(["a=1"]) | case { @rawstring=/a/ | k := "x"; * } | k = "x""#,
    ] {
        let result = check(query, false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            unparsed_field_reports(&result).is_empty(),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn fields_never_extracted_after_create_events_are_reported() {
    for query in [
        r#"createEvents(["a=1"]) | a = 1"#,
        r#"createEvents(["a=1"]) | a = 1 | kvParse()"#,
        r#"createEvents(["a=1"]) | case { a = 1 | x := 1; * }"#,
        r#"createEvents(["a=1"]) | test(a == 1)"#,
        r#"createEvents(["a=1"]) | in(a, values=[1])"#,
        r#"createEvents(["a=1"]) | a =~ regex("1")"#,
        r#"createEvents(["a=1"]) | sort(a)"#,
        r#"createEvents(["a=1"]) | groupBy([a])"#,
        r#"createEvents(["a=1"]) | select([a])"#,
        r#"createEvents(["a=1"]) | neighbor(a)"#,
        r#"createEvents(["a=1"]) | b := a + 1"#,
        r#"createEvents(["a=1"]) | eval(b = a + 1)"#,
        r#"createEvents(["x"]) | eval(b = a, a = 1)"#,
        r#"createEvents(["x"]) | eval(a = a + 1)"#,
        r#"createEvents(["a=1"]) | a = /(?<a>\d+)/"#,
        r#"createEvents(["a=1"]) | format("%s", field=[a], as=f)"#,
    ] {
        let result = check(query, false);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let reported = unparsed_field_reports(&result);
        assert_eq!(reported.len(), 1, "{query}: {:?}", result.diagnostics);
        assert!(reported[0].message.contains("'a'"), "{query}: {reported:?}");
    }

    let other_field = check(
        r#"createEvents(["a=1"]) | regex("(?<a>\\d+)") | b = 1"#,
        false,
    );
    assert_eq!(other_field.outcome, Outcome::NeedsFix, "{other_field:?}");
    let reported = unparsed_field_reports(&other_field);
    assert_eq!(reported.len(), 1, "{:?}", other_field.diagnostics);
    assert!(reported[0].message.contains("'b'"), "{reported:?}");

    let accepted = check(
        "createEvents([\"a=1\"]) | a = 1\n// cqlmatic accept CQL_SYNTHETIC_FIELD_BEFORE_PARSE: the field is absent on purpose",
        false,
    );
    assert_eq!(accepted.outcome, Outcome::Ready, "{accepted:?}");
}

#[test]
fn drop_and_default_after_create_events_name_a_field_without_reading_it() {
    for query in [
        r#"createEvents(["a=1"]) | drop([a])"#,
        r#"createEvents(["a=1"]) | default(field=a, value=0)"#,
    ] {
        let result = check(query, false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            unparsed_field_reports(&result).is_empty(),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn a_projection_after_create_events_reports_one_code() {
    let result = check(
        r#"createEvents(["a=1"]) | select([@rawstring]) | a = 1"#,
        false,
    );
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_DROPPED_FIELD"),
        "{:?}",
        result.diagnostics
    );
    assert!(
        unparsed_field_reports(&result).is_empty(),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn built_in_fields_of_create_events_stay_readable() {
    for query in [
        r#"createEvents(["a=1"]) | @timestamp > 0 | @timestamp.nanos > 0"#,
        r#"createEvents(["a=1"]) | @rawstring = "a=1""#,
    ] {
        let result = check(query, false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_DROPPED_FIELD"
                    && d.code != "CQL_SYNTHETIC_FIELD_BEFORE_PARSE"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn diagnostic_classification_is_explicit_and_not_a_code_substring() {
    assert!(!Diagnostic::error("UNSUPPORTED_AS_TEXT", "an established rule").is_unsupported());
    assert!(Diagnostic::unsupported("COVERAGE_GAP", "unqualified form").is_unsupported());
    assert_eq!(
        check("unknownFunction()", false).outcome,
        Outcome::Unsupported
    );
    assert_eq!(check("count(unknown=1)", false).outcome, Outcome::Invalid);
}

#[test]
fn later_and_conflicting_selectors_never_borrow_another_repositorys_evidence() {
    let later = check("before := user | #repo=other | user=*", true);
    assert_eq!(later.outcome, Outcome::NeedsContext);
    assert_eq!(
        later.grounding.basis["*:*:user"],
        "observed in a bounded sample"
    );
    assert!(later.grounding.missing.iter().any(|m| m.contains("other")));
    let conflict = check("#repo=example #repo=other user=*", true);
    assert_eq!(conflict.outcome, Outcome::NeedsContext);
    assert!(conflict.grounding.basis["*:*:user"].contains("unverified"));

    // Only the first alternative selects a source in this map.
    let either = check("(#repo=example OR #repo=other) user=*", true);
    assert_eq!(either.outcome, Outcome::Ready);
    assert_eq!(either.grounding.mapped_sources.len(), 1);
    assert_eq!(either.grounding.mapped_sources[0].selector, "#repo=example");
}

#[test]
fn branch_origin_and_conditional_production_never_waive_incoming_evidence() {
    for q in [
        "#repo=example | case { * | readFile(\"lookup.csv\") } | user=*",
        "#repo=example | case { user=a | readFile(\"lookup.csv\"); * } | user=*",
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, Outcome::Invalid, "{q}: {r:?}");
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_BRANCH_FUNCTION")
        );
    }
    let r = check(
        "#repo=example | case { user=a | unmeasured := \"x\"; * } | unmeasured=*",
        true,
    );
    assert_eq!(r.outcome, Outcome::NeedsContext);
    for name in ["as", "asArray", "var"] {
        let r = check(&format!("#repo=example | eval({name}=unmeasured)"), true);
        assert_eq!(r.outcome, Outcome::NeedsContext);
        assert!(r.grounding.missing.iter().any(|m| m.contains("unmeasured")));
    }
}

#[test]
fn continuing_query_arguments_inherit_source_and_derived_fields() {
    for q in [
        "#repo=other | x := 1 | series(x, startmatch={user=a})",
        "#repo=other | x := 1 | selfJoinFilter(field=x, where=[{user=a}])",
    ] {
        assert_eq!(check(q, true).outcome, Outcome::NeedsContext, "{q}");
    }
    assert_eq!(
        check("#repo=example | x := 1 | series(x, startmatch={x=1})", true).outcome,
        Outcome::Ready
    );
}

#[test]
fn fields_that_a_clause_sets_need_no_evidence_inside_it() {
    for q in [
        "#repo=example | selfJoinFilter(user, where=[{made := 1 | made=1}, {user=b}])",
        "#repo=example | series(user, startmatch={made := 1 | made=1}, endmatch={user=b})",
        "#repo=example | selfJoin(user, where=[{made := 1 | made=1}, {user=b}], select=[user])",
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, Outcome::Ready, "{q}: {:?}", r.grounding);
    }
    for (q, missing) in [
        (
            "#repo=example | selfJoinFilter(user, where=[{made := unmeasured}])",
            "unmeasured",
        ),
        // The function passes the events on without what a clause added.
        (
            "#repo=example | selfJoinFilter(user, where=[{made := 1}]) | made=1",
            "made",
        ),
        // The events after a clause that asks for another source still belong to this one.
        (
            "#repo=example | selfJoinFilter(user, where=[{#repo=other}, {user=b}], prefilter=true) | unmeasured=1",
            "example:*:unmeasured",
        ),
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, Outcome::NeedsContext, "{q}");
        assert!(
            r.grounding.missing.iter().any(|m| m.contains(missing)),
            "{q}: {:?}",
            r.grounding
        );
    }
}

#[test]
fn fields_that_a_clause_passes_on_are_not_unmapped() {
    let codes = |q: &str| {
        let codes = check(q, false).diagnostics.into_iter().map(|d| d.code);
        codes
            .filter(|code| ["CQL_WHERE_CLAUSE_FIELD", "CQL_UNMAPPED_FIELD"].contains(&&**code))
            .collect::<Vec<_>>()
    };
    for q in [
        // Only events that match a clause pass, with what it added.
        "#repo=example | selfJoinFilter(user, where=[{made := 1}, {user=b}], prefilter=true) | made=1",
        r#"#repo=example | selfJoinFilter(user, where=[{match(file="map.csv", field=user)}], prefilter=true) | made=1"#,
        r#"#repo=example | selfJoinFilter(user, where=[{parseJson(user, prefix="p.")}], prefilter=true) | p.made=1"#,
        r#"#repo=example | selfJoinFilter(user, where=[{splitString(user, by=",", as=made)}], prefilter=true) | made[0]=1"#,
        "#repo=example | selfJoin(user, where=[{made := 1}, {user=b}], collect=[made], prefilter=true) | made=1",
        "#repo=example | selfJoin(user, where=[{user=/(?<made>x)/}, {user=b}], select=[made], prefilter=true) | made=1",
        // The map shows that the events have this field.
        "#repo=example | selfJoin(#repo, where=[{user := 1}, {user=b}], collect=[user]) | user=1",
        "#repo=example | selfJoinFilter(#repo, where=[{user := \"x\"}]) | user=1",
    ] {
        assert_eq!(codes(q), Vec::<String>::new(), "{q}");
    }
    for (q, expected) in [
        (
            "#repo=example | selfJoinFilter(user, where=[{made := 1}, {user=b}]) | made=1",
            vec!["CQL_WHERE_CLAUSE_FIELD", "CQL_UNMAPPED_FIELD"],
        ),
        (
            "#repo=example | selfJoin(user, where=[{made := 1}, {user=b}], collect=[made]) | made=1",
            vec!["CQL_WHERE_CLAUSE_FIELD", "CQL_UNMAPPED_FIELD"],
        ),
        (
            "#repo=example | selfJoinFilter(user, where=[{made=1}, {user=b}], prefilter=true) | user=1",
            vec!["CQL_UNMAPPED_FIELD"],
        ),
        // Every clause gets the same events.
        (
            "#repo=example | selfJoinFilter(user, where=[{made := 1}, {made=1}], prefilter=true) | user=1",
            vec!["CQL_UNMAPPED_FIELD"],
        ),
        (
            "#repo=example | selfJoin(user, where=[{made := 1}, {user=b}], collect=[mad])",
            vec!["CQL_UNMAPPED_FIELD"],
        ),
    ] {
        assert_eq!(codes(q), expected, "{q}");
    }
}

#[test]
fn local_tables_and_join_outputs_keep_query_lineage() {
    for q in [
        "#repo=example | parseJson(include=[user])",
        "defineTable(name=\"t\", query={ #repo=example }, include=[user]) | #repo=example | match(table=\"t\", field=user, column=user)",
        "#repo=example | drop([x]) | join({#repo=example | drop([x]) | x:=user}, field=user, key=x, include=[x]) | test(x == user)",
        "eval(z=1, a=z) | a=1",
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, Outcome::Ready, "{q}: {:?}", r.grounding);
    }
}

#[test]
fn uncertainty_is_not_overwritten_by_an_observation_of_another_origin() {
    let counted = check("readFile(\"lookup.csv\") | count() | _count>0", true);
    assert_eq!(counted.outcome, Outcome::NeedsContext);
    assert_eq!(counted.grounding.basis["*:*:_count"], "query-produced");
    assert!(
        counted
            .grounding
            .basis
            .keys()
            .any(|k| k.contains("<resource:"))
    );
    let r = check("match(file=\"lookup.csv\", field=user, column=user)", true);
    assert_eq!(r.outcome, Outcome::NeedsContext);
    assert!(r.grounding.basis["*:*:user"].contains("external-source; unverified"));
    assert!(r.grounding.basis["*:*:user"].contains("observed in a bounded sample"));
}

#[test]
fn replacement_state_survives_branches_and_regex_does_not_restore_dropped_fields() {
    for q in [
        "count() | readFile(\"lookup.csv\") | correlate(A:{user=a}, B:{user=b | user <=> A.user})",
        "case { * | readFile(\"lookup.csv\") } | correlate(A:{user=a}, B:{user=b | user <=> A.user})",
    ] {
        assert!(
            check(q, false)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_CORRELATION_PLACEMENT"),
            "{q}"
        );
    }
    assert!(
        check(
            "count() | regex(\"x\", field=user, strict=false) | user=a",
            false
        )
        .diagnostics
        .iter()
        .any(|d| d.code == "CQL_DROPPED_FIELD")
    );
}

#[test]
fn correlation_and_profiling_need_the_top_level_of_the_main_query() {
    const PAIR: &str = "correlate(A: {x=1} include: [user], B: {x=2 | user <=> A.user}, within=5m)";
    let rejects = |query: &str, code: &str| {
        let result = check(query, false);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {result:?}"
        );
    };
    let accepts = |query: &str| {
        let result = check(query, false);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
    };
    let table = |subquery: &str| {
        format!(
            "defineTable(query={{{subquery}}}, name=\"t\", include=[user]) | match(table=\"t\", field=user)"
        )
    };
    accepts(PAIR);
    accepts(&format!(
        "{PAIR} | match(file=\"users.csv\", field=A.user, column=user)"
    ));
    rejects(&table(PAIR), "CQL_CORRELATION_PLACEMENT");
    rejects(
        &format!("x=3 | join({{{PAIR}}}, field=user, key=A.user)"),
        "CQL_CORRELATION_PLACEMENT",
    );
    for query in [
        "x=1 | explain:asTable()",
        "x=1 | groupBy(user) | explain:asTable(showPrefilters=false) | timeMs>10",
        "x=1 | join({x=2}, field=user) | explain:asTable()",
    ] {
        accepts(query);
    }
    for query in [
        table("x=1 | explain:asTable()"),
        "x=1 | groupBy(user, function=explain:asTable())".into(),
        "x=1 | groupBy(user, function={explain:asTable()})".into(),
        "x=1 | explain:asTable() | explain:asTable()".into(),
        format!("{PAIR} | explain:asTable()"),
    ] {
        rejects(&query, "CQL_PROFILING_PLACEMENT");
    }
}

#[test]
fn removed_exports_cannot_reacquire_deployment_evidence() {
    for q in [
        "defineTable(name=\"a\", query={#repo=example | x:=user}, include=[x]) | #repo=example | match(table=\"a\", field=user, column=user)",
        "#repo=example | join({#repo=example | x:=user | drop([x])}, field=user, key=x)",
        "#repo=example | join({#repo=example | select([other])}, field=user)",
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, Outcome::NeedsContext, "{q}: {:?}", r.grounding);
        assert!(
            r.grounding
                .basis
                .values()
                .any(|basis| basis.contains("not exported"))
        );
    }
}

#[test]
fn independent_searches_keep_lexical_table_definitions_and_documented_file_spelling() {
    for q in [
        "defineTable(name=\"a\", query={#repo=example}, include=[user]) | defineTable(name=\"b\", query={#repo=example | match(table=\"a\", field=user, column=user)}, include=[user]) | #repo=example | match(table=\"b\", field=user)",
        "defineTable(name=\"a\", query={#repo=example}, include=[user]) | #repo=example | match(file=\"a\", field=user)",
        "defineTable(name=\"a\", query={#repo=example}, include=[user]) | readFile(\"a\") | user=*",
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, Outcome::Ready, "{q}: {:?}", r.grounding);
    }
}

#[test]
fn definite_overwrites_clear_conditional_state_in_order_and_across_all_branches() {
    for q in [
        "#repo=example | case {user=a | x:=1; *} | eval(x=1) | x=*",
        "#repo=example | case {user=a | x:=1; *} | eval(x=1,a=x) | test(a==1)",
        "#repo=example | case {user=a | x:=1; *} | case {user=a | x:=2; * | x:=3} | x=*",
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, Outcome::Ready, "{q}: {:?}", r.grounding);
    }
    assert_eq!(
        check(
            "#repo=example | case {user=a | x:=1; *} | eval(a=x,x=1) | test(a==1)",
            true
        )
        .outcome,
        Outcome::NeedsContext
    );
}

#[test]
fn renamed_away_exports_never_reacquire_observed_evidence() {
    for q in [
        "#repo=example | join({#repo=example | select([user]) | rename(user,as=x)},field=user,key=user)",
        "defineTable(name=\"a\",query={#repo=example | rename(user,as=x)},include=[user]) | #repo=example | match(table=\"a\",field=user,column=user)",
    ] {
        assert_eq!(check(q, true).outcome, Outcome::NeedsContext, "{q}");
    }
    for q in [
        "#repo=example | rename(user,as=user) | user=*",
        "#repo=example | join({#repo=example | select([user]) | rename(user,as=x)},field=user,key=x)",
    ] {
        assert_eq!(check(q, true).outcome, Outcome::Ready, "{q}");
    }
}

#[test]
fn known_absence_on_a_branch_does_not_introduce_an_incoming_field_requirement() {
    for q in [
        "#repo=example | x:=1 | case {user=a | drop([x]); *} | x=*",
        "#repo=example | case {user=a | x:=1; * | select([user])} | x=*",
    ] {
        let r = check(q, true);
        assert_eq!(r.outcome, Outcome::Ready, "{q}: {:?}", r.grounding);
        assert_eq!(r.grounding.basis["example:*:x"], "query-produced");
    }
}

#[test]
fn core_v3_previous_revision_loads_and_refresh_preserves_parent_binding() {
    for (producer, revision) in [
        (
            "0.1.7",
            "29db942fa5364af3a454e8e6525d20b7d9337075958807280f3d998dc8504357",
        ),
        (
            "0.1.14",
            "b71fce37fea7286d253252ca224899b70ad35ba0ed84e8a2b2d986a0ad46284a",
        ),
        (
            "0.1.20",
            "7b539e4d1a9e535c1dfa4cd1a6d9996696761647a97607f978d0011c1586ee14",
        ),
    ] {
        let mut old = historical();
        old.profile_id = PROFILE.into();
        old.producer_version = producer.into();
        old.knowledge_revision = revision.into();
        old.content_digest = old.digest().unwrap();
        let bytes = serde_json::to_vec(&old).unwrap();
        let loaded: Pack = serde_json::from_slice(&bytes).unwrap();
        loaded.validate().unwrap();
        assert_eq!(serde_json::to_vec(&loaded).unwrap(), bytes);
        let candidate = Pack::new(
            old.environment.clone(),
            "2030-01-01T00:00:00Z".into(),
            environment::PackData::default(),
        )
        .unwrap();
        let merged = environment::merge(&loaded, &candidate).unwrap();
        assert_eq!(merged.knowledge_revision, environment::KNOWLEDGE_REVISION);
        assert_eq!(merged.data.sources, old.data.sources);
        assert_eq!(merged.data.fields, old.data.fields);
        assert_eq!(merged.data.values, old.data.values);
        for record in &old.data.provenance {
            assert!(merged.data.provenance.contains(record));
        }
        let parent = merged
            .data
            .provenance
            .iter()
            .find(|record| record["source_hash"] == old.content_digest)
            .unwrap();
        let metadata: serde_json::Value =
            serde_json::from_str(parent["notes"].as_str().unwrap()).unwrap();
        assert_eq!(metadata["profile_id"], old.profile_id);
        assert_eq!(metadata["knowledge_revision"], old.knowledge_revision);
        assert_eq!(parent["coverage_status"], "declared-only");
        assert_eq!(loaded.content_digest, old.content_digest);
        let mut unknown = loaded.clone();
        unknown.knowledge_revision = "f".repeat(64);
        unknown.content_digest = unknown.digest().unwrap();
        assert_eq!(unknown.validate().unwrap_err().code, "PACK_PROFILE");
        let mut tampered = loaded;
        tampered.knowledge_revision = environment::KNOWLEDGE_REVISION.into();
        assert_eq!(tampered.validate().unwrap_err().code, "PACK_DIGEST");
    }
}

#[test]
fn a_nonempty_coalesce_fallback_grounds_its_output_in_strict_mode() {
    for step in [
        r#"coalesce([user, "fallback"], as=made)"#,
        r#"made := coalesce([user, "fallback"])"#,
        r#"eval(made=coalesce([user, "fallback"]))"#,
        r#"coalesce([user, ""], ignoreEmpty=false, as=made)"#,
    ] {
        let query = format!("#repo=example | {step} | made=*");
        let result = check(&query, true);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            result.grounding.basis["example:*:made"], "query-produced",
            "{query}"
        );
    }
    let result = check(
        r#"#repo=example | coalesce([user, ""], as=made) | made=*"#,
        true,
    );
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(
        result
            .grounding
            .missing
            .iter()
            .any(|field| field.contains(":made"))
    );
}

#[test]
fn parser_outputs_do_not_require_map_entries_in_ordinary_checks() {
    for (step, field) in [
        ("parseUri(user)", "user.host"),
        ("parseUri(user, prefix=parsed)", "parsed.host"),
        ("parseUrl(user)", "user.host"),
        ("parsed := parseUrl(user)", "parsed.host"),
        ("parseJson(user, prefix=\"parsed.\")", "parsed.label"),
        ("kvParse(user, as=parsed)", "parsed.label"),
        ("ipLocation(user)", "user.state"),
        ("asn(user, as=parsed)", "parsed.asn"),
        (
            "lat:=1 | lon:=2 | geohash(lat=lat, lon=lon, as=made)",
            "made",
        ),
        (r#"splitString(user, by=":", as=parts)"#, "parts[0]"),
        (
            r#"splitString(user, by=":", as=parts) | split(field=parts)"#,
            "_index",
        ),
        (r#"parseCEF(field=user, prefix="parsed.")"#, "parsed.kind"),
        (r#"parseLEEF(field=user, prefix="parsed.")"#, "parsed.kind"),
        ("findTimestamp(field=user, as=made)", "made"),
        ("json:prettyPrint(user, as=made)", "made"),
        (
            "regex(\"(?<made>[a-z]+)\", field=user, strict=true)",
            "made",
        ),
    ] {
        let query = format!("#repo=example | {step} | table([{field}])");
        let result = check(&query, false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNMAPPED_FIELD"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn parser_output_advice_explains_an_unmapped_read_once() {
    let result = check(
        "#repo=example | parseUri(user) | table([user.hostname])",
        false,
    );
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    let warnings: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| app::is_unanswered_blocking(d))
        .collect();
    assert_eq!(warnings.len(), 1, "{result:?}");
    assert_eq!(warnings[0].code, "CQL_UNWRITTEN_MEMBER");
    assert!(warnings[0].message.contains("user.host"));
}
