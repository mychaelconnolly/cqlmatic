use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
    inventory::{QueryObservation, QueryResultAssertion},
};
use serde_json::{Value, json};

const REPO: &str = "scope_example";
const SOURCE: &str = "env:repo:scope_example";
const OBSERVED: &str = "observed in a bounded sample";

fn data() -> PackData {
    PackData {
        sources: vec![json!({
            "id": SOURCE,
            "kind": "repo",
            "name": REPO,
            "inventory_status": "observed-only",
            "selectors": {"repo": REPO},
            "evidence": {"observed": true},
            "provenance_ids": ["prov:synthetic"]
        })],
        fields: ["#event_simpleName", "aid", "Severity"]
            .into_iter()
            .map(|field| observation(SOURCE, field))
            .collect(),
        provenance: vec![json!({
            "id": "prov:synthetic",
            "source_type": "mcp-observation",
            "canonical_source": "synthetic source-scope regression",
            "retrieved_at": "2026-01-01T00:00:00Z",
            "redaction_status": "none",
            "coverage_status": "complete"
        })],
        ..PackData::default()
    }
}

fn observation(source: &str, field: &str) -> Value {
    json!({
        "id": format!("env:field:{source}:{field}"),
        "source_id": source,
        "path": field.trim_start_matches('#'),
        "data_type": "string",
        "is_tag": field.starts_with('#'),
        "evidence_kind": "observed",
        "coverage": {"observed": true},
        "provenance_ids": ["prov:synthetic"]
    })
}

fn pack(data: PackData) -> Pack {
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "search-all".into(),
        },
        "2026-01-02T00:00:00Z".into(),
        data,
    )
    .unwrap()
}

fn context() -> Context {
    Context {
        require_observed: true,
        ..Context::default()
    }
}

fn check(query: &str, pack: &Pack) -> Analysis {
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: context(),
        },
        Some(pack),
    )
}

fn generate(field: &str, predicate: Value, extra: &str, pack: &Pack) -> Analysis {
    let request = serde_json::from_value(json!({
        "schema_version": 1,
        "input": {"mode": "plan", "plan": {
            "source": {"repo": REPO},
            "filters": [predicate, {"op": "exists", "field": extra}],
            "steps": [{"op": "group", "keys": [field],
                "aggregates": [{"function": "count", "as": "_count"}]}]
        }},
        "context": {"require_observed": true}
    }))
    .unwrap();
    app::generate(request, Some(pack))
}

fn assert_ready(result: &Analysis) {
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert_eq!(result.validation.status, Acceptance::Accepted);
    assert_eq!(result.validation.execution, "not-run");
    assert!(result.grounding.missing.is_empty());
    assert!(result.grounding.stale.is_empty());
}

fn assert_unresolved(query: &str, pack: &Pack) {
    let result = check(query, pack);
    assert_eq!(result.validation.status, Acceptance::Accepted, "{result:?}");
    assert_eq!(result.outcome, Outcome::NeedsContext, "{query}: {result:?}");
    assert!(
        result
            .grounding
            .basis
            .values()
            .any(|basis| basis == "source or field selection unresolved; unverified"),
        "{query}: {:?}",
        result.grounding
    );
}

#[test]
fn anchored_discriminator_existence_preserves_repo_observation() {
    let pack = pack(data());
    for field in ["#event_simpleName", "#type"] {
        let generated = generate(field, json!({"op": "exists", "field": field}), "aid", &pack);
        assert_ready(&generated);
        let query = generated.query.as_ref().unwrap();
        assert!(query.contains(&format!("{field} = \"*\"")), "{query}");
        assert_ready(&check(query, &pack));
        assert_eq!(generated.grounding.basis["scope_example:*:aid"], OBSERVED);
        assert_eq!(
            generated.grounding.basis["scope_example:*:#repo"],
            "language-built-in"
        );
    }
}

#[test]
fn event_filters_preserve_repo_inventory_with_type_and_sourcetype() {
    let mut data = data();
    data.sources[0]["selectors"]["type"] = json!("native-stream");
    data.sources[0]["selectors"]["sourcetype"] = json!("synthetic:native-stream");
    let pack = pack(data);
    for predicate in [
        json!({"op": "exists", "field": "#event_simpleName"}),
        json!({"op": "any", "items": [
            {"op": "eq", "field": "#event_simpleName", "value": "KindA"},
            {"op": "eq", "field": "#event_simpleName", "value": "KindB"}
        ]}),
    ] {
        let generated = generate("#event_simpleName", predicate, "aid", &pack);
        assert_ready(&generated);
        assert_ready(&check(generated.query.as_ref().unwrap(), &pack));
        assert_eq!(generated.grounding.basis["scope_example:*:aid"], OBSERVED);
    }
    assert_ready(&check(
        "#repo=scope_example | #type=native-stream | #event_simpleName=* | aid=*",
        &pack,
    ));
    let other = check(
        "#repo=scope_example | #type=other-stream | #event_simpleName=* | aid=*",
        &pack,
    );
    assert_eq!(other.outcome, Outcome::NeedsContext);
}

#[test]
fn repo_inventory_keeps_comma_bearing_types_as_exact_selectors() {
    let mut data = data();
    data.sources[0]["selectors"]["type"] = json!("KindA,KindB");
    data.sources[0]["selectors"]["sourcetype"] = json!("synthetic:inventory");
    let mut pack = pack(data);
    let before = check("#repo=scope_example | aid=*", &pack);
    assert_eq!(before.outcome, Outcome::NeedsContext);
    assert!(
        before
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_SELECTOR_REVIEW")
    );
    let literal = cqlmatic::environment::source(&pack.data.sources[0]).unwrap();
    pack.bind_selector_review([cqlmatic::environment::selector_identity(&literal)].into());
    assert_ready(&check("#repo=scope_example | aid=*", &pack));
    assert_ready(&check(
        "#repo=scope_example | #type=\"KindA,KindB\" | aid=*",
        &pack,
    ));
    for filter in [
        "#type=*",
        "(#type=KindA OR #type=KindB)",
        "#type=KindA",
        "#type=KindB",
    ] {
        let result = check(&format!("#repo={REPO} | {filter} | aid=*"), &pack);
        assert_eq!(
            result.outcome,
            Outcome::NeedsContext,
            "{filter}: {result:?}"
        );
    }
}

#[test]
fn anchored_positive_alternatives_keep_all_branches_and_repo_fields() {
    let pack = pack(data());
    for (field, extra) in [
        ("#event_simpleName", "aid"),
        ("#type", "aid"),
        ("#type", "Severity"),
    ] {
        let generated = generate(
            field,
            json!({"op": "any", "items": [
                {"op": "eq", "field": field, "value": "KindA"},
                {"op": "eq", "field": field, "value": "KindB"}
            ]}),
            extra,
            &pack,
        );
        assert_ready(&generated);
        let query = generated.query.as_ref().unwrap();
        assert!(query.contains("\"KindA\" OR"), "{query}");
        assert!(query.contains("\"KindB\""), "{query}");
        assert!(query.contains(&format!("{extra} = \"*\"")), "{query}");
        assert_ready(&check(query, &pack));
        assert_eq!(
            generated.grounding.basis[&format!("{REPO}:*:{extra}")],
            OBSERVED
        );
    }
}

#[test]
fn nested_boolean_filters_preserve_only_the_conjunctive_repo_anchor() {
    let pack = pack(data());
    for query in [
        "(#type=KindA OR (#type=KindB #event_simpleName=*)) aid=* #repo=scope_example | groupBy([#type], limit=max)",
        "#repo=scope_example | ((#type=KindA aid=*) OR (#type=KindB Severity=*)) | groupBy([#type], limit=max)",
        "#repo=scope_example | (#type=KindA OR (#type=KindB OR #type=KindC)) | aid=*",
    ] {
        let result = check(query, &pack);
        assert_ready(&result);
        assert_eq!(result.grounding.basis["scope_example:*:aid"], OBSERVED);
        assert!(
            !result
                .grounding
                .basis
                .keys()
                .any(|key| key.contains(":Kind"))
        );
    }
}

#[test]
fn identity_filters_resolve_when_the_map_has_the_value() {
    let pack = pack(data());
    for query in [
        "(#repo=scope_example OR #repo=other) | aid=*",
        "#repo=scope_example | (#repo=scope_example OR #repo=other) // cqlmatic accept CQL_OR_NO_EFFECT: only the first filter matters here\n | aid=*",
        "(#repo=scope_example OR #type=KindA) | aid=*",
        "#repo=* | aid=*",
        "#repo=scope* | aid=*",
        "#repo!=other | aid=*",
        "!#repo=other | aid=*",
    ] {
        assert_ready(&check(query, &pack));
    }
    for query in [
        "#type=* | aid=*",
        "(#type=KindA OR #type=KindB) | aid=*",
        "#repo=scope_example | #type!=KindA | aid=*",
        "#repo=scope_example | #type=Kind* | aid=*",
        "#repo=scope_example | (#type=KindA OR #type=Kind*) | aid=*",
    ] {
        let result = check(query, &pack);
        assert_eq!(result.outcome, Outcome::NeedsContext, "{query}");
        assert!(
            result
                .grounding
                .basis
                .values()
                .any(|basis| basis.contains("scope_example"))
        );
    }
    for query in [
        "#event_simpleName=* | aid=*",
        "#repo=scope_example | !#event_simpleName=KindA | aid=*",
        "#repo=scope_example #repo=other #type=* | aid=*",
        "#repo=scope_example #type=KindA #type=KindB | aid=*",
        "#repo=scope_example #event_simpleName=KindA #event_simpleName=KindB | aid=*",
    ] {
        assert_unresolved(query, &pack);
    }
}

/// Ways of filtering on the event name.
const EVENT_FILTERS: [&str; 24] = [
    "#event_simpleName=EventA",
    "#event_simpleName=*",
    "#event_simpleName!=EventA",
    "NOT #event_simpleName=EventA",
    "NOT (#event_simpleName=EventA OR #event_simpleName=EventB)",
    "!(#event_simpleName=EventA)",
    "#event_simpleName=Event*",
    "#event_simpleName=/^EventA/",
    "#event_simpleName!=/^EventA/",
    "(#event_simpleName=EventA OR #event_simpleName=EventB)",
    "(#event_simpleName=EventA OR #event_simpleName=/^EventB/)",
    "(#event_simpleName=EventA OR aid=x)",
    "((#event_simpleName=EventA aid=x) OR (#event_simpleName=EventB aid=y))",
    "| in(#event_simpleName, values=[EventA,EventB])",
    "| !in(#event_simpleName, values=[EventA])",
    r#"| wildcard(field=#event_simpleName, pattern="Event*")"#,
    r#"| regex("^Event", field=#event_simpleName)"#,
    r#"| text:contains(string=#event_simpleName, substring="Event")"#,
    r#"| test(#event_simpleName != "EventA")"#,
    "#event_simpleName like Event",
    "| case { #event_simpleName=EventA; #event_simpleName=EventB }",
    "| case { #event_simpleName=EventA | marker:=1; * | marker:=2 }",
    "| #event_simpleName match { EventA => marker:=1; EventB => marker:=2 }",
    "#event_simpleName=EventA | #event_simpleName=EventB",
];

fn check_ordinary(query: &str, pack: &Pack, saved: &[QueryObservation]) -> Analysis {
    let result = app::check_with_evidence(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context::default(),
        },
        Some(pack),
        Some(app::GroundingEvidence {
            query_observations: saved,
            ..pack_evidence(pack, None)
        }),
    );
    assert_eq!(result.validation.status, Acceptance::Accepted, "{query}");
    result
}

fn reports_unmapped(result: &Analysis, field: &str) -> bool {
    result
        .diagnostics
        .iter()
        .any(|d| d.code == "CQL_UNMAPPED_FIELD" && d.message.contains(field))
}

#[test]
fn an_event_filter_never_hides_a_field_the_map_lacks() {
    let mut data = data();
    data.sources[0]["selectors"]["type"] = json!("example_type");
    let pack = pack(data);
    for scope in [
        "*",
        "#repo=scope_example",
        "#repo=scope_example #type=example_type",
        "#type=example_type",
    ] {
        for filter in EVENT_FILTERS {
            let query = format!("{scope} {filter} | misspelled=* | count()");
            let result = check_ordinary(&query, &pack, &[]);
            assert!(
                reports_unmapped(&result, "misspelled"),
                "{query}: {:?}",
                result.grounding
            );
        }
    }
}

#[test]
fn an_event_filter_never_discards_a_field_saved_for_the_repository() {
    let pack = pack(data());
    let saved = saved_result("#event_simpleName=EventA extra=*", "extra");
    for filter in EVENT_FILTERS {
        let query = format!("#repo={REPO} {filter} | extra=* | count()");
        let result = check_ordinary(&query, &pack, std::slice::from_ref(&saved));
        assert!(
            !reports_unmapped(&result, "extra"),
            "{query}: {:?}",
            result.grounding
        );
    }
}

#[test]
fn negative_and_open_filters_keep_the_repository_field_check() {
    let pack = pack(data());
    for (filter, resolved) in [
        ("(#type=KindA OR #event_simpleName=EventB)", true),
        (
            "((#type=KindA #event_simpleName=EventA) OR (#type=KindB #event_simpleName=EventB))",
            true,
        ),
        ("#type!=KindA", true),
        ("#type!=KindA #event_simpleName!=EventA", true),
        ("(#type=KindA OR #event_simpleName!=EventB)", true),
        (
            "((#type=KindA #event_simpleName!=EventA) OR (#type=KindB #event_simpleName!=EventA))",
            true,
        ),
        ("(#type!=KindA OR #event_simpleName=EventB)", true),
        ("(#repo=scope_example OR #event_simpleName=EventB)", true),
    ] {
        let query = format!("#repo={REPO} {filter} | misspelled=* | count()");
        let result = check_ordinary(&query, &pack, &[]);
        assert_eq!(
            reports_unmapped(&result, "misspelled"),
            resolved,
            "{query}: {:?}",
            result.grounding
        );
    }
}

/// An `or` that repeats its source in every branch, and the same query with the source in front.
const REPEATED_SOURCES: [[&str; 2]; 12] = [
    [
        "((#repo=scope_example E=EventA) or (#repo=scope_example E=EventB))",
        "#repo=scope_example (E=EventA or E=EventB)",
    ],
    [
        "((E=EventA #repo=scope_example) or (aid=x #repo=scope_example))",
        "#repo=scope_example (E=EventA or aid=x)",
    ],
    [
        "((#repo=scope_example #type=KindA E=EventA) or (#repo=scope_example #type=KindA E=EventB))",
        "#repo=scope_example #type=KindA (E=EventA or E=EventB)",
    ],
    [
        "((#repo=scope_example #type=KindA) or (#repo=scope_example #type=KindB E=EventB))",
        "#repo=scope_example (#type=KindA or (#type=KindB E=EventB))",
    ],
    [
        "((#type=KindA E=EventA) or (#type=KindA E=EventB))",
        "#type=KindA (E=EventA or E=EventB)",
    ],
    [
        "((#repo=scope_example (E=EventA or E=EventB)) or (#repo=scope_example aid=x))",
        "#repo=scope_example ((E=EventA or E=EventB) or aid=x)",
    ],
    [
        "(((#repo=scope_example E=EventA) or (#repo=scope_example E=EventB)) or (#repo=scope_example aid=x))",
        "#repo=scope_example (E=EventA or E=EventB or aid=x)",
    ],
    [
        "(#repo=scope_example or (#repo=scope_example E=EventA))",
        "#repo=scope_example (* or E=EventA)",
    ],
    [
        "#type=KindA | ((#repo=scope_example E=EventA) or (#repo=scope_example E=EventB))",
        "#type=KindA | #repo=scope_example (E=EventA or E=EventB)",
    ],
    [
        "#repo=scope_example | ((#type=KindA E=EventA) or (#type=KindA E=EventB))",
        "#repo=scope_example | #type=KindA (E=EventA or E=EventB)",
    ],
    [
        "((#repo=scope_example E!=EventA) or (#repo=scope_example E=EventA))",
        "#repo=scope_example (E!=EventA or E=EventA)",
    ],
    [
        "((#repo=elsewhere E=EventA) or (#repo=elsewhere E=EventB))",
        "#repo=elsewhere (E=EventA or E=EventB)",
    ],
];

#[test]
fn a_source_that_every_branch_repeats_counts_as_written_once() {
    let mut data = data();
    let mut other = data.sources[0].clone();
    data.sources[0]["selectors"]["type"] = json!("KindA");
    other["id"] = json!("env:source:KindB");
    other["selectors"]["type"] = json!("KindB");
    data.sources.push(other);
    data.fields.push(observation("env:source:KindB", "onlyB"));
    let pack = pack(data);
    let saved = saved_result("#event_simpleName=EventA saved=*", "saved");
    for forms in REPEATED_SOURCES {
        for read in ["misspelled", "aid", "onlyB", "saved"] {
            for require_observed in [false, true] {
                let [repeated, once] = forms.map(|filter| {
                    let filter = filter.replace("E=", "#event_simpleName=");
                    let filter = filter.replace("E!=", "#event_simpleName!=");
                    let result = app::check_with_evidence(
                        CheckRequest {
                            parameters: Default::default(),
                            schema_version: 1,
                            id: None,
                            query: format!("{filter} | {read}=* | count()"),
                            context: Context {
                                require_observed,
                                ..Context::default()
                            },
                        },
                        Some(&pack),
                        Some(app::GroundingEvidence {
                            query_observations: std::slice::from_ref(&saved),
                            ..pack_evidence(&pack, None)
                        }),
                    );
                    let findings = result.diagnostics.into_iter();
                    let findings: Vec<_> = findings.map(|d| [d.code, d.message]).collect();
                    // Some of the first forms also read the event.
                    let mut basis = result.grounding.basis;
                    basis.retain(|key, _| key.ends_with(&format!(":{read}")));
                    (result.outcome, findings, basis)
                });
                assert_eq!(repeated, once, "{} reads {read}", forms[0]);
            }
        }
    }
}

#[test]
fn an_or_keeps_unknown_fields_visible_across_branches() {
    let pack = pack(data());
    for (branches, compared) in [
        (
            "(#repo=scope_example EVENT_A) or (#repo=scope_example aid=x)",
            true,
        ),
        (
            "(#repo=scope_example EVENT_A) or (#repo=elsewhere aid=x)",
            true,
        ),
        (
            "(#repo=scope_example EVENT_A) or (#repo=scope_example aid=x) or aid=y",
            true,
        ),
        ("(#repo=scope_example EVENT_A) or aid=x", true),
        ("aid=x or (aid=x #repo=scope_example)", true),
        (
            "(#repo=scope_example EVENT_A) or (#repo!=scope_example aid=x)",
            false,
        ),
    ] {
        let branches = branches.replace("EVENT_", "#event_simpleName=Event");
        let result = check_ordinary(&format!("({branches}) | misspelled=*"), &pack, &[]);
        assert_eq!(
            reports_unmapped(&result, "misspelled"),
            compared,
            "{branches}: {:?}",
            result.grounding
        );
    }
    let repeated = "((#repo=scope_example EVENT_A) or (#repo=scope_example EVENT_C))";
    for filter in [
        repeated,
        &format!("case {{ {repeated}; #repo=scope_example (EVENT_A or EVENT_C) }}"),
    ] {
        let filter = filter.replace("EVENT_", "#event_simpleName=Event");
        for (event, admitted) in [("EventA", true), ("EventB", false)] {
            let saved = saved_result(&format!("#event_simpleName={event} host=*"), "host");
            let query = format!("{filter} | host=* | count()");
            assert_strict(&query, &pack, &saved, admitted);
        }
    }
}

#[test]
fn an_unresolved_event_still_limits_strict_checks_and_captures() {
    let mut data = data();
    data.sources[0]["relationship"] = json!({"record_kinds": [{
        "field": "#type", "values": ["KindA", "KindB"], "truncated": false
    }]});
    let pack = pack(data);
    let query = "#repo=scope_example #event_simpleName!=EventA | aid=* | count()";
    assert!(
        check_ordinary(query, &pack, &[])
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_RECORD_KIND_NOTICE")
    );
    assert_unresolved(query, &pack);
    let pipeline = cqlmatic::language::parser::parse(query).unwrap();
    assert!(
        app::query_input_fields(&pipeline, query, None)
            .iter()
            .any(|field| field.field == "aid" && field.uncertain_source)
    );
    assert!(app::unverified_leads(query).unwrap().is_empty());
    assert!(app::inventory_hints(query).unwrap().is_empty());
    assert_eq!(
        app::uncredited_observation_fields(query, &[]).unwrap(),
        ["#event_simpleName", "aid"]
    );
}

#[test]
fn a_filter_on_the_event_leaves_only_the_other_kinds_to_report() {
    let mut data = data();
    data.sources[0]["relationship"] = json!({"record_kinds": [
        {"field": "#type", "values": ["KindA", "KindB"], "truncated": false},
        {"field": "#event_simpleName", "values": ["EventA", "EventB"], "truncated": false},
    ]});
    let pack = pack(data);
    for (filter, names_the_event) in [
        ("", true),
        ("#event_simpleName!=EventA", false),
        ("NOT #event_simpleName=EventA", false),
        ("#event_simpleName=Event*", false),
        ("#event_simpleName=/^EventB/", false),
    ] {
        // A filter on a kind settles it, also behind filters that change no field.
        for before in ["", r#"test(aid != "x") |"#, r#""login" |"#] {
            let query = format!("#repo={REPO} {filter} | {before} #type=KindA | count()");
            assert!(
                !check_ordinary(&query, &pack, &[])
                    .diagnostics
                    .iter()
                    .any(|d| d.message.contains("(#type: ")),
                "{query}"
            );
        }
        let query = format!("#repo={REPO} {filter} | aid=* | count()");
        let kinds: Vec<_> = check_ordinary(&query, &pack, &[])
            .diagnostics
            .into_iter()
            .filter(|d| d.code == "CQL_RECORD_KIND_NOTICE")
            .map(|d| d.message)
            .collect();
        let named = |field| kinds.iter().any(|message| message.contains(field));
        assert!(named("(#type: "), "{query}: {kinds:?}");
        assert_eq!(
            named("(#event_simpleName: "),
            names_the_event,
            "{query}: {kinds:?}"
        );
    }
}

#[test]
fn alternatives_cannot_promote_a_single_source_specific_observation() {
    for (selector, field) in [
        ("type", "#type"),
        ("event_family", "#event_simpleName"),
        ("event_family", "#type"),
        ("sourcetype", "#type"),
    ] {
        let mut data = data();
        data.sources[0]["kind"] = json!("source");
        data.sources[0]["selectors"][selector] = json!("KindA");
        let pack = pack(data);
        for filter in [
            format!("{field}=*"),
            format!("({field}=KindA OR {field}=KindB)"),
        ] {
            let result = check(&format!("#repo={REPO} | {filter} | aid=*"), &pack);
            assert_eq!(
                result.outcome,
                Outcome::NeedsContext,
                "{selector}: {result:?}"
            );
            let basis = &result.grounding.basis["scope_example:*:aid"];
            if selector == "type" && filter.contains("OR") {
                assert!(basis.contains("source-specific observation"), "{basis}");
            } else {
                assert_eq!(basis, "query-supplied; not measured in selected pack");
            }
        }
    }
}

#[test]
fn parent_repo_evidence_is_used_without_combining_child_namespaces() {
    let mut data = data();
    let mut child = data.sources[0].clone();
    child["id"] = json!("env:source:KindA");
    child["kind"] = json!("source");
    child["relationship"] = json!({"parent_repo_id": SOURCE});
    child["selectors"]["type"] = json!("KindA");
    data.sources.push(child);
    data.fields.push(observation("env:source:KindA", "aid"));
    let pack = pack(data);
    let result = check("#repo=scope_example | #type=* | aid=*", &pack);
    assert_ready(&result);
    assert_eq!(result.grounding.basis["scope_example:*:aid"], OBSERVED);

    let mut data = pack.data.clone();
    data.fields
        .retain(|field| field["source_id"] != SOURCE || field["path"] != "aid");
    let mut other = data.sources[1].clone();
    other["id"] = json!("env:source:KindB");
    other["selectors"]["type"] = json!("KindB");
    data.sources.push(other);
    data.fields.push(observation("env:source:KindB", "aid"));
    let result = check("#repo=scope_example | #type=* | aid=*", &self::pack(data));
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert_eq!(
        result.grounding.basis["scope_example:*:aid"],
        "query-supplied; not measured in selected pack"
    );
}

#[test]
fn exact_type_selectors_keep_the_existing_namespace() {
    let mut data = data();
    data.sources[0]["selectors"]["type"] = json!("KindA");
    let pack = pack(data);
    for filter in ["#type=KindA", "#type=KindA | #event_simpleName=*"] {
        let result = check(&format!("#repo={REPO} | {filter} | aid=*"), &pack);
        assert_ready(&result);
        assert_eq!(result.grounding.basis["scope_example:KindA:aid"], OBSERVED);
    }
    let other = check("#repo=scope_example | #type=KindB | aid=*", &pack);
    assert_eq!(other.outcome, Outcome::NeedsContext);
}

#[test]
fn relaxed_source_restrictions_survive_branches_and_exact_type_narrowing() {
    let mut data = data();
    data.sources[0]["selectors"]["type"] = json!("KindA");
    let pack = pack(data);
    let result = check("#repo=scope_example | case { #type=*; * } | aid=*", &pack);
    assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    assert_eq!(
        result.grounding.basis["scope_example:*:aid"],
        "query-supplied; not measured in selected pack"
    );

    let mut data = pack.data.clone();
    data.sources[0]["selectors"]["event_family"] = json!("KindA");
    let result = check(
        "#repo=scope_example | #type=KindA | (#event_simpleName=KindA OR #event_simpleName=KindB) | aid=*",
        &self::pack(data),
    );
    assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    assert_eq!(
        result.grounding.basis["scope_example:KindA:aid"],
        "query-supplied; not measured in selected pack"
    );
}

#[test]
fn anchored_filters_preserve_missing_stale_and_tag_evidence_checks() {
    let query = "#repo=scope_example | #event_simpleName=* | aid=*";
    let mut missing = data();
    missing.fields.retain(|field| field["path"] != "aid");
    let result = check(query, &pack(missing));
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(
        result
            .grounding
            .missing
            .contains(&"scope_example:*:aid".into())
    );

    let mut stale = data();
    stale.provenance[0]["coverage_status"] = json!("stale");
    let result = check(query, &pack(stale));
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(
        result
            .grounding
            .stale
            .contains(&"scope_example:*:aid".into())
    );

    let mut ordinary_event_name = data();
    ordinary_event_name.fields[0]["is_tag"] = json!(false);
    let result = check(query, &pack(ordinary_event_name));
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(
        result
            .grounding
            .missing
            .contains(&"scope_example:*:#event_simpleName".into())
    );
}

#[test]
fn replacement_and_independent_subqueries_cannot_inherit_the_repo_anchor() {
    let pack = pack(data());
    for query in [
        "#repo=scope_example | readFile(\"synthetic.csv\") | #repo=scope_example #type=* aid=*",
        "#repo=scope_example | join({#type=* | aid=*}, field=aid)",
        "#repo=scope_example | join({#repo=other | #type=* | aid=*}, field=aid)",
        "#repo=scope_example | join({#repo=scope_example | #type=* | aid=*}, field=aid, view=other)",
    ] {
        let result = check(query, &pack);
        assert_eq!(result.validation.status, Acceptance::Accepted, "{result:?}");
        assert_eq!(result.outcome, Outcome::NeedsContext, "{query}: {result:?}");
    }
    assert_ready(&check(
        "#repo=scope_example | join({#repo=scope_example | #type=* | aid=*}, field=aid)",
        &pack,
    ));
}

#[test]
fn mixed_record_kind_policy_still_applies_to_anchored_discriminator_filters() {
    let mut data = data();
    data.sources[0]["relationship"] = json!({"record_kinds": [{
        "field": "#type", "values": ["KindA", "KindB"], "truncated": false
    }]});
    let pack = pack(data);
    let query = "#repo=scope_example | #type=* | aid=* | count()";
    let result = check(query, &pack);
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "CQL_RECORD_KIND_AMBIGUOUS")
    );
    assert_eq!(result.grounding.basis["scope_example:*:aid"], OBSERVED);
    assert_ready(&check(
        "#repo=scope_example | #type=* | aid=* | groupBy([#type], limit=max)",
        &pack,
    ));
}
fn pack_evidence<'a>(primary: &'a Pack, active: Option<&'a Pack>) -> app::GroundingEvidence<'a> {
    app::GroundingEvidence {
        environment: &primary.environment,
        active_pack: active,
        query_observations: &[],
        captured_observations: &[],
        capabilities: None,
        inventory: None,
    }
}

fn check_with_packs(query: &str, primary: &Pack, active: Option<&Pack>) -> Analysis {
    app::check_with_evidence(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: context(),
        },
        Some(primary),
        Some(pack_evidence(primary, active)),
    )
}

fn check_both(query: &str, pack: &Pack) -> [Analysis; 2] {
    [
        check(query, pack),
        check_with_packs(query, pack, Some(pack)),
    ]
}

fn add_scoped_field(data: &mut PackData, kind: &str, field: &str) {
    let id = format!("env:source:{kind}");
    let mut source = data.sources[0].clone();
    source["id"] = json!(id);
    source["kind"] = json!("source");
    source["selectors"] = json!({"repo":REPO,"type":kind,"sourcetype":kind});
    data.sources.push(source);
    data.fields.push(observation(&id, field));
}

#[test]
fn exact_repo_and_type_observations_resolve_overlapping_dataset_records() {
    let mut data = data();
    data.fields.push(observation(SOURCE, "#event.dataset"));
    add_scoped_field(&mut data, "logs", "#event.dataset");
    data.fields.push(observation("env:source:logs", "user"));
    for result in check_both("#repo=scope_example user=* | count()", &pack(data.clone())) {
        assert_ready(&result);
    }
    for result in check_both(
        "#repo=scope_example #event.dataset=example user=* | count()",
        &pack(data.clone()),
    ) {
        assert_eq!(result.outcome, Outcome::NeedsContext);
    }
    data.sources[0]["relationship"] = json!({"datasets":["archive"]});
    data.sources[1]["relationship"] = json!({"datasets":["example"]});
    let pack = pack(data);
    for query in [
        "#repo=scope_example #event.dataset=example user=* | count()",
        "#repo=scope_example #type=logs #event.dataset=example user=* | count()",
    ] {
        for result in check_both(query, &pack) {
            assert_ready(&result);
        }
    }
}

#[test]
fn ambiguity_names_the_competing_scopes() {
    let mut data = data();
    add_scoped_field(&mut data, "logs", "aid");
    add_scoped_field(&mut data, "other", "aid");
    data.fields
        .retain(|f| f["path"] != "aid" || f["source_id"] != SOURCE);
    let pack = pack(data);
    for result in check_both("#repo=scope_example aid=* | count()", &pack) {
        assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
        let basis = &result.grounding.basis["scope_example:*:aid"];
        assert!(
            basis.contains(r#"#type="logs""#) && basis.contains(r#"#type="other""#),
            "{basis}"
        );
        assert!(
            basis.ends_with("Narrow the query to one of these selectors, or measure the field at the query's own scope."),
            "{basis}"
        );
    }
}

#[test]
fn two_exact_namespace_variants_still_refuse() {
    let mut primary = data();
    primary.sources[0]["selectors"] = json!({"repo":REPO,"type":"logs","sourcetype":"logs"});
    let mut active = primary.clone();
    active.sources[0]["selectors"] = json!({"repo":REPO,"type":"logs"});
    let primary = pack(primary);
    let active = pack(active);
    let query = "#repo=scope_example #type=logs aid=* | count()";
    let result = check_with_packs(query, &primary, Some(&active));
    assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    let basis = &result.grounding.basis["scope_example:logs:aid"];
    assert!(
        basis.contains(r#"#repo="scope_example" #type="logs";"#),
        "{basis}"
    );
    assert!(basis.contains(r#"@sourcetype="logs""#), "{basis}");
    assert!(
        basis.ends_with(
            "Select the intended snapshot, or measure the field at the query's own scope."
        ),
        "{basis}"
    );
    assert_ready(&check_with_packs(query, &active, Some(&active)));
}

#[test]
fn pasted_strict_selector_keeps_the_full_type() {
    let mut data = data();
    data.fields.retain(|f| f["path"] != "aid");
    add_scoped_field(&mut data, "Windows", "aid");
    add_scoped_field(&mut data, "Windows Events", "aid");
    for source in &mut data.sources[1..] {
        source["selectors"]
            .as_object_mut()
            .unwrap()
            .remove("sourcetype");
    }
    let listed = data.fields.last_mut().unwrap();
    listed["evidence_kind"] = json!("documented");
    listed.as_object_mut().unwrap().remove("coverage");
    let pack = pack(data);
    for result in check_both("#repo=scope_example aid=* | count()", &pack) {
        assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
        let basis = &result.grounding.basis["scope_example:*:aid"];
        let (selectors, _) = basis.split_once("). ").unwrap();
        let (_, selectors) = selectors.split_once(" (").unwrap();
        let pasted = selectors
            .split("; ")
            .find(|s| s.contains("Windows Events"))
            .unwrap();
        let result = check(&format!("{pasted} aid=* | count()"), &pack);
        assert_eq!(
            result.outcome,
            Outcome::NeedsContext,
            "{pasted}: {result:?}"
        );
        assert_eq!(result.validation.status, Acceptance::Accepted);
        assert_eq!(
            result.grounding.basis["scope_example:Windows Events:aid"],
            "listed field namespace; population not measured"
        );
    }
    assert_ready(&check(
        "#repo=scope_example #type=Windows aid=* | count()",
        &pack,
    ));
}

#[test]
fn sourcetype_only_refusal_offers_snapshot_and_measurement_remedies() {
    let mut measured = data();
    measured.sources[0]["selectors"] = json!({"repo": REPO, "type": "logs"});
    let mut primary = measured.clone();
    primary.sources[0]["selectors"]["sourcetype"] = json!("vendor:a");
    let mut active = measured.clone();
    active.sources[0]["selectors"]["sourcetype"] = json!("vendor:b");
    let primary = pack(primary);
    let active = pack(active);
    let query = "#repo=scope_example #type=logs aid=* | count()";
    let result = check_with_packs(query, &primary, Some(&active));
    assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    let basis = &result.grounding.basis["scope_example:logs:aid"];
    assert_eq!(
        basis.split_once("). ").unwrap().1,
        "Select the intended snapshot, or measure the field at the query's own scope."
    );
    for selector in [r#"@sourcetype="vendor:a""#, r#"@sourcetype="vendor:b""#] {
        assert!(basis.contains(selector), "{basis}");
    }
    assert_ready(&check_with_packs(query, &active, Some(&active)));
    let measured = pack(measured);
    let result = check_with_packs(query, &measured, Some(&active));
    assert_ready(&result);
    assert_eq!(result.grounding.basis["scope_example:logs:aid"], OBSERVED);
}

#[test]
fn narrower_or_independent_selectors_do_not_resolve_ambiguity() {
    let repo_query = "#repo=scope_example aid=* | count()";
    let logs = json!({"repo": REPO, "type": "logs"});
    for (case, query, key, selectors, other) in [
        (
            "event family",
            repo_query,
            "scope_example:*:aid",
            json!({"repo": REPO, "event_family": "FileEvent"}),
            logs.clone(),
        ),
        (
            "sourcetype",
            repo_query,
            "scope_example:*:aid",
            json!({"repo": REPO, "sourcetype": "vendor:enriched"}),
            logs.clone(),
        ),
        (
            "repository",
            "#type=logs aid=* | count()",
            "*:logs:aid",
            logs,
            json!({"repo": "other_repo", "type": "logs", "event_family": "FileEvent"}),
        ),
    ] {
        let mut data = data();
        add_scoped_field(&mut data, "logs", "aid");
        data.sources[0]["selectors"] = selectors;
        data.sources[1]["selectors"] = other;
        let pack = pack(data);
        for result in check_both(query, &pack) {
            assert_eq!(result.outcome, Outcome::NeedsContext, "{case}: {result:?}");
            assert!(
                result.grounding.basis[key]
                    .starts_with("multiple source-specific observations; not interchangeable"),
                "{case}: {result:?}"
            );
        }
    }
}

#[test]
fn different_active_event_family_cannot_override_matching_primary_evidence() {
    let mut primary = data();
    primary.sources[0]["selectors"] =
        json!({"repo": REPO, "type": "logs", "event_family": "FileEvent"});
    let mut active = primary.clone();
    active.sources[0]["selectors"]["event_family"] = json!("ProcessEvent");
    let result = check_with_packs(
        "#repo=scope_example #type=logs #event_simpleName=FileEvent aid=* | count()",
        &pack(primary),
        Some(&pack(active)),
    );
    assert_ready(&result);
    assert_eq!(result.grounding.basis["scope_example:logs:aid"], OBSERVED);
}

#[test]
fn selected_pack_measurement_at_a_different_scope_is_named() {
    let active = pack(data());
    let mut narrow = data();
    narrow.sources[0]["selectors"]["type"] = json!("logs");
    let query = "#repo=scope_example aid=* | count()";
    let result = check_with_packs(query, &pack(narrow), Some(&active));
    assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    assert_eq!(
        result.grounding.basis["scope_example:*:aid"],
        "The selected pack measures this field at a different scope. See the field record at the query's scope in the inventory's active pack."
    );
    assert_ready(&check_with_packs(query, &active, Some(&active)));
}

#[test]
fn exact_scalar_namespace_cannot_borrow_narrow_array() {
    let mut data = data();
    data.fields.push(observation(SOURCE, "parts[]"));
    let exact_only = pack(data.clone());
    add_scoped_field(&mut data, "logs", "parts[]");
    let array = data.fields.last_mut().unwrap();
    array["data_type"] = json!("array");
    array["is_array"] = json!(true);
    let mixed = pack(data);
    let query = r#"#repo=scope_example | array:length("parts[]")"#;
    let result = check_with_packs(query, &mixed, None);
    let control = check(query, &exact_only);
    assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    assert_eq!(result.grounding.basis, control.grounding.basis);
}

#[test]
fn exact_documented_active_namespace_cannot_borrow_narrow_primary_measurement() {
    let mut documented = data();
    let field = documented
        .fields
        .iter_mut()
        .find(|f| f["path"] == "aid")
        .unwrap();
    field["evidence_kind"] = json!("documented");
    field.as_object_mut().unwrap().remove("coverage");
    let active = pack(documented);
    let mut narrow = data();
    narrow.sources[0]["selectors"]["type"] = json!("logs");
    let narrow = pack(narrow);
    let query = "#repo=scope_example aid=* | count()";
    assert_ready(&check(query, &narrow));
    let result = check_with_packs(query, &narrow, Some(&active));
    assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    assert_eq!(
        result.grounding.basis["scope_example:*:aid"],
        "The selected pack measures this field at a different scope. See the field record at the query's scope in the inventory's active pack."
    );
}

#[test]
fn exact_namespace_keeps_stale_negative_and_measured_absent_outcomes() {
    let query = "#repo=scope_example aid=* | count()";
    for condition in ["stale", "negative", "measured-absent"] {
        let mut data = data();
        match condition {
            "stale" => data.sources[0]["inventory_status"] = json!("stale"),
            "negative" => data.fields[1]["coverage"]["observed"] = json!(false),
            "measured-absent" => {
                data.fields.remove(1);
                let window = json!("2025-12-31T00:00:00Z/2026-01-01T00:00:00Z");
                data.sources[0]["evidence"]["measured_fields"] = json!(["aid"]);
                data.sources[0]["evidence"]["observation_window"] = window.clone();
                data.provenance[0]["observation_window"] = window;
            }
            _ => unreachable!(),
        }
        let exact = pack(data.clone());
        add_scoped_field(&mut data, "logs", "aid");
        data.sources[1]["inventory_status"] = json!("observed-only");
        let mixed = pack(data);
        let control = check_with_packs(query, &exact, Some(&exact));
        let result = check_with_packs(query, &mixed, Some(&mixed));
        assert_eq!(
            result.outcome,
            Outcome::NeedsContext,
            "{condition}: {result:?}"
        );
        assert_eq!(
            result.grounding.basis["scope_example:*:aid"],
            control.grounding.basis["scope_example:*:aid"],
            "{condition}"
        );
        if condition != "measured-absent" {
            let result = check(query, &mixed);
            assert_eq!(
                result.outcome,
                Outcome::NeedsContext,
                "{condition}: {result:?}"
            );
            assert_eq!(result.grounding.basis, check(query, &exact).grounding.basis);
        }
    }
}

#[test]
fn evidence_from_a_source_with_a_named_event_counts_when_the_filters_let_the_event_pass() {
    let mut data = data();
    data.sources[0]["selectors"] = json!({"repo": REPO, "type": "logs", "event_family": "ProcB"});
    // Filters on the event select sources when the map lists the event names of any source.
    data.sources.push(json!({
        "id": "env:repo:other_repo",
        "kind": "repo",
        "name": "other_repo",
        "inventory_status": "observed-only",
        "selectors": {"repo": "other_repo", "type": "logs"},
        "relationship": {"record_kinds": [
            {"field": "#event_simpleName", "values": ["ProcA", "ProcB"], "truncated": false}
        ]},
        "evidence": {"observed": true},
        "provenance_ids": ["prov:synthetic"]
    }));
    let pack = pack(data);
    let excluded = "No mapped source matches these filters.";
    let open = "The map cannot confirm the tag filters for #repo=scope_example #type=logs.";
    for (filter, basis) in [
        ("#event_simpleName=ProcB", OBSERVED),
        ("#event_simpleName!=ProcA", OBSERVED),
        ("!in(#event_simpleName, values=[ProcA])", OBSERVED),
        ("in(#event_simpleName, values=[ProcA, ProcB])", OBSERVED),
        ("#event_simpleName=ProcB #Vendor!=x", OBSERVED),
        ("#event_simpleName!=ProcA #Vendor!=x", OBSERVED),
        ("#event_simpleName=ProcA", excluded),
        ("#event_simpleName!=ProcB", excluded),
        ("in(#event_simpleName, values=[ProcA])", excluded),
        ("!in(#event_simpleName, values=[ProcB])", excluded),
        ("#event_simpleName!=ProcB #Vendor!=x", excluded),
        // An arm of a match drops the events that it matches.
        (
            "#event_simpleName match { ProcA => false; * => * }",
            OBSERVED,
        ),
        (
            "#event_simpleName match { ProcB => false; * => * }",
            excluded,
        ),
        ("#event_simpleName=/^ProcA$/", open),
        ("#event_simpleName=/^ProcA$/ #Vendor!=x", open),
    ] {
        let query = format!("#repo={REPO} #type=logs | {filter} | aid=* | count()");
        let result = check(&query, &pack);
        assert_ne!(result.outcome, Outcome::Invalid, "{filter}: {result:?}");
        let found = &result.grounding.basis["scope_example:logs:aid"];
        assert!(found.starts_with(basis), "{filter}: {found}");
    }
}

#[test]
fn a_misspelled_event_is_compared_with_the_event_that_the_source_names() {
    let mut data = data();
    data.sources[0]["selectors"]["event_family"] = json!("ProcA");
    let mut other = data.sources[0].clone();
    other["id"] = json!("env:repo:other_example");
    other["selectors"] = json!({"repo": "other_example"});
    other["relationship"] = json!({"record_kinds": [
        {"field": "#event_simpleName", "values": ["LoginA"], "truncated": false}
    ]});
    data.sources.push(other);
    let pack = pack(data);
    for (event, listed) in [("Proca", false), ("ProcA", true)] {
        let query = format!("#repo={REPO} #event_simpleName={event} | aid=* | count()");
        let result = check_ordinary(&query, &pack, &[]);
        let found = result.diagnostics.iter().any(|d| {
            d.message
                == format!(
                    "The map does not list #event_simpleName={event}. Check the spelling against ProcA."
                )
        });
        assert_eq!(found, !listed, "{query}: {result:?}");
    }
}

#[test]
fn filters_that_leave_out_every_listed_value_leave_no_evidence() {
    let mut data = data();
    data.sources[0]["relationship"] = json!({"record_kinds": [
        {"field": "#event_simpleName", "values": ["EventA"], "truncated": false},
        {"field": "#Vendor", "values": ["acme", "other"], "truncated": false},
        {"field": "#Cut", "values": ["one"], "truncated": true},
    ]});
    let pack = pack(data);
    let basis = |filters: &str| {
        let query = format!("#repo={REPO} | {filters} | aid=* | count()");
        let result = check(&query, &pack);
        assert_ne!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        result.grounding.basis["scope_example:*:aid"].clone()
    };
    for (filters, tag) in [
        ("#event_simpleName!=EventA", "#event_simpleName"),
        ("NOT #event_simpleName=EventA", "#event_simpleName"),
        (
            "!in(#event_simpleName, values=[EventA])",
            "#event_simpleName",
        ),
        (
            "#event_simpleName match { EventA => false; * => * }",
            "#event_simpleName",
        ),
        ("#Vendor!=acme | #Vendor!=other", "#Vendor"),
        ("#Vendor=ac* | #Vendor!=acme", "#Vendor"),
        // Each filter lets a listed value through, and both together let none.
        (
            "in(#Vendor, values=[acme, new]) | in(#Vendor, values=[other, new])",
            "#Vendor",
        ),
        (
            "#Vendor=ac* | in(#Vendor, values=[OTHER], ignoreCase=true)",
            "#Vendor",
        ),
        // The filter on the other tag passes a listed value.
        (
            "#Vendor=acme | #event_simpleName!=EventA",
            "#event_simpleName",
        ),
        (
            "NOT (#repo=scope_example and #event_simpleName=EventA)",
            "#event_simpleName",
        ),
        (
            "#Vendor match { acme => false; other => false; * => * }",
            "#Vendor",
        ),
        (
            "(#Vendor!=acme and #Vendor!=other) or #event_simpleName!=EventA",
            "#Vendor",
        ),
    ] {
        assert_eq!(
            basis(filters),
            format!(
                "These filters leave out every value that the map lists for {tag} in #repo={REPO}."
            ),
            "{filters}"
        );
    }
    for filters in [
        "#Vendor!=acme",
        "#Vendor!=acme or #event_simpleName!=EventA",
        "in(#Vendor, values=[acme, new]) | in(#Vendor, values=[acme, other])",
        "#Vendor match { acme => false; * => * }",
        // The map does not have all values of this tag.
        "#Cut!=one",
        "#Vendor=/^ac/ | #Vendor!=acme",
        // A case drops nothing with false.
        "case { #event_simpleName=EventA | false; * }",
        "case { #event_simpleName!=EventA | false; * }",
    ] {
        assert_eq!(basis(filters), OBSERVED, "{filters}");
    }
}

#[test]
fn a_source_whose_listed_values_are_all_left_out_supports_no_field() {
    let filters = "in(#Vendor, values=[acme, new]) | in(#Vendor, values=[other, new])";
    let query = format!("{filters} | aid=* | count()");
    // `new` passes both filters. Only the second source has it.
    for (vendors, has_aid, ready) in [
        (["new", "acme"], true, true),
        (["new", "acme"], false, false),
        (["acme", "other"], true, false),
    ] {
        let mut data = data();
        let list = |vendors: [&str; 2]| json!({"record_kinds": [{"field": "#Vendor", "values": vendors, "truncated": false}]});
        data.sources[0]["relationship"] = list(["acme", "other"]);
        let mut other = data.sources[0].clone();
        other["id"] = json!("env:repo:other_example");
        other["selectors"] = json!({"repo": "other_example"});
        other["relationship"] = list(vendors);
        data.sources.push(other);
        for source in [SOURCE, "env:repo:other_example"] {
            data.fields.push(observation(source, "#Vendor"));
        }
        if has_aid {
            data.fields
                .push(observation("env:repo:other_example", "aid"));
        }
        let result = check(&query, &pack(data));
        assert_eq!(
            result.outcome == Outcome::Ready,
            ready,
            "{vendors:?}: {result:?}"
        );
        let reason = "These filters leave out every value that the map lists for #Vendor in \
                      #repo=other_example; #repo=scope_example.";
        let named = result.grounding.basis.values().any(|basis| basis == reason);
        assert_eq!(
            named,
            vendors == ["acme", "other"],
            "{vendors:?}: {result:?}"
        );
    }
}

/// A complete list with another value confirms an exclusion, and so does an empty one: events without
/// the tag pass it. A source that lists only excluded values does not count beside another source.
#[test]
fn a_complete_list_settles_an_exclusion() {
    const OTHER: &str = "env:repo:other_example";
    let two = |first: Value, second: Value, holders: &[&str]| {
        let mut data = data();
        let mut other = data.sources[0].clone();
        other["id"] = json!(OTHER);
        other["selectors"] = json!({"repo": "other_example"});
        data.sources.push(other);
        data.fields
            .retain(|field| field["path"] == "event_simpleName");
        data.fields
            .extend(holders.iter().map(|id| observation(id, "aid")));
        for (source, list) in data.sources.iter_mut().zip([first, second]) {
            let id = source["id"].as_str().unwrap();
            if list["values"] != json!([]) {
                data.fields.push(observation(id, "#Vendor"));
            }
            source["relationship"] = json!({"record_kinds": [list]});
        }
        pack(data)
    };
    let list = |values: &[&str]| json!({"field": "#Vendor", "values": values, "truncated": false});
    let cut = json!({"field": "#Vendor", "values": ["acme", "other"], "truncated": true});
    let both = [SOURCE, OTHER];
    for exclusion in [
        "#Vendor!=acme",
        "NOT #Vendor=acme",
        "!in(#Vendor, values=[acme])",
        "!in(#Vendor, values=[ACME], ignoreCase=true)",
        "#Vendor match { acme => false; * => * }",
    ] {
        for (first, second, holders, ready) in [
            (list(&["acme", "other"]), list(&["other"]), &both[..], true),
            (list(&[]), list(&["acme", "other"]), &both, true),
            (list(&["acme"]), list(&["acme", "other"]), &both, true),
            (list(&["acme"]), list(&["other"]), &both[1..], true),
            // No event of the other source has the tag, and all of them pass.
            (list(&["acme"]), list(&[]), &both[1..], true),
            // The map saw the field only in events that the filter drops.
            (list(&["acme"]), list(&["other"]), &both[..1], false),
            (list(&["acme"]), list(&["acme"]), &both, false),
            // The list can lack a value.
            (cut.clone(), list(&["other"]), &both, false),
        ] {
            let lists = format!("{} {}", first["values"], second["values"]);
            let query = format!("{exclusion} | aid=* | count()");
            let result = check(&query, &two(first, second, holders));
            assert_eq!(
                result.outcome == Outcome::Ready,
                ready,
                "{query} with {lists}: {result:?}"
            );
        }
    }
    // A search for the missing value would not help.
    let result = check(
        "#Vendor!=acme | count()",
        &two(list(&["acme"]), list(&["acme"]), &both),
    );
    assert_eq!(
        result.grounding.basis["*:*:#Vendor"],
        "These filters leave out every value that the map lists for #Vendor in \
         #repo=other_example; #repo=scope_example."
    );
    // The filters count together, and an output needs a source that has the tag.
    let map = two(list(&["acme"]), list(&[]), &both);
    for (query, ready) in [
        ("#Vendor=a* #Vendor!=acme | count()", false),
        ("#Vendor=a* | #Vendor!=acme | count()", false),
        ("#Vendor=* | #Vendor!=acme | count()", false),
        ("#Vendor!=acme | groupBy([#Vendor])", false),
        // Only a comparison tests the tag. Each of these needs an event that has it.
        (
            "#Vendor!=acme | wildcard(field=#Vendor, pattern=\"a*\") | count()",
            false,
        ),
        (
            "#Vendor!=acme | regex(\"^a\", field=#Vendor, strict=true) | count()",
            false,
        ),
        ("#Vendor!=acme | kind := lower(#Vendor) | count()", false),
        ("#Vendor!=acme | selectLast([#Vendor])", false),
        ("#Vendor!=acme | bucket(field=#Vendor)", false),
        (
            "#Vendor!=acme | own := if(in(#Vendor, values=[acme]), then=1, else=0) | count()",
            false,
        ),
        ("#Vendor!=acme | count()", true),
        ("#Vendor=a* #Vendor!=other | count()", true),
    ] {
        let result = check(query, &map);
        assert_eq!(
            result.outcome == Outcome::Ready,
            ready,
            "{query} {result:?}"
        );
    }
    // Nothing is known about the tag in the other source, or its list can lack a value.
    let open = json!({"field": "#Vendor", "values": [], "truncated": true});
    for other in [open, cut] {
        let result = check(
            "case { #Vendor!=acme; * } | count()",
            &two(list(&["acme"]), other, &both),
        );
        assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    }
    // An alternative counts by its own filters if the search finds an event that the map lists.
    let map = two(list(&["acme"]), list(&["other"]), &both[1..]);
    let all = "in(#Vendor, values=[acme, other])";
    for (query, ready) in [
        (
            "case { #Vendor!=acme | aid=*; #Vendor!=other } | count()".into(),
            true,
        ),
        (format!("case {{ {all}; !{all} }} | count()"), true),
        // Only events that the map does not know reach this read of the field.
        (format!("case {{ {all}; !{all} | aid=x }} | count()"), false),
        (format!("case {{ !{all}; #Vendor!=* }} | count()"), false),
        // The copy of the field needs an event that the exclusion in front of it keeps.
        (
            format!("#Vendor=* | case {{ !{all} | kind := #Vendor; * }} | count()"),
            false,
        ),
        (
            format!("#Vendor=* | case {{ !{all} | kind := lower(#Vendor); * }} | count()"),
            false,
        ),
        (
            format!("#Vendor=* | case {{ !{all} | kind := \"new\"; * }} | count()"),
            true,
        ),
        // A value that no filter names, such as `ab`, can still match both patterns.
        (
            "#Vendor=* | case { #Vendor=a* #Vendor=*b | kind := #Vendor; * } | count()".into(),
            false,
        ),
        // Whether this name is a pattern is open.
        ("#Vendor!=\"acm?\" | count()".into(), false),
    ] {
        let result = check(&query, &map);
        assert_eq!(
            result.outcome == Outcome::Ready,
            ready,
            "{query} {result:?}"
        );
    }
}

#[test]
fn a_type_that_the_filters_leave_out_does_not_mix_with_the_others() {
    const OTHER: &str = "env:repo:other_example";
    let mut data = data();
    let mut other = data.sources[0].clone();
    other["id"] = json!(OTHER);
    data.sources.push(other);
    let kinds = [
        (REPO, "web", vec!["acme", "beta"]),
        ("other_example", "fw", vec!["acmeCloud"]),
    ];
    for (source, (repo, kind, values)) in data.sources.iter_mut().zip(kinds) {
        source["selectors"] = json!({"repo": repo, "type": kind});
        let list = json!({"field": "#Vendor", "values": values, "truncated": false});
        source["relationship"] = json!({"record_kinds": [list]});
    }
    for source in [SOURCE, OTHER] {
        data.fields.push(observation(source, "#Vendor"));
    }
    data.fields.push(observation(OTHER, "aid"));
    let pack = pack(data);
    let repos = format!("in(#repo, values=[{REPO}, other_example])");
    for (filters, mixed) in [
        ("#Vendor=acme* #Vendor!=acme", false),
        ("#Vendor=acme*", true),
        ("#Vendor!=acme", true),
    ] {
        let query = format!("{repos} | {filters} | aid=* | count()");
        let result = check(&query, &pack);
        let found = |d: &Diagnostic| d.code == "CQL_RECORD_KIND_AMBIGUOUS";
        assert_eq!(result.diagnostics.iter().any(found), mixed, "{query}");
        assert_eq!(result.outcome == Outcome::Ready, !mixed, "{result:?}");
    }
}

#[test]
fn an_exclusion_does_not_need_the_source_type_or_the_same_event_in_every_arm() {
    let mut data = data();
    data.sources[0]["selectors"]["type"] = json!("web");
    data.sources[0]["relationship"] = json!({"record_kinds": [
        {"field": "#event_simpleName", "values": ["EventA"], "truncated": false},
        {"field": "#Vendor", "values": ["acme", "other"], "truncated": false},
    ]});
    data.fields.push(observation(SOURCE, "#Vendor"));
    let pack = pack(data);
    for (filters, ready) in [
        ("#Vendor!=acme", true),
        (
            "#Vendor!=acme | case { #event_simpleName=EventA | aid=x; * | aid=y }",
            true,
        ),
        (
            "case { #event_simpleName=EventA | aid=x; * | aid=y } | #Vendor!=acme",
            true,
        ),
        // The map does not compare a regex with its lists.
        ("#Vendor!=/^acme/", false),
    ] {
        let query = format!("#repo={REPO} | {filters} | aid=* | count()");
        let result = check(&query, &pack);
        assert_eq!(
            result.outcome == Outcome::Ready,
            ready,
            "{query}: {result:?}"
        );
    }
}

#[test]
fn an_alternative_that_excludes_every_listed_value_does_not_stop_the_query() {
    let mut data = data();
    data.sources[0]["relationship"] = json!({"record_kinds": [
        {"field": "#Vendor", "values": ["acme"], "truncated": false},
    ]});
    data.fields.push(observation(SOURCE, "#Vendor"));
    let pack = pack(data);
    for (filters, ready) in [
        ("#Vendor!=acme or aid=x", true),
        ("case { !in(#Vendor, values=[acme]); aid=x }", true),
        ("NOT (#Vendor=acme and NOT aid=x)", true),
        (
            "case { #Vendor!=acme | kind := \"new\"; * | kind := \"known\" }",
            true,
        ),
        (
            "case { #Vendor=acme | kind := 1; #Vendor!=acme | kind := 2 }",
            true,
        ),
        ("#Vendor!=acme", false),
        // Only events that the map does not know reach this read of the field.
        ("(#Vendor!=acme and aid=y) or #Vendor=acme", false),
        // The map has all values, and this one is not among them.
        ("#Vendor=acne or aid=x", false),
    ] {
        let query = format!("#repo={REPO} | {filters} | aid=* | count()");
        let result = check(&query, &pack);
        assert_eq!(
            result.outcome == Outcome::Ready,
            ready,
            "{query}: {result:?}"
        );
    }
}

#[test]
fn an_alternative_that_no_event_can_reach_needs_no_evidence() {
    let mut data = data();
    data.sources[0]["relationship"] = json!({"record_kinds": [
        {"field": "#event_simpleName", "values": ["EventA", "EventB"], "truncated": false},
        {"field": "#Vendor", "values": ["acme", "other"], "truncated": false},
    ]});
    data.fields.push(observation(SOURCE, "#Vendor"));
    let pack = pack(data);
    let (event, two) = (
        "#event_simpleName",
        "in(#event_simpleName, values=[EventA, New])",
    );
    let arms = format!("case {{ {event}=EventB | aid=x; {event}=EventA | aid=y }}");
    for (filters, ready) in [
        (format!("{two} | {arms}"), true),
        (
            format!("{two} | {event} match {{ EventB => aid=x; EventA => aid=y }}"),
            true,
        ),
        (
            format!("({event}=EventB and #Vendor=acme) or #Vendor=other | {event}=EventA"),
            true,
        ),
        (format!("{event}!=EventB | {arms}"), true),
        (format!("{event}=*A | {arms}"), true),
        (
            format!("in({event}, values=[eventa], ignoreCase=true) | {arms}"),
            true,
        ),
        // An event can reach this one. The map does not have it.
        (
            format!("{two} | case {{ in({event}, values=[EventB, New]) | aid=x; * | aid=y }}"),
            false,
        ),
        // No event passes the whole query.
        (format!("{two} | in({event}, values=[EventB, Old])"), false),
        (
            format!("{two} | kind := 1 | in({event}, values=[EventB, Old])"),
            false,
        ),
        (format!("{two} | {event}!=New | {event}!=EventA"), false),
    ] {
        let query = format!("#repo={REPO} | {filters} | aid=* | count()");
        let result = check(&query, &pack);
        assert_eq!(
            result.outcome == Outcome::Ready,
            ready,
            "{query}: {result:?}"
        );
    }
}

#[test]
fn a_newer_saved_result_adds_its_event_to_the_list_of_the_map() {
    let saved = saved_result("#event_simpleName=EventB host=*", "host");
    // The saved search ends on 2026-01-02. The date of an undated list is that of the map.
    for (window, newer) in [
        (Some("2025-12-30T00:00:00Z/2025-12-31T00:00:00Z"), true),
        (None, false),
    ] {
        let mut data = data();
        for dated in [&mut data.sources[0]["evidence"], &mut data.provenance[0]] {
            dated["observation_window"] = json!(window);
        }
        data.sources[0]["relationship"] = json!({"record_kinds": [
            {"field": "#event_simpleName", "values": ["EventA"], "truncated": false}
        ]});
        let pack = pack(data);
        for (filters, found) in [
            ("#event_simpleName=EventB", newer),
            ("#event_simpleName!=EventA", newer),
            ("#event_simpleName match { EventA => false; * => * }", newer),
            ("#event_simpleName=EventC", false),
            ("#event_simpleName=EventA", false),
        ] {
            let query = format!("#repo={REPO} | {filters} | host=* | count()");
            assert_strict(&query, &pack, &saved, found);
        }
        // The map saw this field, but not in such an event.
        let query = format!("#repo={REPO} | #event_simpleName=EventB | aid=* | count()");
        assert_strict(&query, &pack, &saved, false);
        for (event, listed) in [("EventA", true), ("EventB", newer), ("EventC", false)] {
            let query = format!("#repo={REPO} #event_simpleName={event} | count()");
            let result = check_ordinary(&query, &pack, std::slice::from_ref(&saved));
            let unlisted = format!("The map does not list #event_simpleName={event}.");
            let mut messages = result.diagnostics.iter().map(|d| &d.message);
            assert_eq!(
                !messages.any(|m| m.starts_with(&unlisted)),
                listed,
                "{query}: {result:?}"
            );
        }
    }
}

#[test]
fn a_newer_result_of_the_same_query_overrules_the_lists_of_the_map() {
    // The saved search ends on 2026-01-02. The date of an undated list is that of the map.
    for (window, newer) in [
        (Some("2025-12-30T00:00:00Z/2025-12-31T00:00:00Z"), true),
        (None, false),
    ] {
        let mut data = data();
        for dated in [&mut data.sources[0]["evidence"], &mut data.provenance[0]] {
            dated["observation_window"] = json!(window);
        }
        data.sources[0]["relationship"] = json!({"record_kinds": [
            {"field": "#event_simpleName", "values": ["EventA"], "truncated": false},
            {"field": "#Vendor", "values": ["acme"], "truncated": false},
        ]});
        data.fields.push(observation(SOURCE, "#Vendor"));
        let pack = pack(data);
        for filters in [
            "#Vendor=other",
            "#Vendor!=acme",
            "#Vendor=a* #Vendor!=acme",
            "#event_simpleName=EventA #Vendor=other",
            "#event_simpleName!=EventA",
        ] {
            // The row has the host, and no column for the tag.
            let saved = saved_result(&format!("{filters} host=*"), "host");
            let query = format!("#repo={REPO} {filters} host=*");
            assert_strict(&query, &pack, &saved, newer);
            assert_strict(&format!("{query} | count()"), &pack, &saved, false);
        }
        // The map does not know this tag.
        let saved = saved_result("#Other=x #Vendor!=acme host=*", "host");
        let query = format!("#repo={REPO} #Other=x #Vendor!=acme host=*");
        assert_strict(&query, &pack, &saved, false);
    }
}

#[test]
fn a_match_arm_that_ends_in_false_leaves_its_source_out() {
    let mut data = data();
    let mut other = data.sources[0].clone();
    other["id"] = json!("env:repo:other_example");
    other["name"] = json!("other_example");
    other["selectors"]["repo"] = json!("other_example");
    data.sources.push(other);
    data.fields
        .push(observation("env:repo:other_example", "dst"));
    let pack = pack(data);
    for (filters, found) in [
        ("#repo!=other_example", false),
        ("#repo match { other_example => false; * => * }", false),
        ("#repo match { scope_example => *; * => false }", false),
        ("#repo match { scope_example => false; * => * }", true),
        ("case { #repo=other_example | false; * }", true),
    ] {
        let query = format!("{filters} | dst=* | count()");
        let mut basis = check(&query, &pack).grounding.basis.into_iter();
        let (_, basis) = basis.find(|(key, _)| key.ends_with(":dst")).unwrap();
        assert_eq!(basis == OBSERVED, found, "{query}: {basis}");
    }
}

#[test]
fn contradictory_literal_event_family_does_not_supply_grounding() {
    let mut data = data();
    data.sources[0]["selectors"]["event_family"] = json!("ProcessEvent");
    let pack = pack(data);
    let result_key = "scope_example:*:aid";
    for result in check_both(
        "#repo=scope_example #event_simpleName=FileEvent aid=* | count()",
        &pack,
    ) {
        assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
        assert_eq!(
            result.grounding.basis[result_key],
            "query-supplied; not measured in selected pack"
        );
    }
    for result in check_both(
        "#repo=scope_example #event_simpleName=ProcessEvent aid=* | count()",
        &pack,
    ) {
        assert_ready(&result);
        assert_eq!(result.grounding.basis[result_key], OBSERVED);
    }
    for (name, outcome) in [
        ("FileEvent", Outcome::NeedsContext),
        ("ProcessEvent", Outcome::Ready),
    ] {
        let result = app::generate(
            GenerateRequest {
                schema_version: 1,
                id: None,
                input: GenerateInput::Recipe {
                    request: Recipe::CountEvents {
                        source: Scope {
                            repo: Some(REPO.into()),
                            event: Some(name.into()),
                            ..Scope::default()
                        },
                        filters: vec![Predicate::Exists {
                            field: "aid".into(),
                            present: true,
                        }],
                    },
                },
                context: context(),
            },
            Some(&pack),
        );
        assert_eq!(result.outcome, outcome, "{result:?}");
        assert_eq!(result.query.is_some(), outcome == Outcome::Ready);
    }
}

#[test]
fn nonliteral_and_unrestricted_event_queries_keep_their_basis() {
    let pack = pack(family_data("ProcessEvent"));
    for (filter, outcome, basis) in [
        ("", Outcome::Ready, OBSERVED),
        (
            r##"case { in(#event_simpleName, values=["FileEvent"]); in(#event_simpleName, values=["NetworkEvent"]) } | "##,
            Outcome::Ready,
            OBSERVED,
        ),
        (
            r##"!in(field="#event_simpleName", values=["ProcessEvent"]) | "##,
            Outcome::Ready,
            OBSERVED,
        ),
        (
            "#event_simpleName=/^FileEvent$/ | ",
            Outcome::NeedsContext,
            "source or field selection unresolved; unverified",
        ),
        (
            "#event_simpleName!=ProcessEvent | ",
            Outcome::NeedsContext,
            "source or field selection unresolved; unverified",
        ),
    ] {
        let query = format!("#repo=scope_example | {filter}item=* | count()");
        for result in check_both(&query, &pack) {
            assert_eq!(result.outcome, outcome, "{query}: {result:?}");
            assert_eq!(
                result.grounding.basis["scope_example:*:item"], basis,
                "{query}"
            );
        }
    }
}

fn measured_array_field(path: &str) -> Value {
    let mut row = observation(SOURCE, path);
    row["data_type"] = json!("unknown");
    row["is_array"] = Value::Null;
    row["provenance_ids"] = json!(["prov:population"]);
    row
}

fn population_data() -> PackData {
    let mut data = data();
    let mut population = data.provenance[0].clone();
    population["id"] = json!("prov:population");
    data.provenance.push(population);
    data
}

#[test]
fn measured_array_members_ground_strict_reads() {
    let mut data = population_data();
    data.fields
        .extend(["tags[]", "items[2]", "items[0]"].map(measured_array_field));
    for reverse in [false, true] {
        if reverse {
            data.fields.reverse();
        }
        let pack = pack(data.clone());
        for (call, field) in [
            (r#"array:contains(array="tags[]", value="x")"#, "tags[]"),
            (r#"split(field="items")"#, "items[]"),
        ] {
            for result in check_both(&format!("#repo=scope_example | {call}"), &pack) {
                assert_ready(&result);
                assert_eq!(
                    result.grounding.basis[&format!("scope_example:*:{field}")],
                    OBSERVED
                );
            }
        }
    }
}

fn family_data(family: &str) -> PackData {
    let mut data = data();
    add_scoped_field(&mut data, "logs", "item");
    data.sources[1]["selectors"]["event_family"] = json!(family);
    data
}

#[test]
fn literal_event_membership_constrains_every_read_in_its_filter_block() {
    let pack = pack(family_data("Process"));
    for (filter, allowed) in [
        (r#"in(#event_simpleName,values=["File"])"#, false),
        (r#"in(#event_simpleName,values=["File","Network"])"#, false),
        (r#"in(#event_simpleName,values=["File","Process"])"#, true),
        (
            r#"in(#event_simpleName,values=["process"],ignoreCase=false)"#,
            false,
        ),
        (
            r#"in(#event_simpleName,values=["prOcess"],ignoreCase=true)"#,
            true,
        ),
        (
            r#"in(#event_simpleName,values=["file"],ignoreCase="true")"#,
            false,
        ),
        (
            r#"in(#event_simpleName,values=["File","Process"]) | in(#event_simpleName,values=["File"])"#,
            false,
        ),
        (
            r#"in(#event_simpleName,values=["File","Process"]) | #event_simpleName=File"#,
            false,
        ),
        (
            r#"in(#event_simpleName,values=["File","Process"]) | #event_simpleName="Nétwork""#,
            false,
        ),
    ] {
        for block in [format!("item=* | {filter}"), format!("{filter} | item=*")] {
            for result in check_both(&format!("#repo=scope_example | {block} | count()"), &pack) {
                assert_eq!(
                    result.outcome,
                    if allowed {
                        Outcome::Ready
                    } else {
                        Outcome::NeedsContext
                    },
                    "{block}: {result:?}"
                );
                assert_eq!(
                    result.grounding.basis["scope_example:*:item"] == OBSERVED,
                    allowed
                );
            }
        }
    }
}

#[test]
fn measured_array_paths_require_a_current_positive_in_the_same_namespace() {
    for (path, call, condition) in [
        ("items", "split(items)", "scalar"),
        ("items[0].k", "split(items)", "observed"),
        (
            "batch[0].items[0]",
            r#"array:length("batch[1].items[]")"#,
            "observed",
        ),
        ("items[0]", r#""items[7]"=*"#, "observed"),
        ("items[0]", "split(items)", "listed"),
        ("items[]", "split(items)", "nonobserved"),
        ("items[0]", "split(items)", "stale"),
        ("items[0]", "split(items)", "tag"),
        ("items[0]", "split(items)", "source-unmeasured"),
    ] {
        let mut data = population_data();
        let mut f = measured_array_field(path);
        match condition {
            "scalar" => {
                f["data_type"] = json!("string");
                f["is_array"] = json!(false);
            }
            "listed" => {
                f["evidence_kind"] = json!("documented");
                f["coverage"]["observed"] = Value::Null;
            }
            "nonobserved" => f["coverage"]["observed"] = json!(false),
            "stale" => data.provenance[1]["coverage_status"] = json!("stale"),
            "tag" => f["is_tag"] = json!(true),
            "source-unmeasured" => data.provenance[0]["source_type"] = json!("manual-curation"),
            "observed" => {}
            _ => unreachable!(),
        }
        data.fields.push(f);
        let pack = pack(data);
        for result in check_both(&format!("#repo=scope_example | {call}"), &pack) {
            assert_eq!(
                result.validation.status,
                Acceptance::Accepted,
                "{path} {condition}: {result:?}"
            );
            assert_eq!(
                result.outcome,
                Outcome::NeedsContext,
                "{path} {condition}: {result:?}"
            );
        }
    }
}

#[test]
fn explicit_false_overrides_contradictory_array_type_even_before_merge() {
    for is_array in [true, false] {
        let mut data = population_data();
        let mut array = measured_array_field("items[]");
        array["data_type"] = json!("array");
        array["is_array"] = json!(is_array);
        data.fields.push(array);
        let result = check("#repo=scope_example | split(items)", &pack(data));
        assert_eq!(
            result.outcome,
            if is_array {
                Outcome::Ready
            } else {
                Outcome::NeedsContext
            },
            "{result:?}"
        );
    }
}

#[test]
fn exact_array_contradictions_and_independent_positive_indices() {
    let query = "#repo=scope_example | split(items)";
    for condition in ["scalar", "nonobserved", "stale", "other-index"] {
        let mut data = population_data();
        let mut other = measured_array_field(if condition == "other-index" {
            "items[1]"
        } else {
            "items[]"
        });
        match condition {
            "scalar" => other["is_array"] = json!(false),
            "nonobserved" | "other-index" => other["coverage"]["observed"] = json!(false),
            "stale" => {
                let mut stale = data.provenance[1].clone();
                stale["id"] = json!("prov:old");
                stale["coverage_status"] = json!("stale");
                data.provenance.push(stale);
                other["provenance_ids"] = json!(["prov:old"]);
            }
            _ => unreachable!(),
        }
        data.fields
            .extend([other, measured_array_field("items[0]")]);
        for reverse in [false, true] {
            if reverse {
                data.fields.reverse();
            }
            let pack = pack(data.clone());
            for result in check_both(query, &pack) {
                if condition == "other-index" {
                    assert_ready(&result);
                } else {
                    assert_eq!(
                        result.outcome,
                        Outcome::NeedsContext,
                        "{condition}: {result:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn measured_index_keeps_active_namespace_and_negative_evidence() {
    let query = "#repo=scope_example | split(items)";
    let mut data = population_data();
    data.fields.push(measured_array_field("items[1]"));
    let active = pack(data.clone());
    data.sources[0]["selectors"]["type"] = json!("logs");
    let narrow = pack(data);
    assert_ready(&check(query, &narrow));
    let result = check_with_packs(query, &narrow, Some(&active));
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(result.grounding.basis["scope_example:*:items[]"].contains("inventory's active pack"));

    let mut absent = population_data();
    absent.sources[0]["evidence"]["measured_fields"] = json!(["items[0]"]);
    let window = json!("2025-12-31T00:00:00Z/2026-01-01T00:00:00Z");
    absent.sources[0]["evidence"]["observation_window"] = window.clone();
    absent.provenance[0]["observation_window"] = window;
    let result = check_with_packs(query, &narrow, Some(&pack(absent.clone())));
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(result.grounding.basis["scope_example:*:items[]"].contains("authoritative"));
    absent.sources[0]["evidence"]["measured_fields"] = json!(["items[]"]);
    absent.fields.push(measured_array_field("items[2]"));
    let absent = pack(absent);
    assert_eq!(check(query, &absent).outcome, Outcome::NeedsContext);
    let result = check_with_packs(query, &active, Some(&absent));
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(result.grounding.basis["scope_example:*:items[]"].contains("authoritative"));
}

#[test]
fn partial_array_measurement_requires_opt_in() {
    for provenance in [0, 1] {
        let mut data = population_data();
        data.provenance[provenance]["coverage_status"] = json!("partial");
        data.fields.push(measured_array_field("items[0]"));
        let pack = pack(data);
        for accept_partial_coverage in [false, true] {
            let request = CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: "#repo=scope_example | split(items)".into(),
                context: Context {
                    accept_partial_coverage,
                    ..context()
                },
            };
            for evidence in [None, Some(pack_evidence(&pack, Some(&pack)))] {
                let result = app::check_with_evidence(request.clone(), Some(&pack), evidence);
                assert_eq!(
                    result.outcome,
                    if accept_partial_coverage {
                        Outcome::Ready
                    } else {
                        Outcome::NeedsContext
                    },
                    "{result:?}"
                );
                assert_eq!(
                    result
                        .diagnostics
                        .iter()
                        .any(|d| d.code == "CQL_PARTIAL_COVERAGE"),
                    accept_partial_coverage
                );
            }
        }
    }
}

#[test]
fn event_membership_in_count_events_respects_filter_order() {
    let pack = pack(family_data("Process"));
    let item = Predicate::Exists {
        field: "item".into(),
        present: true,
    };
    for (name, outcome) in [("File", Outcome::NeedsContext), ("Process", Outcome::Ready)] {
        let membership: Predicate = serde_json::from_value(json!({
            "op":"call", "function":"in","args":[
                {"value":{"kind":"literal","value":"#event_simpleName"}},
                {"name":"values","value":{"kind":"array","items":[{"kind":"literal","value":name},{"kind":"literal","value":"Network"}]}}
            ]
        })).unwrap();
        for filters in [
            vec![item.clone(), membership.clone()],
            vec![membership, item.clone()],
        ] {
            let request = GenerateRequest {
                schema_version: 1,
                id: None,
                input: GenerateInput::Recipe {
                    request: Recipe::CountEvents {
                        source: Scope {
                            repo: Some(REPO.into()),
                            ..Scope::default()
                        },
                        filters,
                    },
                },
                context: context(),
            };
            for evidence in [None, Some(pack_evidence(&pack, Some(&pack)))] {
                let result = app::generate_with_evidence(request.clone(), Some(&pack), evidence);
                assert_eq!(result.outcome, outcome, "{result:?}");
                assert_eq!(result.query.is_some(), outcome == Outcome::Ready);
                assert_eq!(
                    result.grounding.basis["scope_example:*:item"] == OBSERVED,
                    outcome == Outcome::Ready
                );
            }
        }
    }
}

#[test]
fn event_membership_literal_proof_and_lineage_boundaries() {
    let pack = pack(family_data("Process"));
    for filter in [
        r##"in(?{field="#event_simpleName"},values=["File"])"##,
        r#"in(#event_simpleName,values=[?{names="File"}])"#,
        r#"in(#event_simpleName,values=["File"],ignoreCase=?{flag=true})"#,
        r#"in(#event_simpleName,values=["Fi*"])"#,
        r#"!in(#event_simpleName,values=["Process"])"#,
        r#"case { in(#event_simpleName,values=["File"]); * }"#,
    ] {
        for result in check_both(&format!("#repo=scope_example | {filter} | item=*"), &pack) {
            assert_ready(&result);
            assert_eq!(result.grounding.basis["scope_example:*:item"], OBSERVED);
        }
    }
    // Validation reports Boolean function composition separately from field grounding.
    for (operator, observes_item) in [("AND", false), ("OR", true)] {
        let query = format!(
            r#"#repo=scope_example | item=* | in(#event_simpleName,values=["File"]) {operator} aid=*"#
        );
        let result = check(&query, &pack);
        assert_eq!(result.outcome, Outcome::Invalid);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FUNCTION_FILTER_COMPOSITION")
        );
        assert_eq!(
            result.grounding.basis["scope_example:*:item"] == OBSERVED,
            observes_item
        );
    }
    let defaulted_equality = r#"#repo=scope_example | item=* | in(#event_simpleName,values=["File","Process"]) | #event_simpleName=?{name=File}"#;
    for result in check_both(defaulted_equality, &pack) {
        assert_ready(&result);
        assert_eq!(result.grounding.basis["scope_example:*:item"], OBSERVED);
    }
    // A question mark in a comment is no parameter.
    let commented_equality = defaulted_equality.replace("?{name=File}", "File /* or Process? */");
    for result in check_both(&commented_equality, &pack) {
        assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    }
    let membership = r#"in(#event_simpleName,values=["File"])"#;
    for (boundary, admits) in [
        (r##"select([item,"#event_simpleName"])"##, false),
        ("x:=1", false),
        (r#"aid=/(?<capture>.*)/"#, false),
        ("case { aid=*; * }", true),
    ] {
        for result in check_both(
            &format!("#repo=scope_example | item=* | {boundary} | {membership}"),
            &pack,
        ) {
            assert_eq!(
                result.outcome,
                if admits {
                    Outcome::Ready
                } else {
                    Outcome::NeedsContext
                },
                "{result:?}"
            );
            assert_eq!(
                result.grounding.basis["scope_example:*:item"] == OBSERVED,
                admits
            );
        }
    }
    for result in check_both(
        &format!("#repo=scope_example | {membership} | x:=1 | item=*"),
        &pack,
    ) {
        assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
    }
    for result in check_both(
        &format!(
            r#"defineTable(name="t",query={{#repo=scope_example}},include=*) | #repo=scope_example | {membership} | readFile("t") | item=*"#
        ),
        &pack,
    ) {
        // readFile discards the filtered stream, a blocking warning; grounding is unchanged.
        assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SOURCE_DISCARDS_INPUT"),
            "{result:?}"
        );
        assert!(result.grounding.missing.is_empty());
        assert!(result.grounding.stale.is_empty());
    }
    let unbound = check(
        "#repo=scope_example | in(#event_simpleName,values=[?family]) | item=*",
        &pack,
    );
    assert_eq!(unbound.outcome, Outcome::Unsupported, "{unbound:?}");
}

#[test]
fn strict_membership_can_follow_steps_that_preserve_the_source_tag() {
    let mut data = data();
    data.sources[0]["selectors"]["type"] = json!("example-parser");
    let pack = pack(data);
    for (selector, admitted) in [
        (r#"in(#repo, values=["scope_example"])"#, true),
        (r#"in(#repo, values=["other_repo"])"#, false),
        (r#"!in(#repo, values=["scope_example"])"#, false),
        (r#"in(#type, values=["other-parser"])"#, false),
    ] {
        for prefix in ["x := 1", "head(10) | x := 1", "select([#repo,#type,aid])"] {
            let query = format!("{prefix} | {selector} | aid=*");
            let result = check(&query, &pack);
            assert_eq!(
                result.outcome,
                if admitted {
                    Outcome::Ready
                } else {
                    Outcome::NeedsContext
                },
                "{query}: {:?}",
                result.grounding
            );
        }
    }
}

#[test]
fn strict_membership_cannot_filter_earlier_reads_after_removing_the_tag() {
    let pack = pack(data());
    let query = r#"aid=* | select(aid) | in(#repo, values=["other_repo"])"#;
    let result = check(query, &pack);
    assert_eq!(
        result.grounding.basis.get("*:*:aid").map(String::as_str),
        Some(OBSERVED),
        "{result:?}"
    );
}

#[test]
fn disjoint_membership_keeps_lenient_basis_and_warning_exit() {
    let pack = pack(family_data("Process"));
    for (extra, unmapped) in [("", false), (" | absent=*", true)] {
        let req = CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: format!(
                r#"#repo=scope_example | in(#event_simpleName,values=["File","Network"]) | item=*{extra}"#
            ),
            context: Context::default(),
        };
        for evidence in [None, Some(pack_evidence(&pack, Some(&pack)))] {
            let result = app::check_with_evidence(req.clone(), Some(&pack), evidence);
            assert_eq!(
                result.outcome,
                if unmapped {
                    Outcome::NeedsFix
                } else {
                    Outcome::Ready
                },
                "{result:?}"
            );
            assert_eq!(result.grounding.basis["scope_example:*:item"], OBSERVED);
            assert_eq!(
                result.grounding.basis["scope_example:*:#event_simpleName"],
                OBSERVED
            );
            assert_eq!(
                result
                    .diagnostics
                    .iter()
                    .map(|d| d.code.as_str())
                    .collect::<Vec<_>>(),
                if unmapped {
                    vec![
                        "CQL_IMPLICIT_TAIL",
                        "CQL_UNMAPPED_FIELD",
                        "CQL_ANSWER_REQUIRED",
                    ]
                } else {
                    vec!["CQL_IMPLICIT_TAIL"]
                }
            );
            assert_eq!(result.exit_code(false), i32::from(unmapped));
            assert_eq!(result.exit_code(true), i32::from(unmapped));
        }
    }
}

#[test]
fn membership_excludes_a_disjoint_active_namespace_before_resolving_ambiguity() {
    let primary = pack(family_data("Process"));
    let active = pack(family_data("File"));
    let query = r#"#repo=scope_example | in(#event_simpleName,values=["Process"]) | item=*"#;
    let result = check_with_packs(query, &primary, Some(&active));
    assert_ready(&result);
    assert_eq!(result.grounding.basis["scope_example:*:item"], OBSERVED);
}

#[test]
fn membership_checks_its_own_tag_and_ascii_case_folding() {
    let mut only_family = data();
    only_family.sources[0]["selectors"]["event_family"] = json!("File");
    let only_family = pack(only_family);
    for result in check_both(
        r#"#repo=scope_example | in(#event_simpleName,values=["Process"])"#,
        &only_family,
    ) {
        assert_eq!(result.outcome, Outcome::NeedsContext);
        assert!(
            result
                .grounding
                .missing
                .contains(&"scope_example:*:#event_simpleName".into())
        );
    }
    let pack = pack(family_data("Kind"));
    for result in check_both(
        r#"#repo=scope_example | in(#event_simpleName,values=["kind"],ignoreCase=true) | item=*"#,
        &pack,
    ) {
        assert_eq!(result.outcome, Outcome::NeedsContext);
        assert!(
            result
                .grounding
                .missing
                .contains(&"scope_example:*:item".into())
        );
    }
}

#[test]
fn membership_selects_only_saved_rows_from_an_admitted_event_family() {
    let pack = pack(data());
    for (filter, bound) in [("#event_simpleName=Process", true), ("item=*", false)] {
        let saved = QueryObservation::from_result(
            format!("#repo={REPO} | {filter}").as_bytes(),
            br#"{"result":[{"item":"x"}]}"#,
            pack.environment.clone(),
            Scope {
                repo: Some(REPO.into()),
                ..Scope::default()
            },
            "2026-01-01T00:00:00Z".into(),
            "2026-01-02T00:00:00Z".into(),
            "2026-01-03T00:00:00Z".into(),
            QueryResultAssertion::ExactQueryResultTargetWindow,
            std::env::temp_dir()
                .join("membership.json")
                .to_string_lossy()
                .into_owned(),
        )
        .unwrap();
        for (membership, allowed) in [
            ("in(#event_simpleName,values=[File,Network])", false),
            ("in(#event_simpleName,values=[Process,File])", bound),
            (
                "in(#event_simpleName,values=[File,Process]) | #event_simpleName=File",
                false,
            ),
            (
                "in(#event_simpleName,values=[process],ignoreCase=true)",
                bound,
            ),
            ("in(#event_simpleName,values=[?{family=Process}])", false),
            (
                r##"in(?{field="#event_simpleName"},values=[Process])"##,
                false,
            ),
            (
                "in(#event_simpleName,values=[Process],ignoreCase=?{flag=true})",
                false,
            ),
        ] {
            for tail in [
                format!("item=* | {membership}"),
                format!("{membership} | item=*"),
            ] {
                let result = app::check_with_evidence(
                    CheckRequest {
                        parameters: Default::default(),
                        schema_version: 1,
                        id: None,
                        query: format!("#repo={REPO} | {tail}"),
                        context: context(),
                    },
                    Some(&pack),
                    Some(app::GroundingEvidence {
                        query_observations: std::slice::from_ref(&saved),
                        ..pack_evidence(&pack, None)
                    }),
                );
                assert_eq!(
                    result.outcome,
                    if allowed {
                        Outcome::Ready
                    } else {
                        Outcome::NeedsContext
                    },
                    "{tail}: {:?}",
                    result.grounding
                );
            }
        }
    }
}

/// A saved result with one populated field, from a query on `REPO` with these filters.
fn saved_result(filters: &str, field: &str) -> QueryObservation {
    QueryObservation::from_result(
        format!("#repo={REPO} {filters}").as_bytes(),
        json!({"result": [{field: "x"}]}).to_string().as_bytes(),
        pack(data()).environment,
        Scope {
            repo: Some(REPO.into()),
            ..Scope::default()
        },
        "2026-01-01T00:00:00Z".into(),
        "2026-01-02T00:00:00Z".into(),
        "2026-01-03T00:00:00Z".into(),
        QueryResultAssertion::ExactQueryResultTargetWindow,
        std::env::temp_dir()
            .join("saved-result.json")
            .to_string_lossy()
            .into_owned(),
    )
    .unwrap()
}

#[test]
fn strict_checks_admit_only_saved_rows_that_could_pass_the_event_filter() {
    let pack = pack(data());
    let [none, a, b] = ["", "#event_simpleName=EventA", "#event_simpleName=EventB"]
        .map(|event| saved_result(&format!("{event} host=*"), "host"));
    // The filters, then whether they let through rows saved without an event name, for EventA and for EventB.
    for (filters, admits) in [
        ("", [true, true, true]),
        ("#event_simpleName=*", [true, true, true]),
        ("(#event_simpleName=EventB OR host=x)", [true, true, true]),
        ("#event_simpleName=EventB", [false, false, true]),
        (
            "(#event_simpleName=EventB OR #event_simpleName=EventC)",
            [false, false, true],
        ),
        (
            "((#event_simpleName=EventB host=x) OR (#event_simpleName=EventC host=y))",
            [false, false, true],
        ),
        (
            "| #event_simpleName=EventB OR #event_simpleName=EventC",
            [false, false, true],
        ),
        (
            "(#event_simpleName=EventA OR (#event_simpleName=EventB OR #event_simpleName=EventC))",
            [false, true, true],
        ),
        (
            "((#event_simpleName=EventA #event_simpleName=EventB) OR #event_simpleName=EventB) // cqlmatic accept CQL_FILTER_CONTRADICTION: the impossible alternative exercises event grounding\n",
            [false, false, true],
        ),
        (
            "(#event_simpleName=EventA OR #event_simpleName=EventB) #event_simpleName=EventB // cqlmatic accept CQL_OR_NO_EFFECT: only the last filter matters here\n",
            [false, false, true],
        ),
        (
            "| !in(#event_simpleName, values=[EventA])",
            [false, false, true],
        ),
        (
            "| !in(#event_simpleName, values=[eventa], ignoreCase=true)",
            [false, false, true],
        ),
        (
            "| NOT in(#event_simpleName, values=[EventA])",
            [false, false, true],
        ),
        (
            "| in(#event_simpleName, values=[EventB] /* only this one? */)",
            [false, false, true],
        ),
        (
            "| !in(#event_simpleName, values=[EventC])",
            [false, true, true],
        ),
        // A negation inside an `or` proves no name.
        (
            "(#event_simpleName!=EventA OR #event_simpleName=EventC)",
            [false, false, false],
        ),
        (
            "((NOT #event_simpleName=EventA) OR #event_simpleName=EventC)",
            [false, false, false],
        ),
        // A function on another field changes nothing. One on the event proves no name.
        (r#"| wildcard(field=host, pattern="*")"#, [true, true, true]),
        (
            r#"| wildcard(field=host, pattern="*") | #event_simpleName=EventB"#,
            [false, false, true],
        ),
        (
            r#"| wildcard(field=#event_simpleName, pattern="EventB*")"#,
            [false, false, false],
        ),
        (
            r#"| !wildcard(field=#event_simpleName, pattern="EventB*")"#,
            [false, false, false],
        ),
        (
            r#"| regex("^EventB", field=#event_simpleName)"#,
            [false, false, false],
        ),
        (
            r#"| regex("^(?<kind>Event)B", field=#event_simpleName)"#,
            [false, false, false],
        ),
        (
            r#"| text:contains(string=#event_simpleName, substring="B")"#,
            [false, false, false],
        ),
        (
            r#"| test(#event_simpleName == "EventB")"#,
            [false, false, false],
        ),
        (
            r##"| test(getField("#event_simpleName") == "EventB")"##,
            [false, false, false],
        ),
        // An event named inside another query, or as text, filters no rows here.
        (
            "| join(query={#repo=scope_example #event_simpleName=EventB}, field=aid)",
            [true, true, true],
        ),
        (
            "| selfJoinFilter(field=aid, where=[{#event_simpleName=EventA}, {#event_simpleName=EventB}])",
            [true, true, true],
        ),
        (
            r##"| test(host != "#event_simpleName")"##,
            [true, true, true],
        ),
        // Filters that write no field do not end a block of filters.
        (
            r#"| cidr(host, subnet="10.0.0.0/8") | !in(#event_simpleName, values=[EventA])"#,
            [false, false, true],
        ),
        (
            r#"| test(host != "x") | !in(#event_simpleName, values=[EventA])"#,
            [false, false, true],
        ),
        (
            r#"| !test(host == "x") | !in(#event_simpleName, values=[EventA])"#,
            [false, false, true],
        ),
        (
            r#"| regex("colou?r", field=host) | #event_simpleName=EventB"#,
            [false, false, true],
        ),
        (
            r#"| cidr(host, subnet="10.0.0.0/8") | #event_simpleName=EventB | head(?{limit=5})"#,
            [false, false, true],
        ),
        ("| false", [false, false, false]),
    ] {
        for (saved, admitted) in [&none, &a, &b].into_iter().zip(admits) {
            for query in [
                format!("#repo={REPO} {filters} | host=* | count()"),
                format!("#repo={REPO} {filters} | groupBy(host, limit=max)"),
                format!("#repo={REPO} host=* {filters} | count()"),
            ] {
                assert_strict(&query, &pack, saved, admitted);
            }
        }
    }
}

fn assert_strict(query: &str, pack: &Pack, saved: &QueryObservation, admitted: bool) -> Analysis {
    let result = app::check_with_evidence(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: context(),
        },
        Some(pack),
        Some(app::GroundingEvidence {
            query_observations: std::slice::from_ref(saved),
            ..pack_evidence(pack, None)
        }),
    );
    assert_eq!(
        result.outcome,
        if admitted {
            Outcome::Ready
        } else {
            Outcome::NeedsContext
        },
        "{query}, saved for {:?}: {:?}",
        saved.event_family,
        result.grounding
    );
    result
}

#[test]
fn a_filter_shared_by_every_arm_still_limits_saved_rows() {
    let pack = pack(data());
    let [a, b] = ["A", "B"]
        .map(|name| saved_result(&format!("#event_simpleName=Event{name} host=*"), "host"));
    let shared = "in(#event_simpleName, values=[EventB,EventC])";
    for (arms, admits) in [
        (format!("aid=x | {shared}; {shared}"), [false, true]),
        (
            format!(r#"aid=x | {shared}; {shared} | regex("^EventB", field=#event_simpleName)"#),
            [false, true],
        ),
        (format!("aid=x | {shared}; *"), [true, true]),
    ] {
        let query = format!("#repo={REPO} | case {{ {arms} }} | host=*");
        for (saved, admitted) in [&a, &b].into_iter().zip(admits) {
            assert_strict(&query, &pack, saved, admitted);
        }
    }
}

#[test]
fn a_case_or_match_lets_through_the_events_of_its_arms() {
    let pack = pack(data());
    let saved = ["A", "B", "C"]
        .map(|name| saved_result(&format!("#event_simpleName=Event{name} host=*"), "host"));
    // For each step, whether a row of EventA, EventB and EventC can pass it.
    for (step, admits) in [
        (
            "case { in(EVENT, values=[EventA]); in(EVENT, values=[EventB]) }",
            [true, true, false],
        ),
        (
            "case { (EVENT=EventA or EVENT=EventB); (EVENT=EventB or EVENT=EventA) }",
            [true, true, false],
        ),
        (
            "case { aid=x | (EVENT=EventA or EVENT=EventB); in(EVENT, values=[EventB]) }",
            [true, true, false],
        ),
        (
            "case { !in(EVENT, values=[EventA]); !in(EVENT, values=[EventA,EventB]) }",
            [false, true, true],
        ),
        (
            "case { case { in(EVENT, values=[EventA]); aid=x }; in(EVENT, values=[EventB]) }",
            [true, true, true],
        ),
        (
            "case { case { in(EVENT, values=[EventA]) }; in(EVENT, values=[EventB]) }",
            [true, true, false],
        ),
        (
            "aid match { x => in(EVENT, values=[EventA]); * => in(EVENT, values=[EventB]) }",
            [true, true, false],
        ),
        ("case { in(EVENT, values=[EventA]); * }", [true, true, true]),
        (
            "aid match { x => in(EVENT, values=[EventA]); * => * }",
            [true, true, true],
        ),
        (
            "case { in(EVENT, values=[EventA]); * | false }",
            [true, false, false],
        ),
        // The assignment preserves the event tag, so the later filter still applies.
        (
            r#"case { in(EVENT, values=[EventA]); kind := "b" | in(EVENT, values=[EventB]) }"#,
            [true, true, false],
        ),
    ] {
        let step = step.replace("EVENT", "#event_simpleName");
        for (saved, admitted) in saved.iter().zip(admits) {
            for query in [
                format!("#repo={REPO} | {step} | host=* | count()"),
                format!("#repo={REPO} host=* | {step} | count()"),
            ] {
                assert_strict(&query, &pack, saved, admitted);
            }
        }
    }
    // Arms that compare the event in different ways leave a later read unresolved, not an earlier one.
    for step in [
        "case { #event_simpleName=EventA; #event_simpleName=EventB }",
        "case { #event_simpleName=EventA; #event_simpleName=EventB } | head(?{limit=5})",
        "#event_simpleName match { EventA => *; EventB => * }",
        "#event_simpleName match { EventA => *; EventB => *; * => false }",
    ] {
        for (saved, admitted) in saved.iter().zip([true, true, false]) {
            let query = format!("#repo={REPO} host=* | {step} | count()");
            assert_strict(&query, &pack, saved, admitted);
        }
    }
    // The same filter in every arm limits later reads wherever it stands in the arm.
    for (saved, admitted) in saved.iter().zip([true, false, false]) {
        let arm = "in(#event_simpleName, values=[EventA])";
        let step = format!(r#"case {{ kind := "a" | {arm}; kind := "b" | {arm} }}"#);
        let query = format!("#repo={REPO} | {step} | host=* | count()");
        assert_strict(&query, &pack, saved, admitted);
    }
}

#[test]
fn a_strict_check_counts_the_result_saved_from_the_same_query() {
    let pack = pack(data());
    for (filters, own) in [
        (
            "(#event_simpleName=EventA OR #event_simpleName=EventB)",
            true,
        ),
        ("| in(#event_simpleName, values=[EventA,EventB])", true),
        ("| !in(#event_simpleName, values=[EventC])", true),
        (
            r#"| wildcard(field=#event_simpleName, pattern="Event*")"#,
            true,
        ),
        (
            r#"#event_simpleName=EventA | regex("^EventA?", field=#event_simpleName)"#,
            true,
        ),
        // The search may have run with another value than the default.
        ("| in(#event_simpleName, values=[?{name=EventB}])", false),
    ] {
        let saved = saved_result(&format!("{filters} | host=*"), "host");
        let family = filters
            .starts_with("#event_simpleName=EventA")
            .then_some("EventA");
        assert_eq!(saved.event_family.as_deref(), family, "{filters}");
        // Another query on the same events cannot tell which of them had the field.
        for (tail, admitted) in [("", own), (" | aid=*", false)] {
            let query = format!("#repo={REPO} {filters} | host=*{tail}");
            let result = assert_strict(&query, &pack, &saved, admitted);
            let basis = &result.grounding.basis["scope_example:*:host"];
            assert_eq!(
                basis.contains("a saved result has this field"),
                !admitted,
                "{query}: {basis}"
            );
        }
    }
}

#[test]
fn the_reason_names_a_saved_result_only_when_the_event_sets_it_aside() {
    let pack = pack(data());
    let array = QueryObservation::from_result(
        format!("#repo={REPO} | \"hosts[]\"=*").as_bytes(),
        json!({"result": [{"hosts[]": "x"}]}).to_string().as_bytes(),
        pack.environment.clone(),
        Scope {
            repo: Some(REPO.into()),
            ..Scope::default()
        },
        "2026-01-01T00:00:00Z".into(),
        "2026-01-02T00:00:00Z".into(),
        "2026-01-03T00:00:00Z".into(),
        QueryResultAssertion::ExactQueryResultTargetWindow,
        std::env::temp_dir()
            .join("saved-array.json")
            .to_string_lossy()
            .into_owned(),
    )
    .unwrap();
    let query = format!(r#"#repo={REPO} | array:contains("hosts[]", value="x")"#);
    let result = assert_strict(&query, &pack, &array, false);
    let basis = &result.grounding.basis["scope_example:*:hosts[]"];
    assert!(!basis.contains("a saved result"), "{basis}");
}
