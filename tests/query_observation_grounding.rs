use cqlmatic::{
    app::{self, GroundingEvidence},
    contracts::*,
    discovery,
    environment::{Pack, PackData},
    inventory::{QueryObservation, QueryResultAssertion},
};
use serde_json::{Value, json};

fn environment() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    }
}

fn source() -> Scope {
    Scope {
        repo: Some("synthetic".into()),
        ..Scope::default()
    }
}

fn observation() -> QueryObservation {
    observation_in_window(
        "2026-02-01T00:00:00Z",
        "2026-02-02T00:00:00Z",
        "2026-02-03T00:00:00Z",
    )
}

fn observation_in_window(start: &str, end: &str, retrieved_at: &str) -> QueryObservation {
    QueryObservation::from_result(
        br#"#repo="synthetic" | select([user]) | head(5)"#,
        br#"{"result":[{"user":"alice"}]}"#,
        environment(),
        source(),
        start.into(),
        end.into(),
        retrieved_at.into(),
        QueryResultAssertion::ExactQueryResultTargetWindow,
        std::env::temp_dir()
            .join("synthetic-query-observation-audit.json")
            .to_string_lossy()
            .into_owned(),
    )
    .unwrap()
}

fn data() -> PackData {
    let source_id = discovery::source_id(&source());
    PackData {
        sources: vec![json!({
            "id":source_id,"kind":"repo","name":"synthetic","inventory_status":"observed-only",
            "selectors":{"repo":"synthetic"},"evidence":{"observed":true},
            "provenance_ids":["prov:measurement"]
        })],
        fields: vec![json!({
            "id":"env:field:synthetic:user","source_id":source_id,"path":"user","data_type":"string",
            "is_tag":false,"evidence_kind":"observed","coverage":{"observed":true},
            "provenance_ids":["prov:measurement"]
        })],
        provenance: vec![json!({
            "id":"prov:measurement","source_type":"ngsiem-api","canonical_source":"Synthetic measurement",
            "retrieved_at":"2026-01-09T00:00:00Z","redaction_status":"none","coverage_status":"complete",
            "observation_window":"2026-01-01T00:00:00Z/2026-01-08T00:00:00Z"
        })],
        ..PackData::default()
    }
}

fn pack(data: PackData, created_at: &str) -> Pack {
    Pack::new(environment(), created_at.into(), data).unwrap()
}

fn checked(
    query: &str,
    explicit: Option<&Pack>,
    active: Option<&Pack>,
    observations: &[QueryObservation],
) -> Analysis {
    app::check_with_evidence(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed: true,
                ..Context::default()
            },
        },
        explicit,
        Some(GroundingEvidence {
            environment: &environment(),
            active_pack: active,
            query_observations: observations,
            captured_observations: &[],
            capabilities: None,
        }),
    )
}

#[test]
fn exact_direct_field_qualifies_without_a_pack_and_supersedes_an_ordered_older_measurement() {
    let observation = observation();
    let mut old = data();
    old.fields[0]["coverage"]["observed"] = json!(false);
    let old = pack(old, "2026-01-10T00:00:00Z");
    for explicit in [None, Some(&old)] {
        let result = checked(
            "#repo=synthetic | user=* | count()",
            explicit,
            None,
            std::slice::from_ref(&observation),
        );
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.grounding);
        assert!(result.grounding.missing.is_empty());
        let basis = &result.grounding.basis["synthetic:*:user"];
        for detail in [
            "caller-attested query observation",
            "positive_rows=1",
            "retrieved_at=2026-02-03T00:00:00Z",
            "observation_window=2026-02-01T00:00:00Z/2026-02-02T00:00:00Z",
        ] {
            assert!(basis.contains(detail), "{basis}");
        }
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_QUERY_OBSERVATION" && d.severity == Severity::Warning)
        );
        assert!(result.grounding.policy.require_observed);
        assert_eq!(result.exit_code(false), 0);
        assert_eq!(result.exit_code(true), 1);
    }
    let request: GenerateRequest = serde_json::from_value(json!({
        "schema_version":1,"context":{"require_observed":true,"accept_partial_coverage":true},
        "input":{"mode":"plan","plan":{"source":{"repo":"synthetic"},"filters":[{"op":"exists","field":"user"}]}}
    })).unwrap();
    let result = app::generate_with_evidence(
        request,
        None,
        Some(GroundingEvidence {
            environment: &environment(),
            active_pack: None,
            query_observations: &[observation],
            captured_observations: &[],
            capabilities: None,
        }),
    );
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.grounding);
    assert!(result.query.is_some());
    assert!(result.grounding.policy.accept_partial_coverage);
}

#[test]
fn observation_does_not_qualify_other_fields_sources_targets_or_shapes() {
    let observation = observation();
    for query in [
        "#repo=synthetic | other=*",
        "#repo=other | user=*",
        "#repo=synthetic #type=other | user=*",
        "(#repo=synthetic OR #repo=other) | user=*",
        "#repo=synthetic | readFile(\"events.csv\") | user=*",
        "#repo=synthetic | select([other]) | user=*",
        "#repo=synthetic | array:length(\"user[]\")",
    ] {
        let result = checked(query, None, None, std::slice::from_ref(&observation));
        assert_eq!(
            result.outcome,
            Outcome::NeedsContext,
            "{query}: {:?}",
            result.grounding
        );
    }
    let mut other_environment = environment();
    other_environment.view = "other-target".into();
    let result = app::check_with_evidence(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: "#repo=synthetic | user=*".into(),
            context: Context {
                environment: Some(other_environment),
                require_observed: true,
                ..Context::default()
            },
        },
        None,
        Some(GroundingEvidence {
            environment: &environment(),
            active_pack: None,
            query_observations: &[observation],
            captured_observations: &[],
            capabilities: None,
        }),
    );
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(!result.grounding.conflicting.is_empty());
}

#[test]
fn later_zero_stale_and_not_reobserved_active_measurements_block_even_with_an_older_pack() {
    let old = pack(data(), "2026-01-10T00:00:00Z");
    let observation = observation();
    for state in [
        "zero",
        "stale-source",
        "stale-provenance",
        "not-reobserved",
        "source-zero",
        "measured-absent",
    ] {
        let mut later = data();
        later.provenance[0]["retrieved_at"] = json!("2026-03-03T00:00:00Z");
        later.provenance[0]["observation_window"] =
            json!("2026-03-01T00:00:00Z/2026-03-02T00:00:00Z");
        match state {
            "zero" => later.fields[0]["coverage"]["observed"] = json!(false),
            "stale-source" => later.sources[0]["inventory_status"] = json!("stale"),
            "stale-provenance" => later.provenance[0]["coverage_status"] = json!("stale"),
            "not-reobserved" => later.fields[0]["refresh_status"] = json!("not-reobserved"),
            "source-zero" => later.sources[0]["evidence"]["observed"] = json!(false),
            "measured-absent" => {
                later.fields.clear();
                later.sources[0]["evidence"]["measured_fields"] = json!(["user"]);
                later.sources[0]["evidence"]["observation_window"] =
                    later.provenance[0]["observation_window"].clone();
            }
            _ => unreachable!(),
        }
        let active = pack(later, "2026-03-04T00:00:00Z");
        for explicit in [None, Some(&old)] {
            for observations in [std::slice::from_ref(&observation), &[]] {
                let result = checked(
                    "#repo=synthetic | user=*",
                    explicit,
                    Some(&active),
                    observations,
                );
                assert_eq!(
                    result.outcome,
                    Outcome::NeedsContext,
                    "{state}: {:?}",
                    result.grounding
                );
                assert!(
                    result
                        .grounding
                        .missing
                        .iter()
                        .any(|field| field == "synthetic:*:user")
                );
            }
        }
    }
}

#[test]
fn broader_active_scopes_block_narrower_observations_and_kind_ambiguity() {
    let narrow = Scope {
        repo: Some("synthetic".into()),
        type_: Some("kind".into()),
        ..Scope::default()
    };
    let observation = QueryObservation::from_result(
        br#"#repo="synthetic" #type="kind" | select([user]) | head(5)"#,
        br#"{"result":[{"user":"alice"}]}"#,
        environment(),
        narrow,
        "2026-02-01T00:00:00Z".into(),
        "2026-02-02T00:00:00Z".into(),
        "2026-02-03T00:00:00Z".into(),
        QueryResultAssertion::ExactQueryResultTargetWindow,
        std::env::temp_dir()
            .join("synthetic-narrow-audit.json")
            .to_string_lossy()
            .into_owned(),
    )
    .unwrap();
    let active = |scope: Scope, zero: bool, mixed: bool| {
        let mut d = data();
        let id = discovery::source_id(&scope);
        d.sources[0]["id"] = json!(id);
        d.sources[0]["selectors"] = serde_json::to_value(&scope).unwrap();
        d.fields[0]["source_id"] = json!(id);
        d.provenance[0]["retrieved_at"] = json!("2026-03-03T00:00:00Z");
        d.provenance[0]["observation_window"] = json!("2026-03-01T00:00:00Z/2026-03-02T00:00:00Z");
        if zero {
            d.fields[0]["coverage"]["observed"] = json!(false);
        }
        if mixed {
            d.sources[0]["relationship"] = json!({"datasets":["first","second"]});
        }
        pack(d, "2026-03-04T00:00:00Z")
    };
    for broad in [
        Scope {
            repo: Some("synthetic".into()),
            ..Scope::default()
        },
        Scope {
            type_: Some("kind".into()),
            ..Scope::default()
        },
    ] {
        let zero = active(broad.clone(), true, false);
        let result = checked(
            "#repo=synthetic #type=kind | user=*",
            None,
            Some(&zero),
            std::slice::from_ref(&observation),
        );
        assert_eq!(
            result.outcome,
            Outcome::NeedsContext,
            "{broad:?}: {:?}",
            result.grounding
        );
        let mixed = active(broad.clone(), false, true);
        let result = checked(
            "#repo=synthetic #type=kind | top(user)",
            None,
            Some(&mixed),
            std::slice::from_ref(&observation),
        );
        assert_eq!(
            result.outcome,
            Outcome::NeedsContext,
            "{broad:?}: {:?}",
            result.grounding
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_RECORD_KIND_AMBIGUOUS")
        );
    }
    for unrelated in [
        Scope {
            repo: Some("other".into()),
            type_: Some("kind".into()),
            ..Scope::default()
        },
        Scope {
            repo: Some("synthetic".into()),
            type_: Some("other".into()),
            ..Scope::default()
        },
    ] {
        let zero = active(unrelated.clone(), true, false);
        let result = checked(
            "#repo=synthetic #type=kind | user=*",
            None,
            Some(&zero),
            std::slice::from_ref(&observation),
        );
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{unrelated:?}: {:?}",
            result.grounding
        );
        let mixed = active(unrelated.clone(), false, true);
        let result = checked(
            "#repo=synthetic #type=kind | top(user)",
            None,
            Some(&mixed),
            std::slice::from_ref(&observation),
        );
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{unrelated:?}: {:?}",
            result.grounding
        );
    }
}

#[test]
fn repackaging_and_unrelated_source_captures_do_not_refresh_a_field_negative() {
    let observation = observation();
    let mut d = data();
    d.fields[0]["coverage"]["observed"] = json!(false);
    d.fields[0]["observation_window"] = json!("2026-01-01T00:00:00Z/2026-01-08T00:00:00Z");
    let mut later_source = d.provenance[0].clone();
    later_source["id"] = json!("prov:later-source");
    later_source["retrieved_at"] = json!("2026-03-05T00:00:00Z");
    later_source["observation_window"] = json!("2026-03-01T00:00:00Z/2026-03-04T00:00:00Z");
    d.provenance.push(later_source);
    d.sources[0]["provenance_ids"] = json!(["prov:later-source"]);
    d.sources[0]["evidence"]["observation_window"] =
        json!("2026-03-01T00:00:00Z/2026-03-04T00:00:00Z");
    let active = pack(d, "2026-03-06T00:00:00Z");
    let result = checked(
        "#repo=synthetic | user=*",
        None,
        Some(&active),
        &[observation],
    );
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.grounding);
    assert!(
        result.grounding.basis["synthetic:*:user"]
            .starts_with("caller-attested query observation;")
    );
}

fn negative_record_query_observation_ordering(target: &str) {
    let older = pack(data(), "2026-01-10T00:00:00Z");
    let qualified_window = "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z";
    for window in [
        None,
        Some("2026-01-02T00:00:00Z/2026-01-07T00:00:00Z"),
        Some(qualified_window),
    ] {
        let mut d = data();
        let record = if target == "source" {
            d.sources[0]["evidence"]["observed"] = json!(false);
            &mut d.sources[0]["evidence"]
        } else {
            d.fields[0]["coverage"]["observed"] = json!(false);
            &mut d.fields[0]
        };
        if let Some(window) = window {
            record["observation_window"] = json!(window);
        }
        let negative = pack(d, "2026-06-01T00:00:00Z");
        negative.validate().unwrap();
        for (start, end, retrieved_at) in [
            (
                "2026-03-01T00:00:00Z",
                "2026-03-02T00:00:00Z",
                "2026-03-03T00:00:00Z",
            ),
            (
                "2026-06-01T00:00:00Z",
                "2026-06-02T00:00:00Z",
                "2026-06-03T00:00:00Z",
            ),
            (
                "2026-07-01T00:00:00Z",
                "2026-07-02T00:00:00Z",
                "2026-07-03T00:00:00Z",
            ),
        ] {
            let observed = observation_in_window(start, end, retrieved_at);
            observed.validate().unwrap();
            let expected =
                if window == Some(qualified_window) || start > negative.created_at.as_str() {
                    Outcome::Ready
                } else {
                    Outcome::NeedsContext
                };
            for (explicit, active) in [
                (Some(&negative), None),
                (None, Some(&negative)),
                (Some(&older), Some(&negative)),
            ] {
                let result = checked(
                    "#repo=synthetic | user=*",
                    explicit,
                    active,
                    std::slice::from_ref(&observed),
                );
                assert_eq!(
                    result.outcome,
                    expected,
                    "{target}, window={window:?}, start={start}, explicit={}, active={}: {:?}",
                    explicit.is_some(),
                    active.is_some(),
                    result.grounding
                );
                let basis = &result.grounding.basis["synthetic:*:user"];
                if expected == Outcome::NeedsContext {
                    assert!(
                        basis.contains("pack measurement remains authoritative"),
                        "{basis}"
                    );
                    assert!(
                        result
                            .grounding
                            .missing
                            .iter()
                            .any(|field| field == "synthetic:*:user")
                    );
                    assert!(
                        result
                            .diagnostics
                            .iter()
                            .any(|diagnostic| diagnostic.code == "CQL_CONTEXT_REQUIRED"
                                && diagnostic.severity == Severity::Error)
                    );
                } else {
                    assert!(
                        basis.starts_with("caller-attested query observation;"),
                        "{basis}"
                    );
                    assert!(result.grounding.missing.is_empty());
                }
            }
        }
    }
}

#[test]
fn source_negatives_need_record_bound_proof_or_a_post_snapshot_query() {
    negative_record_query_observation_ordering("source");
}

#[test]
fn field_negatives_need_record_bound_proof_or_a_post_snapshot_query() {
    negative_record_query_observation_ordering("field");
}

#[test]
fn measured_absence_with_record_bound_proof_can_be_superseded_before_repackaging() {
    let mut d = data();
    d.fields.clear();
    d.sources[0]["evidence"]["measured_fields"] = json!(["user"]);
    d.sources[0]["evidence"]["observation_window"] = d.provenance[0]["observation_window"].clone();
    let negative = pack(d, "2026-06-01T00:00:00Z");
    negative.validate().unwrap();
    let observed = observation_in_window(
        "2026-03-01T00:00:00Z",
        "2026-03-02T00:00:00Z",
        "2026-03-03T00:00:00Z",
    );
    observed.validate().unwrap();
    for (explicit, active) in [(Some(&negative), None), (None, Some(&negative))] {
        let result = checked(
            "#repo=synthetic | user=*",
            explicit,
            active,
            std::slice::from_ref(&observed),
        );
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.grounding);
        assert!(
            result.grounding.basis["synthetic:*:user"]
                .starts_with("caller-attested query observation;")
        );
    }
}

#[test]
fn undated_stale_markers_require_an_observation_window_after_the_snapshot() {
    for marker in ["source", "field", "provenance"] {
        let mut d = data();
        match marker {
            "source" => d.sources[0]["inventory_status"] = json!("stale"),
            "field" => d.fields[0]["refresh_status"] = json!("not-reobserved"),
            _ => d.provenance[0]["coverage_status"] = json!("stale"),
        }
        let active = pack(d, "2026-03-06T00:00:00Z");
        for (observed, expected) in [
            (observation(), Outcome::NeedsContext),
            (
                observation_in_window(
                    "2026-04-01T00:00:00Z",
                    "2026-04-02T00:00:00Z",
                    "2026-04-03T00:00:00Z",
                ),
                Outcome::Ready,
            ),
        ] {
            let result = checked("#repo=synthetic | user=*", None, Some(&active), &[observed]);
            assert_eq!(result.outcome, expected, "{marker}: {:?}", result.grounding);
        }
    }
}

#[test]
fn a_negative_with_qualified_and_stale_proof_keeps_the_snapshot_bound() {
    for target in ["field", "source"] {
        let mut d = data();
        let mut stale = d.provenance[0].clone();
        stale["id"] = json!("prov:stale");
        stale["coverage_status"] = json!("stale");
        d.provenance.push(stale);
        if target == "field" {
            d.fields[0]["coverage"]["observed"] = json!(false);
            d.fields[0]["observation_window"] = d.provenance[0]["observation_window"].clone();
            d.fields[0]["provenance_ids"] = json!(["prov:measurement", "prov:stale"]);
        } else {
            d.sources[0]["evidence"]["observed"] = json!(false);
            d.sources[0]["evidence"]["observation_window"] =
                d.provenance[0]["observation_window"].clone();
            d.sources[0]["provenance_ids"] = json!(["prov:measurement", "prov:stale"]);
        }
        let active = pack(d.clone(), "2026-06-01T00:00:00Z");
        for (observed, expected) in [
            (observation(), Outcome::NeedsContext),
            (
                observation_in_window(
                    "2026-07-01T00:00:00Z",
                    "2026-07-02T00:00:00Z",
                    "2026-07-03T00:00:00Z",
                ),
                Outcome::Ready,
            ),
        ] {
            let result = checked("#repo=synthetic | user=*", None, Some(&active), &[observed]);
            assert_eq!(result.outcome, expected, "{target}: {:?}", result.grounding);
        }
        d.fields[0]["coverage"]["observed"] = json!(true);
        d.sources[0]["evidence"]["observed"] = json!(true);
        let positive = pack(d, "2026-06-01T00:00:00Z");
        let result = checked("#repo=synthetic | user=*", Some(&positive), None, &[]);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{target}: {:?}",
            result.grounding
        );
    }
}

#[test]
fn a_listed_unmeasured_namespace_does_not_contradict_a_saved_observation() {
    let observation = observation();
    let mut d = data();
    d.fields[0]["evidence_kind"] = json!("documented");
    d.fields[0]["coverage"]["observed"] = Value::Null;
    let active = pack(d, "2026-03-06T00:00:00Z");
    let result = checked(
        "#repo=synthetic | user=*",
        None,
        Some(&active),
        &[observation],
    );
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.grounding);
}

#[test]
fn unordered_or_overlapping_measurements_cannot_be_revived() {
    let observation = observation();
    for (created_at, retrieved_at, window) in [
        (
            "2026-01-10T00:00:00Z",
            "2026-01-09",
            "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z",
        ),
        (
            "2026-01-10T00:00:00Z",
            "2026-02-04T00:00:00Z",
            "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z",
        ),
        (
            "2026-01-10T00:00:00Z",
            "2026-01-09T00:00:00Z",
            "2026-01-01T00:00:00Z/2026-02-02T00:00:00Z",
        ),
        (
            "2026-03-06T00:00:00Z",
            "2026-02-03T00:00:00Z",
            "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z",
        ),
    ] {
        let mut d = data();
        d.fields[0]["coverage"]["observed"] = json!(false);
        d.provenance[0]["retrieved_at"] = json!(retrieved_at);
        d.provenance[0]["observation_window"] = json!(window);
        let active = pack(d, created_at);
        let result = checked(
            "#repo=synthetic | user=*",
            None,
            Some(&active),
            std::slice::from_ref(&observation),
        );
        assert_eq!(
            result.outcome,
            Outcome::NeedsContext,
            "{:?}",
            result.grounding
        );
        assert!(result.grounding.basis["synthetic:*:user"].contains("cannot be ordered"));
    }
}

#[test]
fn record_kind_guard_unions_active_and_explicit_evidence_in_both_directions() {
    let with_kinds = |kinds: Value, time| {
        let mut d = data();
        d.sources[0]["relationship"] = json!({"datasets":kinds});
        pack(d, time)
    };
    let first = with_kinds(json!(["first"]), "2026-01-10T00:00:00Z");
    let second = with_kinds(json!(["second"]), "2026-03-04T00:00:00Z");
    let mixed = with_kinds(json!(["first", "second"]), "2026-03-04T00:00:00Z");
    let observation = observation();
    for (explicit, active) in [
        (None, &mixed),
        (Some(&first), &mixed),
        (Some(&mixed), &first),
        (Some(&first), &second),
        (Some(&second), &first),
    ] {
        let result = checked(
            "#repo=synthetic | top(user)",
            explicit,
            Some(active),
            std::slice::from_ref(&observation),
        );
        assert_eq!(
            result.outcome,
            Outcome::NeedsContext,
            "{:?}",
            result.grounding
        );
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_RECORD_KIND_AMBIGUOUS")
            .unwrap();
        assert_eq!(diagnostic.severity, Severity::Error);
        assert!(diagnostic.message.contains("first, second"));
    }
    let result = app::check_with_evidence(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: "#repo=synthetic | top(user)".into(),
            context: Context {
                require_observed: true,
                accept_mixed_record_kinds: true,
                ..Context::default()
            },
        },
        None,
        Some(GroundingEvidence {
            environment: &environment(),
            active_pack: Some(&mixed),
            query_observations: &[observation],
            captured_observations: &[],
            capabilities: None,
        }),
    );
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.grounding);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_RECORD_KIND_AMBIGUOUS" && d.severity == Severity::Warning)
    );
}

#[test]
fn exact_active_namespace_resolves_ambiguity_without_crediting_invalid_observations() {
    let mut d = data();
    let mut other_source = d.sources[0].clone();
    other_source["id"] = json!("env:repo:other-type");
    other_source["selectors"]["type"] = json!("other-type");
    d.sources.push(other_source);
    let mut other_field = d.fields[0].clone();
    other_field["id"] = json!("env:field:other-type:user");
    other_field["source_id"] = json!("env:repo:other-type");
    d.fields.push(other_field);
    let active = pack(d, "2026-01-10T00:00:00Z");
    let observation = observation();
    let result = checked(
        "#repo=synthetic | user=*",
        None,
        Some(&active),
        std::slice::from_ref(&observation),
    );
    assert_eq!(result.outcome, Outcome::Ready);
    assert!(
        result.grounding.basis["synthetic:*:user"].starts_with("caller-attested query observation")
    );
    let mut invalid = observation;
    invalid.fields[0].positive_rows = 0;
    let result = checked("#repo=synthetic | user=*", None, None, &[invalid]);
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(!result.grounding.conflicting.is_empty());
}

#[test]
fn predicted_leads_include_only_scoped_input_fields_and_are_bounded() {
    let leads = app::unverified_leads("#repo=synthetic | status=ok | label:=\"literal-value\" | lower(user,as=normalized) | normalized=alice | select([user,label])").unwrap();
    assert_eq!(
        leads
            .iter()
            .map(|lead| lead.field.as_str())
            .collect::<Vec<_>>(),
        ["status", "user"]
    );
    assert!(leads.iter().all(|lead| lead.source == source()));
    let leads =
        app::unverified_leads("#repo=synthetic | regex(\"(?<derived>.+)\",field=user) | derived=*")
            .unwrap();
    assert_eq!(
        leads
            .iter()
            .map(|lead| lead.field.as_str())
            .collect::<Vec<_>>(),
        ["user"]
    );
    for query in [
        "#repo=synthetic | readFile(\"events.csv\") | user=*",
        "(#repo=synthetic OR #repo=other) | user=*",
        "user=alice",
        "count()",
    ] {
        assert!(app::unverified_leads(query).unwrap().is_empty(), "{query}");
    }
    assert!(app::unverified_leads("unknownFunction()").is_err());
    let fields = (0..1001)
        .map(|index| format!("field{index}"))
        .collect::<Vec<_>>()
        .join(",");
    let error =
        app::unverified_leads(&format!("#repo=synthetic | select([{fields}])")).unwrap_err();
    assert_eq!(error.code, "CQL_LEAD_BUDGET");
}

#[test]
fn a_captured_search_grounds_a_field_under_its_own_basis_and_warning() {
    // A window longer than an import allows, as an agent's own search may have.
    let capture = QueryObservation::from_result(
        br#"#repo="synthetic" | head(5)"#,
        br#"{"result":[{"user":"alice"}]}"#,
        environment(),
        source(),
        "2026-01-01T00:00:00Z".into(),
        "2026-02-02T00:00:00Z".into(),
        "2026-02-03T00:00:00Z".into(),
        QueryResultAssertion::ClientHookCapture,
        std::env::temp_dir()
            .join("synthetic-capture-audit.json")
            .to_string_lossy()
            .into_owned(),
    )
    .unwrap();
    let result = app::check_with_evidence(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: "#repo=synthetic | user=* | count()".into(),
            context: Context {
                require_observed: true,
                ..Context::default()
            },
        },
        None,
        Some(GroundingEvidence {
            environment: &environment(),
            active_pack: None,
            query_observations: &[],
            captured_observations: std::slice::from_ref(&capture),
            capabilities: None,
        }),
    );
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.grounding);
    let basis = &result.grounding.basis["synthetic:*:user"];
    assert!(basis.starts_with("captured search observation;"), "{basis}");
    let codes = result
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect::<Vec<_>>();
    assert!(codes.contains(&"CQL_CAPTURED_OBSERVATION"), "{codes:?}");
    assert!(!codes.contains(&"CQL_QUERY_OBSERVATION"), "{codes:?}");
}

fn family_observation(
    suffix: &str,
    row: Value,
    assertion: QueryResultAssertion,
) -> Result<QueryObservation, Diagnostic> {
    QueryObservation::from_result(
        format!("#repo=synthetic | {suffix}").as_bytes(),
        &serde_json::to_vec(&json!({"result":[row]})).unwrap(),
        environment(),
        source(),
        "2026-02-01T00:00:00Z".into(),
        "2026-02-02T00:00:00Z".into(),
        "2026-02-03T00:00:00Z".into(),
        assertion,
        std::env::temp_dir()
            .join("event-observation.json")
            .to_string_lossy()
            .into_owned(),
    )
}

#[test]
fn exact_event_filters_select_saved_field_evidence() {
    let env = environment();
    let mut d = data();
    d.sources[0]["selectors"]["event_family"] = json!("File");
    let mut tag = d.fields[0].clone();
    tag["id"] = json!("env:field:synthetic:event");
    tag["path"] = json!("event_simpleName");
    tag["is_tag"] = json!(true);
    d.fields.push(tag);
    let file_pack = pack(d, "2026-01-10T00:00:00Z");
    for assertion in [
        QueryResultAssertion::ExactQueryResultTargetWindow,
        QueryResultAssertion::ClientHookCapture,
    ] {
        for (filter, bound) in [("#event_simpleName=Process", true), ("user=*", false)] {
            let saved = [family_observation(
                filter,
                json!({"user":"alice","#event_simpleName":"Process"}),
                assertion,
            )
            .unwrap()];
            let mut evidence = GroundingEvidence {
                environment: &env,
                active_pack: None,
                query_observations: &[],
                captured_observations: &[],
                capabilities: None,
            };
            if assertion == QueryResultAssertion::ClientHookCapture {
                evidence.captured_observations = &saved;
            } else {
                evidence.query_observations = &saved;
            }
            for (event, pack, expected) in [
                ("File", None, Outcome::NeedsContext),
                (
                    "Process",
                    None,
                    if bound {
                        Outcome::Ready
                    } else {
                        Outcome::NeedsContext
                    },
                ),
                ("File", Some(&file_pack), Outcome::Ready),
            ] {
                let context = Context {
                    require_observed: true,
                    ..Context::default()
                };
                let check = app::check_with_evidence(
                    CheckRequest {
                        schema_version: 1,
                        id: None,
                        query: format!("#repo=synthetic | #event_simpleName={event} | user=*"),
                        context: context.clone(),
                    },
                    pack,
                    Some(evidence),
                );
                let request = GenerateRequest {
                    schema_version: 1,
                    id: None,
                    context,
                    input: GenerateInput::Recipe {
                        request: Recipe::CountEvents {
                            source: Scope {
                                event: Some(event.into()),
                                ..source()
                            },
                            filters: vec![Predicate::Exists {
                                field: "user".into(),
                                present: true,
                            }],
                        },
                    },
                };
                let generated = app::generate_with_evidence(request, pack, Some(evidence));
                for result in [&check, &generated] {
                    assert_eq!(
                        result.outcome, expected,
                        "{filter} {event}: {:?}",
                        result.grounding
                    );
                    if pack.is_some() {
                        assert_eq!(
                            result.grounding.basis["synthetic:*:user"],
                            "observed in a bounded sample"
                        );
                    }
                }
                assert_eq!(generated.query.is_some(), expected == Outcome::Ready);
            }
            for (query, strict) in [
                ("#repo=synthetic | user=*", true),
                ("#repo=synthetic | #event_simpleName=File | user=*", false),
                (
                    "#repo=synthetic | in(#event_simpleName,values=[File]) | user=*",
                    false,
                ),
            ] {
                let result = app::check_with_evidence(
                    CheckRequest {
                        schema_version: 1,
                        id: None,
                        query: query.into(),
                        context: Context {
                            require_observed: strict,
                            ..Context::default()
                        },
                    },
                    None,
                    Some(evidence),
                );
                assert_eq!(
                    result.outcome,
                    Outcome::Ready,
                    "{query}: {:?}",
                    result.grounding
                );
                assert!(result.grounding.basis["synthetic:*:user"].contains(&saved[0].id));
            }
        }
    }
}

#[test]
fn only_a_literal_event_filter_binds_an_observation() {
    let observe = |filter, row| {
        family_observation(
            filter,
            row,
            QueryResultAssertion::ExactQueryResultTargetWindow,
        )
    };
    for (filter, expected) in [
        (
            "#event_simpleName=Process | select([user])",
            Some("Process"),
        ),
        (
            "#event_simpleName=Process (#event_simpleName=File OR user=*)",
            Some("Process"),
        ),
        ("#event_simpleName=Process #event_simpleName=File", None),
        ("event_simpleName=Process", None),
        ("#event_simpleName=Proc*", None),
        ("#event_simpleName=/^Process$/", None),
        ("!(#event_simpleName=File)", None),
        (
            "(#event_simpleName=Process OR #event_simpleName=File)",
            None,
        ),
        ("#event_simpleName=?{name=Process}", None),
        ("#event_simpleName=Process | user=\"what?\"", None),
    ] {
        let obs = observe(filter, json!({"user":"alice"})).unwrap();
        assert_eq!(obs.event_family.as_deref(), expected, "{filter}");
    }
    for tag in [json!("File"), json!(false), Value::Null] {
        assert!(
            observe(
                "#event_simpleName=Process",
                json!({"user":"alice","#event_simpleName":tag})
            )
            .is_err()
        );
    }
    assert!(
        observe(
            "#event_simpleName=Process",
            json!({"event_simpleName":"File"})
        )
        .is_ok()
    );
}

fn observed(query: &str, rows: Value) -> Result<Vec<(String, u64)>, Diagnostic> {
    let observation = QueryObservation::from_result(
        query.as_bytes(),
        &serde_json::to_vec(&json!({ "result": rows })).unwrap(),
        environment(),
        source(),
        "2026-02-01T00:00:00Z".into(),
        "2026-02-02T00:00:00Z".into(),
        "2026-02-03T00:00:00Z".into(),
        QueryResultAssertion::ExactQueryResultTargetWindow,
        std::env::temp_dir()
            .join("synthetic-filter-audit.json")
            .to_string_lossy()
            .into_owned(),
    )?;
    Ok(observation
        .fields
        .into_iter()
        .map(|field| (field.field, field.positive_rows))
        .collect())
}

#[test]
fn pure_filters_and_table_projections_record_exactly_the_projected_fields() {
    let rows = json!([
        {"aid": "a1", "ComputerName": "h1", "SrcIP": "10.0.0.1"},
        {"aid": "a2", "ComputerName": "h2", "SrcIP": ""}
    ]);
    let all = [("ComputerName", 2), ("SrcIP", 1), ("aid", 2)];
    for query in [
        r#"#repo="synthetic" | table([aid, ComputerName, SrcIP])"#,
        r#"#repo="synthetic" | in(field=ComputerName, values=["h1", "h2"]) | select([aid, ComputerName, SrcIP])"#,
        r#"#repo="synthetic" | !in(field=ComputerName, values=["h3"]) | select([aid, ComputerName, SrcIP])"#,
        r#"#repo="synthetic" | cidr(SrcIP, subnet=["10.0.0.0/8"]) | select([aid, ComputerName, SrcIP])"#,
        r#"#repo="synthetic" | !cidr(SrcIP, subnet=["192.168.0.0/16"]) | select([aid, ComputerName, SrcIP])"#,
        r#"#repo="synthetic" | wildcard(field=ComputerName, pattern="h*") | select([aid, ComputerName, SrcIP])"#,
        r#"#repo="synthetic" | text:contains(string=ComputerName, substring="h") | select([aid, ComputerName, SrcIP])"#,
        r#"#repo="synthetic" | regex("h[0-9]+", field=ComputerName) | select([aid, ComputerName, SrcIP])"#,
    ] {
        let fields = observed(query, rows.clone()).unwrap_or_else(|e| panic!("{query}: {e:?}"));
        assert_eq!(
            fields,
            all.map(|(field, rows)| (field.to_string(), rows)),
            "{query}"
        );
    }
    let fields = observed(
        r#"#repo="synthetic" | table([aid], limit=10, sortby=aid, order=asc)"#,
        json!([{"aid": "a1"}, {"aid": "a2"}]),
    )
    .unwrap();
    assert_eq!(fields, [("aid".to_string(), 2)]);
    // Host metadata returned beside a projection is ignored, never recorded.
    let fields = observed(
        r#"#repo="synthetic" | select([aid])"#,
        json!([{"aid": "a1", "@timestamp": 1, "@id": "x", "#repo": "synthetic"}]),
    )
    .unwrap();
    assert_eq!(fields, [("aid".to_string(), 1)]);
}

#[test]
fn captures_assignments_aggregates_selectors_and_extra_fields_stay_refused() {
    let derived = "Derived, aliased, aggregate, join and synthetic result pipelines cannot establish direct field observations.";
    let profile = "Query observations require a query accepted by the bundled language profile.";
    let unchanged = "Observation projections must preserve direct unchanged fields.";
    let rows = json!([{"aid": "a1", "ComputerName": "h1"}]);
    for (query, message) in [
        (
            r#"#repo="synthetic" | regex("(?<n>h)", field=ComputerName) | select([aid])"#,
            derived,
        ),
        (
            r#"#repo="synthetic" | regex("h", field=ComputerName, strict=false) | select([aid])"#,
            derived,
        ),
        (
            r##"#repo="synthetic" | in(field="#type", values=[a, b]) | select([aid])"##,
            "Query source selectors must exactly match one attested source.",
        ),
        (
            r##"#repo="synthetic" | !in(field="#type", values=[a, b]) | select([aid])"##,
            "Computed filter calls cannot establish direct query observations.",
        ),
        (
            r#"#repo="synthetic" | table([aid, ComputerName], limit=x+1)"#,
            profile,
        ),
        (
            r#"#repo="synthetic" | table([*])"#,
            "Expected an identifier.",
        ),
        (r#"#repo="synthetic" | table(["a*"])"#, unchanged),
        (
            r#"#repo="synthetic" | select([aid]) | table([aid, ComputerName])"#,
            unchanged,
        ),
        (r#"#repo="synthetic" | eval(n=1) | select([aid])"#, derived),
        (r#"#repo="synthetic" | groupBy([aid])"#, derived),
    ] {
        let error = observed(query, rows.clone()).unwrap_err();
        assert_eq!(error.message, message, "{query}");
    }
    for extra in ["ComputerName", "@rawstring"] {
        let error = observed(
            r#"#repo="synthetic" | select([aid])"#,
            json!([{"aid": "a1", (extra): "x"}]),
        )
        .unwrap_err();
        assert_eq!(
            error.message, "Result contains a field outside its unchanged projection.",
            "{extra}"
        );
    }
}

#[test]
fn active_inventory_negatives_preserve_basis_and_compare_fields_in_lenient_mode() {
    const WINDOW: &str = "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z";
    for (field, observed, stale, saved_observation, warn) in [
        ("user", false, false, None, true),
        ("user", true, true, None, false),
        ("missing", true, true, None, true),
        ("@ingesttimestamp", true, true, None, false),
        ("user", false, false, Some(observation()), false),
    ] {
        let mut data = data();
        if stale {
            data.sources[0]["inventory_status"] = json!("stale");
        }
        data.fields[0]["coverage"]["observed"] = json!(observed);
        data.fields[0]["observation_window"] = json!(WINDOW);
        let active = pack(data, "2026-01-10T00:00:00Z");
        let result = app::check_with_evidence(
            CheckRequest {
                schema_version: 1,
                id: None,
                query: format!("#repo=synthetic | {field}=*"),
                context: Context::default(),
            },
            Some(&active),
            Some(GroundingEvidence {
                environment: &active.environment,
                active_pack: Some(&active),
                query_observations: saved_observation.as_slice(),
                captured_observations: &[],
                capabilities: None,
            }),
        );
        let basis = &result.grounding.basis[&format!("synthetic:*:{field}")];
        let prefix = if saved_observation.is_some() {
            "caller-attested query observation"
        } else {
            "stale, not-reobserved or nonobserved pack measurement remains authoritative"
        };
        assert!(basis.starts_with(prefix), "{basis}");
        if field.starts_with('@') {
            assert!(
                basis.ends_with("; CQL_UNMAPPED_FIELD skipped: metadata field"),
                "{basis}"
            );
        } else {
            assert!(!basis.contains("CQL_UNMAPPED_FIELD skipped"), "{basis}");
        }
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_UNMAPPED_FIELD");
        assert_eq!(warning.is_some(), warn, "{field}: {result:?}");
        if !observed && warn {
            assert!(warning.unwrap().message.contains(WINDOW), "{result:?}");
        }
    }
}
