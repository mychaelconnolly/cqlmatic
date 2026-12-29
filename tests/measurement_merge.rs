use cqlmatic::{
    app,
    contracts::{CheckRequest, Cloud, Context, EnvironmentId, Outcome, Scope},
    discovery::{self, DiscoverRequest},
    environment::{self, Pack, PackData},
    inventory::{self, InventoryState, PackReference, TargetScope},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn pack(end: &str, retrieved: &str, created: &str, observed: bool, rate: Option<f64>) -> Pack {
    let window = format!("2026-01-01T00:00:00Z/{end}");
    let proof = format!("prov:field:{end}:{retrieved}");
    let volume = format!("prov:volume:{end}:{retrieved}");
    Pack::new(
        EnvironmentId { cloud: Cloud::Us1, tenant: "0".repeat(32), view: "search-all".into() },
        created.into(),
        PackData {
            sources: vec![json!({"id":"env:repo:events","kind":"repo","name":"events",
                "inventory_status":"observed-only","selectors":{"repo":"events"},
                "evidence":{"observed":true,"observation_window":window,"measured_fields":["key"]},
                "provenance_ids":[volume]})],
            fields: vec![json!({"id":"env:field:key","source_id":"env:repo:events","path":"key",
                "data_type":"unknown","is_tag":false,"evidence_kind":"observed",
                "observation_window":window,"coverage":{"observed":observed,"rate":rate},"provenance_ids":[proof]})],
            provenance: [proof,volume].into_iter().map(|id| json!({"id":id,"source_type":"mcp-observation",
                "canonical_source":"Synthetic measurement","retrieved_at":retrieved,"observation_window":window,
                "redaction_status":"none","coverage_status":"observed-only"})).collect(),
            ..PackData::default()
        },
    ).unwrap()
}

fn field(pack: &Pack) -> &Value {
    &pack.data.fields[0]
}

fn source_pack(end: &str, retrieved: &str, created: &str, observed: bool) -> Pack {
    let mut pack = pack(end, retrieved, created, true, None);
    pack.data.fields.clear();
    pack.data.sources[0]["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("measured_fields");
    pack.data.sources[0]["evidence"]["observed"] = json!(observed);
    pack.content_digest = pack.digest().unwrap();
    pack.validate().unwrap();
    pack
}

#[test]
fn older_or_tied_opposite_source_measurements_keep_the_map_in_both_directions() {
    for (previous, incoming) in [(true, false), (false, true)] {
        let old = source_pack(
            "2026-01-03T00:00:00Z",
            "2026-01-04T00:00:00Z",
            "2026-01-04T00:00:00Z",
            previous,
        );
        let before = serde_json::to_vec(&old).unwrap();
        for (end, retrieved) in [
            ("2026-01-02T00:00:00Z", "2026-01-05T00:00:00Z"),
            ("2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z"),
        ] {
            let candidate = source_pack(end, retrieved, "2026-01-06T00:00:00Z", incoming);
            let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
            assert_eq!(merged.data.sources[0], old.data.sources[0]);
            assert_eq!(notices.len(), 1);
            assert_eq!(notices[0].code, "SOURCE_MEASUREMENT_NOT_APPLIED");
            assert!(notices[0].message.contains(end));
            assert!(notices[0].message.contains("2026-01-03T00:00:00Z"));
            let error = environment::merge_historical(&old, &candidate).unwrap_err();
            assert!(
                error
                    .message
                    .starts_with("Source measurement ordering conflict")
            );
            assert_eq!(serde_json::to_vec(&old).unwrap(), before);
        }
    }
}

fn pack_with_user_sample() -> Pack {
    let mut old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        true,
        None,
    );
    old.data.fields[0]["id"] = json!("env:field:slot");
    old.data.fields[0]["path"] = json!("user");
    old.data.sources[0]["evidence"]["measured_fields"] = json!(["user"]);
    old.data.values.push(json!({
        "id":"env:value:user:alice","field_id":"env:field:slot","value":"alice",
        "value_kind":"sample","vocabulary":"sampled","evidence_kind":"observed",
        "provenance_ids":[old.data.fields[0]["provenance_ids"][0]]
    }));
    old.content_digest = old.digest().unwrap();
    old.validate().unwrap();
    old
}

#[test]
fn a_reused_field_id_cannot_rebind_a_retained_sample() {
    let old = pack_with_user_sample();
    let before = serde_json::to_vec(&old).unwrap();
    for (path, tag, different_source) in [
        ("host", false, false),
        ("user", true, false),
        ("user", false, true),
    ] {
        let mut candidate = pack(
            "2026-01-04T00:00:00Z",
            "2026-01-05T00:00:00Z",
            "2026-01-06T00:00:00Z",
            true,
            None,
        );
        candidate.data.fields[0]["id"] = json!("env:field:slot");
        candidate.data.fields[0]["path"] = json!(path);
        candidate.data.fields[0]["is_tag"] = json!(tag);
        candidate.data.sources[0]["evidence"]["measured_fields"] =
            json!([if tag { format!("#{path}") } else { path.into() }]);
        if different_source {
            candidate.data.sources[0]["id"] = json!("env:repo:other");
            candidate.data.sources[0]["selectors"]["repo"] = json!("other");
            candidate.data.fields[0]["source_id"] = json!("env:repo:other");
        }
        candidate.content_digest = candidate.digest().unwrap();
        candidate.validate().unwrap();
        let candidate_before = serde_json::to_vec(&candidate).unwrap();
        let error = environment::merge(&old, &candidate).unwrap_err();
        assert!(error.message.contains("field ID"));
        assert_eq!(serde_json::to_vec(&old).unwrap(), before);
        assert_eq!(serde_json::to_vec(&candidate).unwrap(), candidate_before);
    }
}

#[test]
fn changed_ids_for_the_same_semantic_field_preserve_and_remap_samples() {
    let old = pack_with_user_sample();
    let mut candidate = pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-06T00:00:00Z",
        true,
        None,
    );
    candidate.data.sources[0]["id"] = json!("env:repo:fresh");
    candidate.data.sources[0]["evidence"]["measured_fields"] = json!(["user"]);
    candidate.data.fields[0]["id"] = json!("env:field:fresh");
    candidate.data.fields[0]["source_id"] = json!("env:repo:fresh");
    candidate.data.fields[0]["path"] = json!("user");
    let mut sample = old.data.values[0].clone();
    sample["id"] = json!("env:value:user:bob");
    sample["field_id"] = json!("env:field:fresh");
    sample["value"] = json!("bob");
    sample["provenance_ids"] = candidate.data.fields[0]["provenance_ids"].clone();
    candidate.data.values.push(sample);
    candidate.content_digest = candidate.digest().unwrap();
    candidate.validate().unwrap();
    let merged = environment::merge(&old, &candidate).unwrap();
    merged.validate().unwrap();
    assert_eq!(merged.data.fields.len(), 1);
    assert_eq!(field(&merged)["id"], "env:field:slot");
    assert_eq!(field(&merged)["path"], "user");
    assert_eq!(field(&merged)["source_id"], "env:repo:events");
    assert_eq!(merged.data.values[0], old.data.values[0]);
    assert_eq!(merged.data.values[1]["field_id"], "env:field:slot");
    assert_eq!(merged.data.values[1]["value"], "bob");
}

#[test]
fn older_or_tied_consistent_source_measurements_preserve_current_proof() {
    for observed in [true, false] {
        let old = source_pack(
            "2026-01-03T00:00:00Z",
            "2026-01-04T00:00:00Z",
            "2026-01-04T00:00:00Z",
            observed,
        );
        for (end, retrieved) in [
            ("2026-01-02T00:00:00Z", "2026-01-05T00:00:00Z"),
            ("2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z"),
        ] {
            let candidate = source_pack(end, retrieved, "2026-01-06T00:00:00Z", observed);
            let merged = environment::merge(&old, &candidate).unwrap();
            assert_eq!(merged.data.sources[0], old.data.sources[0]);
            let history = &candidate.data.provenance[1];
            assert!(merged.data.provenance.contains(history));
            if end != "2026-01-03T00:00:00Z" {
                assert!(
                    !merged.data.sources[0]["provenance_ids"]
                        .as_array()
                        .unwrap()
                        .contains(&history["id"])
                );
            }
        }
    }
}

#[test]
fn newer_opposite_source_measurements_replace_current_proof_in_both_directions() {
    for (previous, incoming) in [(true, false), (false, true)] {
        let old = source_pack(
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "2026-06-01T00:00:00Z",
            previous,
        );
        let candidate = source_pack(
            "2026-01-04T00:00:00Z",
            "2026-07-02T00:00:00Z",
            "2026-07-03T00:00:00Z",
            incoming,
        );
        let merged = environment::merge(&old, &candidate).unwrap();
        assert_eq!(merged.data.sources[0], candidate.data.sources[0]);
        assert!(merged.data.provenance.contains(&old.data.provenance[1]));
        assert!(
            !merged.data.sources[0]["provenance_ids"]
                .as_array()
                .unwrap()
                .contains(&old.data.provenance[1]["id"])
        );
    }
}

#[test]
fn opposite_source_decisions_keep_undated_map_evidence_and_refuse_undated_input() {
    for (previous, incoming) in [(true, false), (false, true)] {
        for missing_window in ["retained", "incoming", "both"] {
            let mut old = source_pack(
                "2026-01-02T00:00:00Z",
                "2026-01-03T00:00:00Z",
                "2026-06-01T00:00:00Z",
                previous,
            );
            let mut candidate = source_pack(
                "2026-03-02T00:00:00Z",
                "2026-07-02T00:00:00Z",
                "2026-07-03T00:00:00Z",
                incoming,
            );
            if missing_window != "incoming" {
                old.data.sources[0]["evidence"]["observation_window"] = Value::Null;
                old.content_digest = old.digest().unwrap();
            }
            if missing_window != "retained" {
                candidate.data.sources[0]["evidence"]["observation_window"] = Value::Null;
                candidate.content_digest = candidate.digest().unwrap();
            }
            old.validate().unwrap();
            candidate.validate().unwrap();
            if missing_window == "retained" {
                let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
                assert_eq!(merged.data.sources[0], old.data.sources[0]);
                assert_eq!(notices.len(), 1);
                assert_eq!(notices[0].code, "SOURCE_MEASUREMENT_NOT_APPLIED");
                assert!(
                    environment::merge_historical(&old, &candidate)
                        .unwrap_err()
                        .message
                        .starts_with("Source measurement ordering conflict")
                );
            } else {
                assert!(
                    environment::merge(&old, &candidate)
                        .unwrap_err()
                        .message
                        .starts_with("Source measurement ordering conflict")
                );
            }
        }
    }
}

#[test]
fn an_unqualified_source_refresh_preserves_current_positive_proof() {
    let old = source_pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        true,
    );
    for observed in [json!(true), Value::Null] {
        let mut candidate = source_pack(
            "2026-01-04T00:00:00Z",
            "2026-01-05T00:00:00Z",
            "2026-01-06T00:00:00Z",
            true,
        );
        candidate.data.sources[0]["evidence"]["observed"] = observed;
        candidate.data.provenance[1]["coverage_status"] = json!("partial");
        candidate.content_digest = candidate.digest().unwrap();
        candidate.validate().unwrap();
        let merged = environment::merge(&old, &candidate).unwrap();
        assert_eq!(merged.data.sources[0], old.data.sources[0]);
        assert!(
            merged
                .data
                .provenance
                .contains(&candidate.data.provenance[1])
        );
    }
}

#[test]
fn an_older_source_refresh_cannot_demote_an_omitted_newer_field() {
    let old = pack(
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        "2026-01-04T00:00:00Z",
        true,
        None,
    );
    let mut candidate = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-06T00:00:00Z",
        true,
        None,
    );
    candidate.data.fields.clear();
    candidate.data.sources[0]["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("measured_fields");
    candidate.content_digest = candidate.digest().unwrap();
    candidate.validate().unwrap();
    let merged = environment::merge(&old, &candidate).unwrap();
    assert_eq!(merged.data.sources[0], old.data.sources[0]);
    assert_eq!(field(&merged), field(&old));
}

#[test]
fn a_retained_source_measurement_does_not_block_a_newer_explicit_field_measurement() {
    let old = pack(
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        "2026-01-04T00:00:00Z",
        true,
        Some(0.5),
    );
    let mut candidate = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-06T00:00:00Z",
        true,
        Some(0.7),
    );
    let window = "2026-01-01T00:00:00Z/2026-01-04T00:00:00Z";
    candidate.data.fields[0]["observation_window"] = json!(window);
    candidate.data.provenance[0]["observation_window"] = json!(window);
    candidate.content_digest = candidate.digest().unwrap();
    candidate.validate().unwrap();
    let merged = environment::merge(&old, &candidate).unwrap();
    assert_eq!(merged.data.sources[0], old.data.sources[0]);
    assert_eq!(field(&merged), field(&candidate));
}

#[test]
fn a_backdated_opposite_measurement_cannot_replace_a_newer_negative() {
    let old = pack(
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        "2026-01-04T00:00:00Z",
        false,
        Some(0.0),
    );
    let candidate = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-06T00:00:00Z",
        true,
        Some(0.5),
    );
    let before = old.content_digest.clone();
    let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
    assert_eq!(field(&merged), field(&old));
    assert!(notices.iter().any(|notice| {
        notice.code == "FIELD_MEASUREMENT_NOT_APPLIED" && notice.message.contains("key")
    }));
    let error = environment::merge_historical(&old, &candidate).unwrap_err();
    assert!(error.message.contains("ordering conflict"));
    assert_eq!(old.content_digest, before);
}

#[test]
fn an_older_consistent_measurement_is_history_without_refreshing_the_field() {
    let old = pack(
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        "2026-01-04T00:00:00Z",
        false,
        None,
    );
    let candidate = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-06T00:00:00Z",
        false,
        Some(0.0),
    );
    let merged = environment::merge(&old, &candidate).unwrap();
    assert_eq!(field(&merged), field(&old));
    let losing = &candidate.data.fields[0]["provenance_ids"][0];
    assert!(
        merged
            .data
            .provenance
            .iter()
            .any(|proof| proof["id"] == *losing)
    );
    assert!(
        !field(&merged)["provenance_ids"]
            .as_array()
            .unwrap()
            .contains(losing)
    );
}

fn check_declaration_on_retained_tags(observed: bool) {
    let mut old = pack(
        "2026-01-05T00:00:00Z",
        "2026-01-05T01:00:00Z",
        "2026-01-05T02:00:00Z",
        false,
        Some(0.0),
    );
    let mut candidate = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-06T01:00:00Z",
        "2026-01-06T02:00:00Z",
        observed,
        Some(if observed { 0.5 } else { 0.0 }),
    );
    for pack in [&mut old, &mut candidate] {
        pack.data.fields[0]["is_tag"] = json!(true);
        pack.data.sources[0]["evidence"]["measured_fields"] = json!(["#key"]);
    }
    let mut hash_tag = field(&old).clone();
    hash_tag["id"] = json!("env:field:#key");
    hash_tag["path"] = json!("#key");
    hash_tag["coverage"]["declared"] = json!(false);
    old.data.fields.push(hash_tag);
    candidate.data.sources[0]["parser_contract"] = json!({
        "source":"Synthetic parser declaration", "parser":"synthetic",
        "retrieved_at":"2026-01-01T00:00:00Z", "declared_fields":["key"], "fields_to_tag":["key"]
    });
    let proof = json!("prov:contract:key");
    candidate.data.provenance.push(json!({
        "id":proof, "source_type":"manual-curation", "canonical_source":"Synthetic parser declaration",
        "retrieved_at":"2026-01-01T00:00:00Z", "redaction_status":"none", "coverage_status":"declared-only"
    }));
    candidate.data.fields[0]["coverage"]["declared"] = json!(true);
    candidate.data.fields[0]["is_array"] = json!(true);
    candidate.data.fields[0]["provenance_ids"]
        .as_array_mut()
        .unwrap()
        .push(proof.clone());
    for pack in [&mut old, &mut candidate] {
        pack.content_digest = pack.digest().unwrap();
        pack.validate().unwrap();
    }

    if !observed {
        let historical = environment::merge_historical(&old, &candidate).unwrap();
        assert_eq!(historical.data.fields, old.data.fields);
    }
    let imported = environment::import_update(&old, &candidate, &BTreeSet::new()).unwrap();
    assert_eq!(imported.pack.data.fields, old.data.fields);

    let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
    assert_eq!(
        notices
            .iter()
            .any(|d| d.code == "FIELD_MEASUREMENT_NOT_APPLIED"),
        observed
    );
    let expected: Vec<_> = old
        .data
        .fields
        .iter()
        .cloned()
        .map(|mut field| {
            field["coverage"]["declared"] = json!(true);
            field["provenance_ids"]
                .as_array_mut()
                .unwrap()
                .push(proof.clone());
            field
        })
        .collect();
    assert_eq!(merged.data.fields, expected);
    for key in ["evidence", "provenance_ids", "inventory_status"] {
        assert_eq!(merged.data.sources[0][key], old.data.sources[0][key]);
    }
    assert_eq!(
        merged.data.sources[0]["parser_contract"],
        candidate.data.sources[0]["parser_contract"]
    );
}

#[test]
fn an_older_conflicting_measurement_still_declares_both_spellings_of_a_tag() {
    check_declaration_on_retained_tags(true);
}

#[test]
fn an_older_agreeing_measurement_still_declares_both_spellings_of_a_tag() {
    check_declaration_on_retained_tags(false);
}

#[test]
fn tied_presence_and_fill_rate_conflicts_keep_the_field_and_warn() {
    let old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        true,
        Some(0.5),
    );
    for (observed, rate) in [(false, Some(0.0)), (true, Some(0.7))] {
        let candidate = pack(
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "2026-01-05T00:00:00Z",
            observed,
            rate,
        );
        let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
        assert_eq!(field(&merged), field(&old));
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].code, "FIELD_MEASUREMENT_NOT_APPLIED");
        assert_eq!(notices[0].message.contains("key"), !observed);
        assert!(environment::merge_historical(&old, &candidate).is_err());
    }
    let candidate = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-05T00:00:00Z",
        true,
        None,
    );
    let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
    assert_eq!(field(&merged), field(&old));
    assert!(notices.is_empty());
}

#[test]
fn older_presence_and_fill_rate_disagreements_share_one_notice_per_source() {
    let mut old = pack(
        "2026-01-04T00:00:00Z",
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        true,
        Some(0.5),
    );
    let mut candidate = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-06T00:00:00Z",
        "2026-01-06T00:00:00Z",
        true,
        Some(0.7),
    );
    for (pack, observed) in [(&mut old, true), (&mut candidate, false)] {
        for (path, is_tag) in [("category", true), ("duration", false)] {
            let mut extra = field(pack).clone();
            extra["id"] = json!(format!("env:field:{path}"));
            extra["path"] = json!(path);
            extra["is_tag"] = json!(is_tag);
            if is_tag {
                extra["coverage"] = json!({"observed": observed, "rate": null});
            }
            pack.data.fields.push(extra);
        }
        pack.content_digest = pack.digest().unwrap();
    }
    let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
    assert_eq!(merged.data.fields, old.data.fields);
    assert_eq!(notices.len(), 1, "{notices:?}");
    let notice = &notices[0];
    assert_eq!(notice.code, "FIELD_MEASUREMENT_NOT_APPLIED");
    for expected in [
        "#category",
        "2026-01-04T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "2 fields",
    ] {
        assert!(notice.message.contains(expected), "{}", notice.message);
    }
    for hidden in ["key", "duration"] {
        assert!(!notice.message.contains(hidden), "{}", notice.message);
    }
    let updated = environment::import_update(&old, &candidate, &BTreeSet::new()).unwrap();
    assert_eq!(merged.data.fields, updated.pack.data.fields);
}

#[test]
fn dated_field_and_tag_observations_follow_update_import_against_undated_positive() {
    for is_tag in [false, true] {
        let mut old = pack(
            "2026-01-02T00:00:00Z",
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            true,
            Some(0.5),
        );
        old.data.fields[0]["observation_window"] = Value::Null;
        old.data.fields[0]["is_tag"] = json!(is_tag);
        old.content_digest = old.digest().unwrap();
        for (seen, rate) in [(true, 0.9), (false, 0.0)] {
            let mut candidate = pack(
                "2026-01-04T00:00:00Z",
                "2026-01-04T00:00:00Z",
                "2026-01-05T00:00:00Z",
                seen,
                Some(rate),
            );
            candidate.data.fields[0]["is_tag"] = json!(is_tag);
            candidate.content_digest = candidate.digest().unwrap();
            let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
            let updated = environment::import_update(&old, &candidate, &BTreeSet::new()).unwrap();
            assert_eq!(field(&merged), field(&updated.pack));
            assert_eq!(field(&merged), field(if seen { &candidate } else { &old }));
            assert_eq!(notices.len(), usize::from(!seen), "{notices:?}");
            if !seen {
                let notice = &notices[0];
                assert_eq!(notice.code, "FIELD_MEASUREMENT_NOT_APPLIED");
                assert!(notice.message.contains("undated"), "{}", notice.message);
                assert!(notice.message.contains(if is_tag { "#key" } else { "key" }));
            }
            assert!(environment::merge_historical(&old, &candidate).is_err());
        }
    }
}

#[test]
fn a_newer_opposite_measurement_replaces_current_proof_without_relinking_history() {
    let old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        false,
        None,
    );
    let candidate = pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-06T00:00:00Z",
        true,
        Some(0.5),
    );
    let merged = environment::merge(&old, &candidate).unwrap();
    assert_eq!(field(&merged), field(&candidate));
    let historical = &field(&old)["provenance_ids"][0];
    assert!(
        merged
            .data
            .provenance
            .iter()
            .any(|proof| proof["id"] == *historical)
    );
    assert!(
        !field(&merged)["provenance_ids"]
            .as_array()
            .unwrap()
            .contains(historical)
    );
}

#[test]
fn snapshot_monotonicity_remains_required_in_addition_to_field_measurement_ordering() {
    let old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-07-01T00:00:00Z",
        false,
        None,
    );
    let candidate = pack(
        "2026-05-02T00:00:00Z",
        "2026-06-01T00:00:00Z",
        "2026-06-02T00:00:00Z",
        true,
        None,
    );
    let before = old.content_digest.clone();
    assert!(
        environment::merge(&old, &candidate)
            .unwrap_err()
            .message
            .contains("older or same-time")
    );
    assert_eq!(old.content_digest, before);
}

#[test]
fn an_unorderable_legacy_negative_cannot_be_promoted_by_snapshot_creation_time() {
    let mut old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        false,
        None,
    );
    old.data.fields[0]["observation_window"] = Value::Null;
    old.content_digest = old.digest().unwrap();
    let candidate = pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-06T00:00:00Z",
        true,
        None,
    );
    let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
    assert_eq!(field(&merged), field(&old));
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].code, "FIELD_MEASUREMENT_NOT_APPLIED");
    assert!(
        environment::merge_historical(&old, &candidate)
            .unwrap_err()
            .message
            .contains("orderable")
    );
}

#[test]
fn a_zero_facet_is_measured_without_a_population_rate_or_full_inventory_completion() {
    let pack = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        false,
        None,
    );
    let mut state = InventoryState::new("2026-01-03T00:00:00Z").unwrap();
    state
        .confirm(
            pack.environment.clone(),
            TargetScope::SelectedSources,
            "Synthetic scope".into(),
            vec![Scope {
                repo: Some("events".into()),
                ..Scope::default()
            }],
            "2026-01-03T00:00:00Z",
        )
        .unwrap();
    let reference = PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: "/synthetic/pack.json".into(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-03T00:00:00Z".into(),
        discovery_run: None,
    };
    state.active_pack = Some(reference.clone());
    state.packs.push(reference);
    let status = inventory::assess(&state, &[pack]).unwrap();
    assert!(status.sources[0].fields[0].measured);
    assert!(!status.sources[0].fields[0].observed);
    assert!(!status.full_map_complete);
}

fn set_start(pack: &mut Pack, start: &str) {
    let end = pack.data.fields[0]["observation_window"]
        .as_str()
        .unwrap()
        .split_once('/')
        .unwrap()
        .1;
    let window = format!("{start}/{end}");
    pack.data.fields[0]["observation_window"] = json!(window);
    pack.data.sources[0]["evidence"]["observation_window"] = json!(window);
    for proof in &mut pack.data.provenance {
        proof["observation_window"] = json!(window);
    }
    pack.content_digest = pack.digest().unwrap();
}

#[test]
fn daily_runs_use_the_import_date_for_undated_negative_fields() {
    for marked in [false, true] {
        let imported_at = "2026-01-04T00:00:00Z";
        let mut map = pack(
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            imported_at,
            marked,
            None,
        );
        map.data.fields[0]
            .as_object_mut()
            .unwrap()
            .remove("observation_window");
        if marked {
            map.data.fields[0]["refresh_status"] = json!("not-reobserved");
        }
        map.content_digest = map.digest().unwrap();
        let original = field(&map).clone();
        for (start, end, seen) in [(3, 4, false), (4, 5, false), (5, 6, true)] {
            let mut run = pack(
                &format!("2026-01-{end:02}T00:00:00Z"),
                &format!("2026-01-{end:02}T01:00:00Z"),
                &format!("2026-01-{end:02}T02:00:00Z"),
                true,
                None,
            );
            set_start(&mut run, &format!("2026-01-{start:02}T00:00:00Z"));
            let (merged, notices) = environment::merge_with_notices(&map, &run).unwrap();
            if seen {
                assert_eq!(field(&merged), field(&run));
                assert!(notices.is_empty(), "{notices:?}");
            } else {
                assert_eq!(field(&merged), &original);
                assert_eq!(notices.len(), 1, "{notices:?}");
                assert_eq!(notices[0].code, "FIELD_MEASUREMENT_NOT_APPLIED");
                assert!(notices[0].message.contains(imported_at), "{notices:?}");
            }
            // Each refresh reads the saved map again.
            map = serde_json::from_slice(&serde_json::to_vec(&merged).unwrap()).unwrap();
            let checked = app::check(
                CheckRequest {
                    schema_version: 1,
                    id: None,
                    query: "#repo=events | key=* | count()".into(),
                    parameters: Default::default(),
                    context: Context {
                        require_observed: true,
                        ..Context::default()
                    },
                },
                Some(&map),
            );
            assert_eq!(
                checked.outcome,
                if seen {
                    Outcome::Ready
                } else {
                    Outcome::NeedsContext
                }
            );
        }
    }
}

#[test]
fn a_legacy_cumulative_map_freezes_the_current_date_on_first_write() {
    let mut initial = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        false,
        None,
    );
    initial.data.fields[0]["observation_window"] = Value::Null;
    initial.content_digest = initial.digest().unwrap();
    let mut unrelated = source_pack(
        "2026-01-06T00:00:00Z",
        "2026-01-06T01:00:00Z",
        "2026-01-06T02:00:00Z",
        true,
    );
    unrelated.data.sources[0]["id"] = json!("env:repo:other");
    unrelated.data.sources[0]["selectors"]["repo"] = json!("other");
    unrelated.content_digest = unrelated.digest().unwrap();
    let legacy = environment::merge_historical_with_writer(
        &initial,
        &unrelated,
        "0.1.20",
        &initial.knowledge_revision,
    )
    .unwrap();
    let legacy: Pack = serde_json::from_slice(&serde_json::to_vec(&legacy).unwrap()).unwrap();
    legacy.validate().unwrap();
    assert_eq!(field(&legacy), field(&initial));

    let mut new = pack(
        "2026-01-06T00:00:00Z",
        "2026-01-07T00:00:00Z",
        "2026-01-07T01:00:00Z",
        true,
        None,
    );
    set_start(&mut new, "2026-01-04T00:00:00Z");
    let (kept, notices) = environment::merge_with_notices(&legacy, &new).unwrap();
    assert_eq!(field(&kept), field(&initial));
    assert!(notices[0].message.contains(&legacy.created_at));
    set_start(&mut new, "2026-01-05T00:00:00Z");
    let updated = environment::import_update(&legacy, &new, &BTreeSet::new()).unwrap();
    assert_eq!(field(&updated.pack), field(&initial));
    let mut followup = pack(
        "2026-01-07T06:00:00Z",
        "2026-01-07T07:00:00Z",
        "2026-01-07T08:00:00Z",
        true,
        None,
    );
    set_start(&mut followup, "2026-01-06T03:00:00Z");
    let (refreshed, notices) = environment::merge_with_notices(&kept, &followup).unwrap();
    assert_eq!(field(&refreshed), field(&followup));
    assert!(notices.is_empty(), "{notices:?}");
}

#[test]
fn a_refresh_that_omits_a_dated_field_starts_a_new_boundary() {
    let initial = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        true,
        None,
    );
    let omission = source_pack(
        "2026-01-05T00:00:00Z",
        "2026-01-05T01:00:00Z",
        "2026-01-05T02:00:00Z",
        true,
    );
    let omitted = environment::merge(&initial, &omission).unwrap();
    assert_eq!(field(&omitted)["refresh_status"], "not-reobserved");
    let mut later = pack(
        "2026-01-07T00:00:00Z",
        "2026-01-07T01:00:00Z",
        "2026-01-07T02:00:00Z",
        true,
        None,
    );
    set_start(&mut later, "2026-01-05T00:00:00Z");
    let (kept, notices) = environment::merge_with_notices(&omitted, &later).unwrap();
    assert_eq!(field(&kept), field(&omitted));
    assert!(notices[0].message.contains(&omission.created_at));
    set_start(&mut later, "2026-01-06T00:00:00Z");
    let refreshed = environment::merge(&omitted, &later).unwrap();
    assert_eq!(field(&refreshed), field(&later));
}

fn undated_source_negative() -> Pack {
    let mut old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-06-01T00:00:00Z",
        false,
        None,
    );
    old.data.sources[0]["evidence"] = json!({"observed":false});
    old.content_digest = old.digest().unwrap();
    old
}

#[test]
fn an_undated_source_negative_requires_qualified_post_snapshot_measurement() {
    let old = undated_source_negative();
    let before = serde_json::to_vec(&old).unwrap();
    for (start, end, proof) in [
        ("2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z", "qualified"),
        ("2026-06-01T00:00:00Z", "2026-07-02T00:00:00Z", "qualified"),
        ("2026-07-01T00:00:00Z", "2026-07-02T00:00:00Z", "qualified"),
        ("2026-07-01T00:00:00Z", "2026-07-02T00:00:00Z", "partial"),
        ("2026-07-01T00:00:00Z", "2026-07-02T00:00:00Z", "mismatched"),
    ] {
        let mut candidate = pack(
            end,
            "2026-07-02T00:00:00Z",
            "2026-07-03T00:00:00Z",
            true,
            None,
        );
        set_start(&mut candidate, start);
        if proof != "qualified" {
            candidate.data.sources[0]["evidence"]
                .as_object_mut()
                .unwrap()
                .remove("measured_fields");
            if proof == "partial" {
                candidate.data.provenance[1]["coverage_status"] = json!("partial");
            } else {
                candidate.data.provenance[1]["observation_window"] =
                    json!("2026-01-01T00:00:00Z/2026-01-02T00:00:00Z");
            }
            candidate.content_digest = candidate.digest().unwrap();
        }
        old.validate().unwrap();
        candidate.validate().unwrap();
        if start == "2026-07-01T00:00:00Z" && proof == "qualified" {
            let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
            merged.validate().unwrap();
            assert!(notices.is_empty(), "{notices:?}");
            assert_eq!(merged.data.sources[0], candidate.data.sources[0]);
            assert_eq!(field(&merged), field(&candidate));
            let result = app::check(
                CheckRequest {
                    parameters: Default::default(),
                    schema_version: 1,
                    id: None,
                    query: "#repo=events | key=* | count()".into(),
                    context: Context {
                        require_observed: true,
                        ..Context::default()
                    },
                },
                Some(&merged),
            );
            assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.grounding);
        } else if proof == "qualified" {
            // Qualified straddling/earlier positive keeps the undated negative source, emits a
            // structured notice, and still applies independently eligible fields.
            let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
            merged.validate().unwrap();
            assert_eq!(merged.data.sources[0], old.data.sources[0]);
            assert_eq!(field(&merged), field(&candidate));
            assert_eq!(notices.len(), 1, "{notices:?}");
            assert_eq!(notices[0].code, "SOURCE_MEASUREMENT_NOT_APPLIED");
            assert!(notices[0].message.contains("2026-06-01T00:00:00Z"));
            assert!(notices[0].message.contains("2026-06-01T00:00:01Z"));
            let result = app::check(
                CheckRequest {
                    parameters: Default::default(),
                    schema_version: 1,
                    id: None,
                    query: "#repo=events | key=* | count()".into(),
                    context: Context {
                        require_observed: true,
                        ..Context::default()
                    },
                },
                Some(&merged),
            );
            assert_eq!(result.outcome, Outcome::NeedsContext);
            let error = environment::merge_historical(&old, &candidate).unwrap_err();
            assert!(
                error
                    .message
                    .starts_with("Source measurement ordering conflict"),
                "{start} {proof}: {}",
                error.message
            );
        } else {
            let error = environment::merge(&old, &candidate).unwrap_err();
            assert!(
                error
                    .message
                    .starts_with("Source measurement ordering conflict"),
                "{start} {proof}: {}",
                error.message
            );
        }
        assert_eq!(serde_json::to_vec(&old).unwrap(), before);
    }
}

#[test]
fn an_unknown_source_observation_cannot_erase_a_negative() {
    for undated in [false, true] {
        let mut old = undated_source_negative();
        if !undated {
            old.data.sources[0]["evidence"]["observation_window"] =
                json!("2026-01-01T00:00:00Z/2026-01-02T00:00:00Z");
            old.content_digest = old.digest().unwrap();
        }
        let before = serde_json::to_vec(&old).unwrap();
        for explicit_null in [false, true] {
            let mut candidate = pack(
                "2026-03-02T00:00:00Z",
                "2026-07-02T00:00:00Z",
                "2026-07-03T00:00:00Z",
                true,
                None,
            );
            set_start(&mut candidate, "2026-03-01T00:00:00Z");
            let evidence = candidate.data.sources[0]["evidence"]
                .as_object_mut()
                .unwrap();
            evidence.remove("measured_fields");
            if explicit_null {
                evidence.insert("observed".into(), Value::Null);
            } else {
                evidence.remove("observed");
            }
            candidate.content_digest = candidate.digest().unwrap();
            old.validate().unwrap();
            candidate.validate().unwrap();
            let error = match environment::merge(&old, &candidate) {
                Err(error) => error,
                Ok(merged) => {
                    let result = app::check(
                        CheckRequest {
                            parameters: Default::default(),
                            schema_version: 1,
                            id: None,
                            query: "#repo=events | key=* | count()".into(),
                            context: Context {
                                require_observed: true,
                                ..Context::default()
                            },
                        },
                        Some(&merged),
                    );
                    panic!(
                        "unknown source observation erased negative evidence (undated={undated}, null={explicit_null}); strict grounding returned {:?}",
                        result.outcome
                    );
                }
            };
            assert!(
                error
                    .message
                    .starts_with("Source measurement ordering conflict"),
                "{}",
                error.message
            );
            assert_eq!(serde_json::to_vec(&old).unwrap(), before);
            let result = app::check(
                CheckRequest {
                    parameters: Default::default(),
                    schema_version: 1,
                    id: None,
                    query: "#repo=events | key=* | count()".into(),
                    context: Context {
                        require_observed: true,
                        ..Context::default()
                    },
                },
                Some(&old),
            );
            assert_eq!(result.outcome, Outcome::NeedsContext);
        }
    }
}

#[test]
fn a_backdated_consistent_zero_preserves_an_undated_source_negative() {
    let old = undated_source_negative();
    let mut candidate = pack(
        "2026-03-02T00:00:00Z",
        "2026-07-02T00:00:00Z",
        "2026-07-03T00:00:00Z",
        false,
        None,
    );
    set_start(&mut candidate, "2026-03-01T00:00:00Z");
    candidate.data.sources[0]["evidence"]["observed"] = json!(false);
    candidate.data.sources[0]["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("measured_fields");
    candidate.content_digest = candidate.digest().unwrap();
    old.validate().unwrap();
    candidate.validate().unwrap();
    let merged = environment::merge(&old, &candidate).unwrap();
    assert_eq!(merged.data.sources[0], old.data.sources[0]);
    let retained_proof = &old.data.provenance[1];
    assert!(merged.data.provenance.contains(retained_proof));
    assert!(
        merged
            .data
            .provenance
            .contains(&candidate.data.provenance[1])
    );
    assert!(
        !merged.data.sources[0]["provenance_ids"]
            .as_array()
            .unwrap()
            .contains(&candidate.data.provenance[1]["id"])
    );
}

#[test]
fn undated_historical_markers_require_a_measurement_window_after_the_retained_snapshot() {
    let mut old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-06-01T00:00:00Z",
        false,
        None,
    );
    old.data.fields[0]["refresh_status"] = json!("not-reobserved");
    old.content_digest = old.digest().unwrap();
    let candidate = pack(
        "2026-03-02T00:00:00Z",
        "2026-07-02T00:00:00Z",
        "2026-07-03T00:00:00Z",
        true,
        None,
    );
    let (kept, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
    assert_eq!(field(&kept), field(&old));
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].code, "FIELD_MEASUREMENT_NOT_APPLIED");
    assert!(environment::merge_historical(&old, &candidate).is_err());
    let mut candidate = pack(
        "2026-07-02T00:00:00Z",
        "2026-07-02T00:00:00Z",
        "2026-07-03T00:00:00Z",
        true,
        None,
    );
    set_start(&mut candidate, "2026-07-01T00:00:00Z");
    let merged = environment::merge(&old, &candidate).unwrap();
    assert_eq!(field(&merged)["coverage"]["observed"], true);
    assert!(field(&merged)["refresh_status"].is_null());
}

#[test]
fn stale_source_marker_dates_cannot_be_replaced_by_an_older_window_repacked_later() {
    let mut old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-06-01T00:00:00Z",
        true,
        None,
    );
    old.data.sources[0]["inventory_status"] = json!("stale");
    old.data.sources[0]["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("measured_fields");
    old.data.provenance[1]["coverage_status"] = json!("stale");
    old.content_digest = old.digest().unwrap();
    let candidate = pack(
        "2026-03-02T00:00:00Z",
        "2026-07-02T00:00:00Z",
        "2026-07-03T00:00:00Z",
        true,
        None,
    );
    let (kept, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
    assert_eq!(kept.data.sources[0], old.data.sources[0]);
    assert_eq!(field(&kept), field(&candidate));
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].code, "SOURCE_MEASUREMENT_NOT_APPLIED");
    assert!(notices[0].message.contains("2026-06-01T00:00:00Z"));
    assert!(
        environment::merge_historical(&old, &candidate)
            .unwrap_err()
            .message
            .contains("Source measurement ordering")
    );
    let mut candidate = pack(
        "2026-07-02T00:00:00Z",
        "2026-07-02T00:00:00Z",
        "2026-07-03T00:00:00Z",
        true,
        None,
    );
    set_start(&mut candidate, "2026-07-01T00:00:00Z");
    let (merged, notices) = environment::merge_with_notices(&old, &candidate).unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(
        merged.data.sources[0]["provenance_ids"],
        candidate.data.sources[0]["provenance_ids"]
    );
    assert!(
        merged
            .data
            .provenance
            .iter()
            .any(|proof| proof["coverage_status"] == "stale")
    );
    // The follow-up also replaces stale source evidence when applied after the kept merge whose
    // snapshot clock advanced, because the source's boundary stayed frozen at 2026-06-01.
    let mut after_kept = candidate;
    after_kept.created_at = "2026-07-04T00:00:00Z".into();
    after_kept.content_digest = after_kept.digest().unwrap();
    let (cleared, notices) = environment::merge_with_notices(&kept, &after_kept).unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(cleared.data.sources[0]["inventory_status"], "observed-only");
    assert_eq!(
        cleared.data.sources[0]["provenance_ids"],
        after_kept.data.sources[0]["provenance_ids"]
    );
}

#[test]
fn source_refresh_cannot_inherit_narrower_selector_restrictions() {
    let mut old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        true,
        None,
    );
    old.data.sources[0]["selectors"]["event_family"] = json!("one-kind");
    old.content_digest = old.digest().unwrap();
    let candidate = pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-06T00:00:00Z",
        true,
        None,
    );
    assert!(
        environment::merge(&old, &candidate)
            .unwrap_err()
            .message
            .contains("selector restrictions")
    );
}

#[test]
fn an_older_consistent_source_zero_does_not_backdate_the_current_negative() {
    let mut old = pack(
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        "2026-01-04T00:00:00Z",
        false,
        None,
    );
    let mut candidate = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-06T00:00:00Z",
        false,
        None,
    );
    for pack in [&mut old, &mut candidate] {
        pack.data.sources[0]["evidence"]["observed"] = json!(false);
        pack.data.sources[0]["evidence"]
            .as_object_mut()
            .unwrap()
            .remove("measured_fields");
        pack.content_digest = pack.digest().unwrap();
    }
    let merged = environment::merge(&old, &candidate).unwrap();
    assert_eq!(
        merged.data.sources[0]["evidence"],
        old.data.sources[0]["evidence"]
    );
    assert_eq!(
        merged.data.sources[0]["provenance_ids"],
        old.data.sources[0]["provenance_ids"]
    );
    assert!(
        merged
            .data
            .provenance
            .iter()
            .any(|proof| proof["id"] == candidate.data.sources[0]["provenance_ids"][0])
    );
    assert!(
        !merged.data.sources[0]["provenance_ids"]
            .as_array()
            .unwrap()
            .contains(&candidate.data.sources[0]["provenance_ids"][0])
    );
}

#[test]
fn a_compatible_old_zero_cannot_remove_a_historical_boundary_before_a_second_refresh() {
    for marker in ["not-reobserved", "stale", "unknown-window"] {
        let mut old = pack(
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "2026-06-01T00:00:00Z",
            false,
            None,
        );
        match marker {
            "not-reobserved" => old.data.fields[0]["refresh_status"] = json!("not-reobserved"),
            "stale" => old.data.provenance[0]["coverage_status"] = json!("stale"),
            _ => old.data.fields[0]["observation_window"] = Value::Null,
        }
        old.content_digest = old.digest().unwrap();
        let mut zero = pack(
            "2026-03-02T00:00:00Z",
            "2026-07-02T00:00:00Z",
            "2026-07-03T00:00:00Z",
            false,
            None,
        );
        set_start(&mut zero, "2026-03-01T00:00:00Z");
        let retained = environment::merge(&old, &zero).unwrap();
        assert_eq!(field(&retained), field(&old));
        assert!(
            retained
                .data
                .provenance
                .iter()
                .any(|proof| proof["id"] == field(&zero)["provenance_ids"][0])
        );
        assert!(
            !field(&retained)["provenance_ids"]
                .as_array()
                .unwrap()
                .contains(&field(&zero)["provenance_ids"][0])
        );
        let mut positive = pack(
            "2026-05-02T00:00:00Z",
            "2026-08-02T00:00:00Z",
            "2026-08-03T00:00:00Z",
            true,
            None,
        );
        set_start(&mut positive, "2026-05-01T00:00:00Z");
        let (kept, notices) = environment::merge_with_notices(&retained, &positive).unwrap();
        assert_eq!(field(&kept), field(&old));
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].code, "FIELD_MEASUREMENT_NOT_APPLIED");
        assert!(environment::merge_historical(&retained, &positive).is_err());
        assert_eq!(field(&retained), field(&old));
    }
}

#[test]
fn opposite_unorderable_field_decisions_fail_in_both_directions() {
    for (previous, incoming) in [(false, true), (true, false)] {
        let mut old = pack(
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "2026-06-01T00:00:00Z",
            previous,
            None,
        );
        let mut candidate = pack(
            "2026-03-02T00:00:00Z",
            "2026-07-02T00:00:00Z",
            "2026-07-03T00:00:00Z",
            incoming,
            None,
        );
        for pack in [&mut old, &mut candidate] {
            pack.data.fields[0]["observation_window"] = Value::Null;
            pack.content_digest = pack.digest().unwrap();
        }
        assert!(
            environment::merge(&old, &candidate)
                .unwrap_err()
                .message
                .contains("ordering conflict")
        );
    }
}

#[test]
fn qualified_post_snapshot_zero_and_positive_measurements_can_clear_historical_markers() {
    let mut old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-06-01T00:00:00Z",
        false,
        None,
    );
    old.data.fields[0]["refresh_status"] = json!("not-reobserved");
    old.content_digest = old.digest().unwrap();
    for observed in [false, true] {
        let mut candidate = pack(
            "2026-07-02T00:00:00Z",
            "2026-07-02T00:00:00Z",
            "2026-07-03T00:00:00Z",
            observed,
            None,
        );
        set_start(&mut candidate, "2026-07-01T00:00:00Z");
        let merged = environment::merge(&old, &candidate).unwrap();
        assert_eq!(field(&merged), field(&candidate));
        assert!(field(&merged)["refresh_status"].is_null());
    }
}

#[allow(clippy::too_many_arguments)]
fn dated_source_pack(
    source_id: &str,
    repo: &str,
    start: &str,
    end: &str,
    retrieved: &str,
    created: &str,
    observed: bool,
    with_field: bool,
) -> Pack {
    let window = format!("{start}/{end}");
    let proof_id = format!("prov:{repo}:{start}:{end}:{retrieved}");
    let mut evidence = json!({"observed":observed,"observation_window":window});
    let mut fields = Vec::new();
    if with_field {
        if observed {
            evidence["measured_fields"] = json!(["key"]);
        }
        fields.push(json!({
            "id": format!("env:field:{repo}:key"),
            "source_id": source_id,
            "path": "key",
            "data_type": "string",
            "is_tag": false,
            "evidence_kind": "observed",
            "observation_window": window,
            "coverage": {"observed": observed},
            "provenance_ids": [proof_id]
        }));
    }
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "search-all".into(),
        },
        created.into(),
        PackData {
            sources: vec![json!({
                "id": source_id,
                "kind": "repo",
                "name": repo,
                "inventory_status": "observed-only",
                "selectors": {"repo": repo},
                "evidence": evidence,
                "provenance_ids": [proof_id]
            })],
            fields,
            provenance: vec![json!({
                "id": proof_id,
                "source_type": "mcp-observation",
                "canonical_source": "Synthetic measurement",
                "retrieved_at": retrieved,
                "observation_window": window,
                "redaction_status": "none",
                "coverage_status": "observed-only"
            })],
            ..PackData::default()
        },
    )
    .unwrap()
}

#[test]
fn discovery_merge_does_not_generate_duplicate_equivalent_tag_record() {
    let mut old = pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        true,
        None,
    );
    let proof = old.data.fields[0]["provenance_ids"][0].clone();
    old.data.sources[0]["evidence"]["measured_fields"] = json!(["#Cps.version"]);
    old.data.fields = vec![
        json!({"id":"env:field:events:Cps-version","source_id":"env:repo:events",
            "path":"#Cps.version","data_type":"string","is_tag":true,"evidence_kind":"observed",
            "observation_window":"2026-01-01T00:00:00Z/2026-01-02T00:00:00Z",
            "coverage":{"observed":true},"provenance_ids":[proof]}),
        json!({"id":"env:field:events:Cps-hyphen-tag","source_id":"env:repo:events",
            "path":"Cps-version","data_type":"string","is_tag":true,"evidence_kind":"observed",
            "observation_window":"2026-01-01T00:00:00Z/2026-01-02T00:00:00Z",
            "coverage":{"observed":true},"provenance_ids":[proof]}),
        json!({"id":"env:field:events:Cps-dot-data","source_id":"env:repo:events",
            "path":"Cps.version","data_type":"string","is_tag":false,"evidence_kind":"observed",
            "observation_window":"2026-01-01T00:00:00Z/2026-01-02T00:00:00Z",
            "coverage":{"observed":true},"provenance_ids":[proof]}),
    ];
    old.content_digest = old.digest().unwrap();
    old.validate().unwrap();

    let mut fresh = pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-05T00:00:00Z",
        true,
        None,
    );
    fresh.data.sources[0]["evidence"]["measured_fields"] = json!(["#Cps.version"]);
    fresh.data.fields[0]["id"] = json!("env:field:deadbeef12345678:#Cps.version");
    fresh.data.fields[0]["path"] = json!("Cps.version");
    fresh.data.fields[0]["is_tag"] = json!(true);
    fresh.content_digest = fresh.digest().unwrap();
    fresh.validate().unwrap();

    let merged = environment::merge(&old, &fresh).unwrap();
    let tag_cps: Vec<_> = merged
        .data
        .fields
        .iter()
        .filter(|f| {
            environment::field_identity(
                f["source_id"].as_str().unwrap(),
                f["path"].as_str().unwrap(),
                f["is_tag"].as_bool().unwrap_or(false),
            ) == ("env:repo:events", "Cps.version", true)
        })
        .collect();
    assert_eq!(tag_cps.len(), 1, "{tag_cps:?}");
    assert_eq!(tag_cps[0]["id"], "env:field:events:Cps-version");
    assert_eq!(tag_cps[0]["path"], "Cps.version");
    assert!(
        merged
            .data
            .fields
            .iter()
            .any(|f| f["path"] == "Cps-version" && f["is_tag"] == true)
    );
    assert!(
        merged
            .data
            .fields
            .iter()
            .any(|f| f["path"] == "Cps.version" && f["is_tag"] == false)
    );

    // When the retained tag is an undated negative, discovery merge still avoids generating a
    // second equivalent record and emits FIELD_MEASUREMENT_NOT_APPLIED.
    let mut undated_neg = old.clone();
    undated_neg.created_at = "2026-01-04T12:00:00Z".into();
    undated_neg.data.fields[0]["observation_window"] = Value::Null;
    undated_neg.data.fields[0]["coverage"]["observed"] = json!(false);
    undated_neg.content_digest = undated_neg.digest().unwrap();
    let (kept, notices) = environment::merge_with_notices(&undated_neg, &fresh).unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].code, "FIELD_MEASUREMENT_NOT_APPLIED");
    assert_eq!(kept.data.fields.len(), 3);
    assert_eq!(kept.data.fields[0]["id"], "env:field:events:Cps-version");

    // Incoming duplicate canonical spellings are refused with both competing IDs named.
    let mut dup_fresh = fresh.clone();
    let mut second = fresh.data.fields[0].clone();
    second["id"] = json!("env:field:events:Cps-version");
    second["path"] = json!("#Cps.version");
    dup_fresh.data.fields.push(second);
    dup_fresh.content_digest = dup_fresh.digest().unwrap();
    let err = environment::merge(&old, &dup_fresh).unwrap_err();
    assert_eq!(err.code, "PACK_INTEGRITY");
    assert!(
        err.message
            .contains("env:field:deadbeef12345678:#Cps.version")
            && err.message.contains("env:field:events:Cps-version"),
        "{}",
        err.message
    );
}

#[test]
fn stale_linked_positive_and_undated_negative_straddling_windows_keep_source_and_suggest_same_day_followup()
 {
    let import_time = "2026-01-05T10:00:00Z";
    for case in [
        "stale-linked-positive",
        "stale-status-positive",
        "undated-negative",
        "inventoried-negative",
    ] {
        for (label, start, end, created) in [
            (
                "day-one-24h",
                "2026-01-04T14:00:00Z",
                "2026-01-05T14:00:00Z",
                "2026-01-05T14:01:00Z",
            ),
            (
                "seven-day-straddle",
                "2025-12-31T10:00:00Z",
                "2026-01-07T10:00:00Z",
                "2026-01-07T10:01:00Z",
            ),
        ] {
            let mut old = dated_source_pack(
                "env:repo:events",
                "events",
                "2026-01-01T00:00:00Z",
                "2026-01-02T00:00:00Z",
                "2026-01-02T00:00:00Z",
                import_time,
                true,
                true,
            );
            // Free text in observation_window must never be parsed as a date boundary.
            match case {
                "stale-linked-positive" => {
                    old.data.sources[0]["evidence"] = json!({
                        "observed": true,
                        "observation_window": "2026-01-01 to 2026-01-04"
                    });
                    old.data.provenance[0]["coverage_status"] = json!("stale");
                    // Keep the field on a separate non-stale dated proof so it is independently eligible.
                    old.data.provenance.push(json!({
                        "id": "prov:field-dated",
                        "source_type": "mcp-observation",
                        "canonical_source": "Synthetic measurement",
                        "retrieved_at": "2026-01-02T00:00:00Z",
                        "observation_window": "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z",
                        "redaction_status": "none",
                        "coverage_status": "observed-only"
                    }));
                    old.data.fields[0]["provenance_ids"] = json!(["prov:field-dated"]);
                }
                "stale-status-positive" => {
                    old.data.sources[0]["inventory_status"] = json!("stale");
                    old.data.sources[0]["evidence"] = json!({
                        "observed": true,
                        "observation_window": "2026-01-01 to 2026-01-04"
                    });
                }
                "undated-negative" => {
                    old.data.sources[0]["evidence"] = json!({
                        "observed": false,
                        "observation_window": "2026-01-01 to 2026-01-04"
                    });
                }
                "inventoried-negative" => {
                    old.data.sources[0]["inventory_status"] = json!("inventoried");
                    old.data.sources[0]["evidence"] = json!({
                        "observed": false,
                        "observation_window": "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z"
                    });
                }
                _ => unreachable!(),
            }
            old.content_digest = old.digest().unwrap();
            old.validate().unwrap();

            let straddling = dated_source_pack(
                "env:repo:events",
                "events",
                start,
                end,
                end,
                created,
                true,
                true,
            );
            let (kept, notices) = environment::merge_with_notices(&old, &straddling).unwrap();
            kept.validate().unwrap();
            assert_eq!(kept.data.sources[0], old.data.sources[0], "{case}/{label}");
            assert_eq!(field(&kept), field(&straddling), "{case}/{label}");
            assert_eq!(notices.len(), 1, "{case}/{label}: {notices:?}");
            assert_eq!(notices[0].code, "SOURCE_MEASUREMENT_NOT_APPLIED");
            assert!(
                notices[0].message.contains("env:repo:events")
                    && notices[0].message.contains(import_time)
                    && notices[0]
                        .message
                        .contains(&format!("2026-01-05T10:00:01Z/{end}"))
                    && notices[0].message.contains(&format!("{start}/{end}")),
                "{case}/{label}: {}",
                notices[0].message
            );
            let strict_after_straddle = app::check(
                CheckRequest {
                    parameters: Default::default(),
                    schema_version: 1,
                    id: None,
                    query: "#repo=events | key=* | count()".into(),
                    context: Context {
                        require_observed: true,
                        ..Context::default()
                    },
                },
                Some(&kept),
            );
            assert_eq!(
                strict_after_straddle.outcome,
                Outcome::NeedsContext,
                "{case}/{label}"
            );

            // A quiet follow-up over the exact suggested window leaves stale/negative unresolved.
            let quiet_created = if label == "day-one-24h" {
                "2026-01-05T14:02:00Z"
            } else {
                "2026-01-07T10:02:00Z"
            };
            let quiet = dated_source_pack(
                "env:repo:events",
                "events",
                "2026-01-05T10:00:01Z",
                end,
                end,
                quiet_created,
                false,
                false,
            );
            let (still_unresolved, quiet_notices) =
                environment::merge_with_notices(&kept, &quiet).unwrap();
            assert_eq!(
                still_unresolved.data.sources[0], old.data.sources[0],
                "{case}/{label}"
            );
            assert_eq!(quiet_notices.len(), 1, "{case}/{label}: {quiet_notices:?}");
            assert_eq!(quiet_notices[0].code, "SOURCE_MEASUREMENT_NOT_APPLIED");
            assert!(
                quiet_notices[0].message.contains("zero events")
                    && quiet_notices[0].message.contains("fresh positive events"),
                "{case}/{label}: {}",
                quiet_notices[0].message
            );

            // A positive control over the exact suggested same-day follow-up window replaces the
            // stale/negative source even though previous merges moved pack.created_at forward.
            let positive_created = if label == "day-one-24h" {
                "2026-01-05T14:03:00Z"
            } else {
                "2026-01-07T10:03:00Z"
            };
            let positive = dated_source_pack(
                "env:repo:events",
                "events",
                "2026-01-05T10:00:01Z",
                end,
                end,
                positive_created,
                true,
                true,
            );
            let (cleared, cleared_notices) =
                environment::merge_with_notices(&still_unresolved, &positive).unwrap();
            cleared.validate().unwrap();
            assert!(
                cleared_notices.is_empty(),
                "{case}/{label}: {cleared_notices:?}"
            );
            assert_eq!(cleared.data.sources[0]["inventory_status"], "observed-only");
            assert_eq!(cleared.data.sources[0]["evidence"]["observed"], true);
            let strict_cleared = app::check(
                CheckRequest {
                    parameters: Default::default(),
                    schema_version: 1,
                    id: None,
                    query: "#repo=events | key=* | count()".into(),
                    context: Context {
                        require_observed: true,
                        ..Context::default()
                    },
                },
                Some(&cleared),
            );
            assert_eq!(
                strict_cleared.outcome,
                Outcome::Ready,
                "{case}/{label}: {:?}",
                strict_cleared.grounding
            );
        }
    }
}

#[test]
fn unrelated_updates_preserve_sparse_source_frozen_boundary_across_merge_and_update() {
    let mut initial = dated_source_pack(
        "env:repo:sparse",
        "sparse",
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "2026-01-05T10:00:00Z",
        true,
        false,
    );
    initial.data.sources[0]["inventory_status"] = json!("stale");
    initial.data.sources[0]["evidence"] = json!({"observed": true});
    initial.data.provenance[0]["coverage_status"] = json!("stale");
    let busy = dated_source_pack(
        "env:repo:busy",
        "busy",
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "2026-01-05T10:00:00Z",
        true,
        true,
    );
    initial.data.sources.push(busy.data.sources[0].clone());
    initial.data.fields.push(busy.data.fields[0].clone());
    initial
        .data
        .provenance
        .push(busy.data.provenance[0].clone());
    initial.data.annotations.push(json!({
        "source_id": "env:repo:sparse",
        "reviewed_at": "2026-01-05T00:00:00Z",
        "notes": "Retained sparse review"
    }));
    initial.content_digest = initial.digest().unwrap();
    initial.validate().unwrap();

    // Advance pack.created_at through three unrelated updates to `busy` via both merge and update.
    let mut via_merge = initial.clone();
    let mut via_update = initial.clone();
    for day in ["2026-01-06", "2026-01-07", "2026-01-08"] {
        let busy_refresh = dated_source_pack(
            "env:repo:busy",
            "busy",
            &format!("{day}T00:00:00Z"),
            &format!("{day}T12:00:00Z"),
            &format!("{day}T12:00:00Z"),
            &format!("{day}T12:05:00Z"),
            true,
            true,
        );
        via_merge = environment::merge(&via_merge, &busy_refresh).unwrap();
        via_update = environment::import_update(&via_update, &busy_refresh, &BTreeSet::new())
            .unwrap()
            .pack;
    }

    for (label, current) in [("merge", &via_merge), ("update", &via_update)] {
        let sparse = environment::source(&current.data.sources[0]).unwrap();
        assert!(environment::source_requires_boundary(current, &sparse));
        let (_, boundary) = environment::source_evidence_boundary(current, &sparse).unwrap();
        assert_eq!(boundary, "2026-01-05T10:00:00Z", "{label}");
        assert_eq!(
            current.data.annotations, initial.data.annotations,
            "{label}"
        );
    }

    // A window starting before the frozen Day-5 boundary still does not clear `sparse`.
    let before_boundary = dated_source_pack(
        "env:repo:sparse",
        "sparse",
        "2026-01-05T09:00:00Z",
        "2026-01-06T12:00:00Z",
        "2026-01-09T00:00:00Z",
        "2026-01-09T00:01:00Z",
        true,
        true,
    );
    let (kept_merge, notices) =
        environment::merge_with_notices(&via_merge, &before_boundary).unwrap();
    assert_eq!(kept_merge.data.sources[0]["inventory_status"], "stale");
    assert_eq!(notices[0].code, "SOURCE_MEASUREMENT_NOT_APPLIED");
    let kept_update =
        environment::import_update(&via_update, &before_boundary, &BTreeSet::new()).unwrap();
    assert_eq!(
        kept_update.pack.data.sources[0]["inventory_status"],
        "stale"
    );
    assert_eq!(
        kept_update.not_applied[0].reason,
        "unorderable-against-stale"
    );

    // Once `sparse` receives its first event after its frozen Day-5 boundary (even before Day 8's
    // pack.created_at), both merge and update replace it cleanly and preserve `busy` and reviews.
    let first_event = dated_source_pack(
        "env:repo:sparse",
        "sparse",
        "2026-01-05T10:00:01Z",
        "2026-01-06T12:00:00Z",
        "2026-01-06T12:00:00Z",
        "2026-01-09T00:05:00Z",
        true,
        true,
    );
    let (cleared_merge, notices) =
        environment::merge_with_notices(&via_merge, &first_event).unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(
        cleared_merge.data.sources[0]["inventory_status"],
        "observed-only"
    );
    assert_eq!(cleared_merge.data.sources[0]["evidence"]["observed"], true);
    assert_eq!(cleared_merge.data.sources[1], via_merge.data.sources[1]);
    assert_eq!(cleared_merge.data.annotations, initial.data.annotations);

    let cleared_update =
        environment::import_update(&via_update, &first_event, &BTreeSet::new()).unwrap();
    assert!(
        cleared_update.not_applied.is_empty(),
        "{:?}",
        cleared_update.not_applied
    );
    assert_eq!(
        cleared_update.pack.data.sources[0]["inventory_status"],
        "observed-only"
    );
    assert_eq!(
        cleared_update.pack.data.sources[0]["evidence"]["observed"],
        true
    );
    assert_eq!(
        cleared_update.pack.data.sources[1],
        via_update.data.sources[1]
    );
    assert_eq!(
        cleared_update.pack.data.annotations,
        initial.data.annotations
    );
}

#[test]
fn source_precedence_matrix_matches_between_direct_merge_and_empty_pack_update() {
    // All four dated (old_observed, new_observed) combinations: newer wins identically on merge
    // and update; older/equal never replace stronger evidence.
    for old_obs in [true, false] {
        for new_obs in [true, false] {
            let old = dated_source_pack(
                "env:repo:events",
                "events",
                "2026-01-02T00:00:00Z",
                "2026-01-03T00:00:00Z",
                "2026-01-03T00:00:00Z",
                "2026-01-03T01:00:00Z",
                old_obs,
                false,
            );
            let newer = dated_source_pack(
                "env:repo:events",
                "events",
                "2026-01-03T00:00:00Z",
                "2026-01-04T00:00:00Z",
                "2026-01-04T00:00:00Z",
                "2026-01-05T00:00:00Z",
                new_obs,
                false,
            );
            let merged = environment::merge(&old, &newer).unwrap();
            let updated = environment::import_update(&old, &newer, &BTreeSet::new()).unwrap();
            assert!(updated.not_applied.is_empty());
            assert_eq!(merged.data.sources[0], newer.data.sources[0]);
            assert_eq!(updated.pack.data.sources[0], newer.data.sources[0]);

            // Older or equal window never replaces.
            for (end, expected_reason) in [
                ("2026-01-02T12:00:00Z", "older-observation"),
                ("2026-01-03T00:00:00Z", "tied-observation"),
            ] {
                let mut candidate = dated_source_pack(
                    "env:repo:events",
                    "events",
                    "2026-01-02T00:00:00Z",
                    end,
                    if expected_reason == "tied-observation" {
                        "2026-01-03T00:00:00Z"
                    } else {
                        "2026-01-04T00:00:00Z"
                    },
                    "2026-01-05T00:00:00Z",
                    new_obs,
                    false,
                );
                // Distinct proof ID ensures a tied same-direction observation is evaluated as a
                // competing observation rather than an identical record replay.
                let distinct_proof = format!("prov:distinct:{expected_reason}:{new_obs}");
                candidate.data.sources[0]["provenance_ids"] = json!([distinct_proof]);
                candidate.data.provenance[0]["id"] = json!(distinct_proof);
                candidate.content_digest = candidate.digest().unwrap();
                candidate.validate().unwrap();
                let updated =
                    environment::import_update(&old, &candidate, &BTreeSet::new()).unwrap();
                assert_eq!(updated.pack.data.sources[0], old.data.sources[0]);
                assert_eq!(updated.not_applied[0].reason, expected_reason);
                let merged = environment::merge(&old, &candidate).unwrap();
                assert_eq!(merged.data.sources[0], old.data.sources[0]);
            }
        }
    }

    // Undated positive (including free-text observation_window) is replaced identically by a
    // qualified positive on both direct merge and update, and stays against a dated negative.
    let mut undated_pos = dated_source_pack(
        "env:repo:events",
        "events",
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "2026-01-05T10:00:00Z",
        true,
        false,
    );
    undated_pos.data.sources[0]["evidence"]["observation_window"] = json!("last 7 days");
    undated_pos.content_digest = undated_pos.digest().unwrap();
    let fresh_pos = dated_source_pack(
        "env:repo:events",
        "events",
        "2026-01-04T10:00:00Z",
        "2026-01-05T14:00:00Z",
        "2026-01-05T14:00:00Z",
        "2026-01-05T14:05:00Z",
        true,
        false,
    );
    assert_eq!(
        environment::merge(&undated_pos, &fresh_pos)
            .unwrap()
            .data
            .sources[0],
        fresh_pos.data.sources[0]
    );
    assert_eq!(
        environment::import_update(&undated_pos, &fresh_pos, &BTreeSet::new())
            .unwrap()
            .pack
            .data
            .sources[0],
        fresh_pos.data.sources[0]
    );

    let fresh_neg = dated_source_pack(
        "env:repo:events",
        "events",
        "2026-01-05T10:00:01Z",
        "2026-01-05T14:00:00Z",
        "2026-01-05T14:00:00Z",
        "2026-01-05T14:05:00Z",
        false,
        false,
    );
    let (merged, notices) = environment::merge_with_notices(&undated_pos, &fresh_neg).unwrap();
    assert_eq!(merged.data.sources[0], undated_pos.data.sources[0]);
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].code, "SOURCE_MEASUREMENT_NOT_APPLIED");
    assert!(environment::merge_historical(&undated_pos, &fresh_neg).is_err());
    let neg_update =
        environment::import_update(&undated_pos, &fresh_neg, &BTreeSet::new()).unwrap();
    assert_eq!(
        neg_update.not_applied[0].reason,
        "unorderable-contradiction"
    );
    assert_eq!(neg_update.pack.data.sources[0], undated_pos.data.sources[0]);
}

#[test]
fn follow_up_window_respects_earliest_start_and_seven_day_admission() {
    let boundary = environment::parse_time("2026-01-05T10:00:00.750Z").unwrap();
    assert_eq!(
        environment::earliest_follow_up_start(boundary).unwrap(),
        "2026-01-05T10:00:01Z"
    );
    let offset_boundary = environment::parse_time("2026-01-05T05:00:00-05:00").unwrap();
    assert_eq!(
        environment::earliest_follow_up_start(offset_boundary).unwrap(),
        "2026-01-05T10:00:01Z"
    );
    // Unfeasible end at or before earliest start returns None.
    assert_eq!(
        environment::follow_up_window(
            boundary,
            environment::parse_time("2026-01-05T10:00:01Z").unwrap()
        )
        .unwrap(),
        None
    );
    // Same-day and >7-day windows are always valid for discovery validation and admission.
    for (end_cap, expected_start, expected_end) in [
        (
            "2026-01-05T14:00:00Z",
            "2026-01-05T10:00:01Z",
            "2026-01-05T14:00:00Z",
        ),
        (
            "2026-01-20T14:00:00Z",
            "2026-01-13T14:00:00Z",
            "2026-01-20T14:00:00Z",
        ),
    ] {
        let end_ts = environment::parse_time(end_cap).unwrap();
        let (start, end) = environment::follow_up_window(boundary, end_ts)
            .unwrap()
            .expect("feasible window");
        assert_eq!(
            (start.as_str(), end.as_str()),
            (expected_start, expected_end)
        );
        let req: DiscoverRequest = serde_json::from_value(json!({
            "schema_version": 1,
            "environment": {
                "cloud": "us1",
                "tenant": "0".repeat(32),
                "view": "search-all"
            },
            "start": start,
            "end": end,
            "census": false,
            "depth": "sources-only",
            "sources": [{"repo": "events"}],
            "max_queries": 10,
            "max_seconds": 60
        }))
        .unwrap();
        discovery::validate_request(&req).unwrap();
        discovery::admit(&req, Some("2026-01-05T10:00:00Z"), end_cap).unwrap();
    }
}

fn array_pack(
    end: &str,
    retrieved: &str,
    created: &str,
    path: &str,
    data_type: &str,
    is_array: Option<bool>,
) -> Pack {
    let mut p = pack(end, retrieved, created, true, Some(0.5));
    p.data.sources[0]["evidence"]["measured_fields"] = json!([path]);
    p.data.fields[0]["path"] = json!(path);
    p.data.fields[0]["data_type"] = json!(data_type);
    match is_array {
        Some(flag) => p.data.fields[0]["is_array"] = json!(flag),
        None => {
            p.data.fields[0].as_object_mut().unwrap().remove("is_array");
        }
    }
    p.content_digest = p.digest().unwrap();
    p.validate().unwrap();
    p
}

fn check_array_query(
    pack: &Pack,
    query: &str,
    require_observed: bool,
) -> cqlmatic::contracts::Analysis {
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
        Some(pack),
    )
}

#[test]
fn direct_merge_aligns_qualified_array_shape_with_update_and_blocks_declared_promotion() {
    let query = "#repo=events | array:length(\"items[]\")";

    // 1. Qualified observed array metadata (true, array type, or both) survives unknown
    //    replacements identically across merge_with_notices and import_update.
    for (label, old_type, old_flag, expected_type, expected_flag) in [
        ("type-and-true", "array", Some(true), "array", json!(true)),
        ("type-only", "array", None, "array", Value::Null),
        ("true-only", "unknown", Some(true), "unknown", json!(true)),
        (
            "element-type-and-true",
            "string",
            Some(true),
            "string",
            json!(true),
        ),
    ] {
        let old = array_pack(
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "items[]",
            old_type,
            old_flag,
        );
        let mut fresh = array_pack(
            "2026-01-04T00:00:00Z",
            "2026-01-05T00:00:00Z",
            "2026-01-05T00:00:00Z",
            "items[]",
            "unknown",
            None,
        );
        fresh.data.fields[0]["is_array"] = Value::Null;
        fresh.content_digest = fresh.digest().unwrap();
        fresh.validate().unwrap();

        let (merged, notices) = environment::merge_with_notices(&old, &fresh).unwrap();
        assert!(notices.is_empty(), "{label}: {notices:?}");
        let updated = environment::import_update(&old, &fresh, &BTreeSet::new()).unwrap();
        assert!(
            updated.not_applied.is_empty(),
            "{label}: {:?}",
            updated.not_applied
        );

        for (mode, pack) in [("merge", &merged), ("update", &updated.pack)] {
            assert_eq!(field(pack)["data_type"], expected_type, "{label}/{mode}");
            assert_eq!(field(pack)["is_array"], expected_flag, "{label}/{mode}");
            let strict = check_array_query(pack, query, true);
            assert_eq!(
                strict.outcome,
                Outcome::Ready,
                "{label}/{mode}: {:?}",
                strict.grounding
            );
            let lenient = check_array_query(pack, query, false);
            assert_eq!(
                lenient.grounding.basis["events:*:items[]"], "observed in a bounded sample",
                "{label}/{mode}"
            );
        }
    }

    // 2. Explicit false (observed or declared-only) survives unknown replacements and blocks
    //    items[] punctuation from earning strict array credit.
    for (label, old_type, declared_only) in [
        ("observed-unknown-false", "unknown", false),
        ("observed-string-false", "string", false),
        ("declared-unknown-false", "unknown", true),
    ] {
        let mut old = array_pack(
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "items[]",
            old_type,
            Some(false),
        );
        if declared_only {
            old.data.fields[0]["evidence_kind"] = json!("declared");
            old.data.fields[0]["coverage"] = json!({"declared": true});
            old.data.fields[0]
                .as_object_mut()
                .unwrap()
                .remove("observation_window");
            old.data.provenance[0]["source_type"] = json!("manual-curation");
            old.data.provenance[0]["coverage_status"] = json!("declared-only");
            old.content_digest = old.digest().unwrap();
            old.validate().unwrap();
        }
        let fresh = array_pack(
            "2026-01-04T00:00:00Z",
            "2026-01-05T00:00:00Z",
            "2026-01-05T00:00:00Z",
            "items[]",
            "unknown",
            None,
        );
        let (merged, notices) = environment::merge_with_notices(&old, &fresh).unwrap();
        assert!(notices.is_empty(), "{label}: {notices:?}");
        let updated = environment::import_update(&old, &fresh, &BTreeSet::new()).unwrap();
        assert!(
            updated.not_applied.is_empty(),
            "{label}: {:?}",
            updated.not_applied
        );
        for (mode, pack) in [("merge", &merged), ("update", &updated.pack)] {
            assert_eq!(field(pack)["data_type"], old_type, "{label}/{mode}");
            assert_eq!(field(pack)["is_array"], false, "{label}/{mode}");
            let strict = check_array_query(pack, query, true);
            assert_eq!(
                strict.outcome,
                Outcome::NeedsContext,
                "{label}/{mode}: {:?}",
                strict.grounding
            );
        }
    }

    // 3. Declared-only (and documented / partial / manual / stale / observed-false) arrays
    //    keep declaration provenance separate and NEVER promote array shape onto observed data.
    for reason in [
        "declared-only",
        "documented-only",
        "partial-proof",
        "manual-proof",
        "not-reobserved",
        "observed-false",
        "stale-source",
        "declared-source",
    ] {
        let mut old = array_pack(
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "items[]",
            "array",
            Some(true),
        );
        match reason {
            "declared-only" => {
                old.data.fields[0]["evidence_kind"] = json!("declared");
                old.data.fields[0]["coverage"] = json!({"declared": true});
                old.data.fields[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("observation_window");
                old.data.provenance[0]["source_type"] = json!("manual-curation");
                old.data.provenance[0]["coverage_status"] = json!("declared-only");
            }
            "documented-only" => {
                old.data.fields[0]["evidence_kind"] = json!("documented");
                old.data.fields[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("coverage");
                old.data.fields[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("observation_window");
            }
            "partial-proof" => {
                old.data.provenance[0]["coverage_status"] = json!("partial");
            }
            "manual-proof" => {
                old.data.provenance[0]["source_type"] = json!("manual-curation");
            }
            "not-reobserved" => {
                old.data.fields[0]["refresh_status"] = json!("not-reobserved");
            }
            "observed-false" => {
                old.data.fields[0]["coverage"]["observed"] = json!(false);
                old.data.fields[0]["coverage"]["rate"] = json!(0.0);
            }
            "stale-source" => {
                old.data.sources[0]["inventory_status"] = json!("stale");
            }
            "declared-source" => {
                old.data.sources[0]["inventory_status"] = json!("declared-only");
            }
            _ => unreachable!(),
        }
        old.content_digest = old.digest().unwrap();
        old.validate().unwrap();

        let mut fresh = array_pack(
            "2026-01-05T00:00:00Z",
            "2026-01-06T00:00:00Z",
            "2026-01-06T00:00:00Z",
            "items[]",
            "unknown",
            None,
        );
        set_start(&mut fresh, "2026-01-04T00:00:00Z");
        fresh.data.fields[0]["is_array"] = Value::Null;
        fresh.content_digest = fresh.digest().unwrap();
        fresh.validate().unwrap();

        let (merged, notices) = environment::merge_with_notices(&old, &fresh).unwrap();
        assert!(notices.is_empty(), "{reason}: {notices:?}");
        assert_eq!(field(&merged)["data_type"], "unknown", "{reason}");
        assert!(field(&merged)["is_array"].is_null(), "{reason}");
        let lenient = check_array_query(&merged, query, false);
        assert_eq!(
            lenient.grounding.basis["events:*:items[]"],
            "query-supplied; not measured in selected pack",
            "{reason}"
        );
        if reason == "declared-only" {
            assert_eq!(field(&merged)["coverage"]["declared"], true);
            assert!(
                field(&merged)["provenance_ids"]
                    .as_array()
                    .unwrap()
                    .contains(&old.data.provenance[0]["id"])
            );
            // Historical replay preserves legacy retain_field_metadata compatibility.
            let historical = environment::merge_historical(&old, &fresh).unwrap();
            assert_eq!(field(&historical)["data_type"], "array");
            assert_eq!(field(&historical)["is_array"], true);
        }

        let updated = environment::import_update(&old, &fresh, &BTreeSet::new()).unwrap();
        assert!(
            updated.not_applied.is_empty(),
            "{reason}: {:?}",
            updated.not_applied
        );
        assert_eq!(field(&updated.pack)["data_type"], "unknown", "{reason}");
        assert!(field(&updated.pack)["is_array"].is_null(), "{reason}");
        if reason == "declared-only" {
            assert_eq!(field(&updated.pack)["coverage"]["declared"], true);
        }
    }

    // 3b. Incoming declared-only array never promotes retained observed unknown, while a
    //     non-bracketed qualified observed array survives an unknown replacement.
    let obs_unknown = array_pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "tags",
        "unknown",
        None,
    );
    let mut decl_in = array_pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "tags",
        "array",
        Some(true),
    );
    decl_in.data.fields[0]["evidence_kind"] = json!("declared");
    decl_in.data.fields[0]["coverage"] = json!({"declared": true});
    decl_in.data.fields[0]
        .as_object_mut()
        .unwrap()
        .remove("observation_window");
    decl_in.data.provenance[0]["source_type"] = json!("manual-curation");
    decl_in.data.provenance[0]["coverage_status"] = json!("declared-only");
    decl_in.content_digest = decl_in.digest().unwrap();
    decl_in.validate().unwrap();
    let (kept_unk, notices) = environment::merge_with_notices(&obs_unknown, &decl_in).unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(field(&kept_unk)["data_type"], "unknown");
    assert!(field(&kept_unk)["is_array"].is_null());

    let qual_tags = array_pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "tags",
        "array",
        Some(true),
    );
    let unk_tags = array_pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "tags",
        "unknown",
        None,
    );
    let (merged_tags, notices) = environment::merge_with_notices(&qual_tags, &unk_tags).unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(field(&merged_tags)["data_type"], "array");
    assert_eq!(field(&merged_tags)["is_array"], true);

    // 4. Source identity isolation with remapped incoming source IDs.
    let mut old_a = array_pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "items[]",
        "array",
        Some(true),
    );
    let mut old_b = array_pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "items[]",
        "unknown",
        Some(false),
    );
    old_b.data.sources[0]["id"] = json!("env:repo:other");
    old_b.data.sources[0]["name"] = json!("other");
    old_b.data.sources[0]["selectors"]["repo"] = json!("other");
    old_b.data.fields[0]["id"] = json!("env:field:other:items");
    old_b.data.fields[0]["source_id"] = json!("env:repo:other");
    old_a.data.sources.push(old_b.data.sources[0].clone());
    old_a.data.fields.push(old_b.data.fields[0].clone());
    old_a.content_digest = old_a.digest().unwrap();
    old_a.validate().unwrap();

    let mut fresh_a = array_pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "items[]",
        "unknown",
        None,
    );
    fresh_a.data.sources[0]["id"] = json!("env:repo:remapped-events");
    fresh_a.data.fields[0]["id"] = json!("env:field:remapped-events:items");
    fresh_a.data.fields[0]["source_id"] = json!("env:repo:remapped-events");
    let mut fresh_b = fresh_a.clone();
    fresh_b.data.sources[0]["id"] = json!("env:repo:remapped-other");
    fresh_b.data.sources[0]["name"] = json!("other");
    fresh_b.data.sources[0]["selectors"]["repo"] = json!("other");
    fresh_b.data.fields[0]["id"] = json!("env:field:remapped-other:items");
    fresh_b.data.fields[0]["source_id"] = json!("env:repo:remapped-other");
    fresh_a.data.sources.push(fresh_b.data.sources[0].clone());
    fresh_a.data.fields.push(fresh_b.data.fields[0].clone());
    fresh_a.content_digest = fresh_a.digest().unwrap();
    fresh_a.validate().unwrap();

    let (merged, notices) = environment::merge_with_notices(&old_a, &fresh_a).unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(merged.data.fields[0]["source_id"], "env:repo:events");
    assert_eq!(merged.data.fields[0]["data_type"], "array");
    assert_eq!(merged.data.fields[0]["is_array"], true);
    assert_eq!(merged.data.fields[1]["source_id"], "env:repo:other");
    assert_eq!(merged.data.fields[1]["data_type"], "unknown");
    assert_eq!(merged.data.fields[1]["is_array"], false);
    assert_eq!(
        check_array_query(&merged, "#repo=events | array:length(\"items[]\")", true).outcome,
        Outcome::Ready
    );
    assert_eq!(
        check_array_query(&merged, "#repo=other | array:length(\"items[]\")", true).outcome,
        Outcome::NeedsContext
    );
}

#[test]
fn direct_merge_resolves_array_shape_contradictions_conservatively_with_notices() {
    let query = "#repo=events | array:length(\"items[]\")";

    // 1. Self-contradictory incoming (`data_type: "array"` + `is_array: false`, matched and
    //    unmatched) and self-contradictory retained records merged with unknown incoming.
    let old = array_pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "items[]",
        "unknown",
        None,
    );
    let fresh = array_pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "items[]",
        "array",
        Some(false),
    );
    let (merged, notices) = environment::merge_with_notices(&old, &fresh).unwrap();
    assert!(
        notices
            .iter()
            .any(|n| n.code == "FIELD_ARRAY_SHAPE_CONFLICT"
                && n.message.contains("env:repo:events")
                && n.message.contains("items[]")),
        "array-with-false: {notices:?}"
    );
    assert_eq!(field(&merged)["data_type"], "unknown", "array-with-false");
    assert_eq!(field(&merged)["is_array"], false, "array-with-false");
    assert_eq!(
        check_array_query(&merged, query, true).outcome,
        Outcome::NeedsContext,
        "array-with-false"
    );

    // Unmatched new self-contradictory field.
    let mut old_other = array_pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "other",
        "string",
        Some(false),
    );
    old_other.data.fields[0]["id"] = json!("env:field:other");
    old_other.content_digest = old_other.digest().unwrap();
    old_other.validate().unwrap();
    let (added, add_notices) = environment::merge_with_notices(&old_other, &fresh).unwrap();
    assert!(
        add_notices
            .iter()
            .any(|n| n.code == "FIELD_ARRAY_SHAPE_CONFLICT"),
        "array-with-false unmatched: {add_notices:?}"
    );
    let added_items = added
        .data
        .fields
        .iter()
        .find(|f| f["path"] == "items[]")
        .unwrap();
    assert_eq!(
        added_items["data_type"], "unknown",
        "array-with-false unmatched"
    );
    assert_eq!(added_items["is_array"], false, "array-with-false unmatched");
    assert_eq!(
        check_array_query(&added, query, true).outcome,
        Outcome::NeedsContext,
        "array-with-false unmatched"
    );

    // Self-contradictory retained merged with unknown incoming.
    let bad_old = array_pack(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "items[]",
        "array",
        Some(false),
    );
    let unknown_fresh = array_pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "items[]",
        "unknown",
        None,
    );
    let (resolved, res_notices) =
        environment::merge_with_notices(&bad_old, &unknown_fresh).unwrap();
    assert!(
        res_notices
            .iter()
            .any(|n| n.code == "FIELD_ARRAY_SHAPE_CONFLICT"),
        "array-with-false bad-old: {res_notices:?}"
    );
    assert_eq!(
        field(&resolved)["data_type"],
        "unknown",
        "array-with-false bad-old"
    );
    assert_eq!(
        field(&resolved)["is_array"],
        false,
        "array-with-false bad-old"
    );
    assert_eq!(
        check_array_query(&resolved, query, true).outcome,
        Outcome::NeedsContext,
        "array-with-false bad-old"
    );

    // 2. Retained vs incoming disagreements (including cross-field combinations that previously
    //    synthesized contradictory `data_type: "array", is_array: false` or `"string", true`).
    for (label, old_type, old_flag, new_type, new_flag, expected_type) in [
        (
            "false-vs-array-null",
            "unknown",
            Some(false),
            "array",
            None,
            "unknown",
        ),
        (
            "string-null-vs-true",
            "string",
            None,
            "unknown",
            Some(true),
            "unknown",
        ),
        (
            "false-vs-array-true",
            "unknown",
            Some(false),
            "array",
            Some(true),
            "unknown",
        ),
        (
            "string-false-vs-string-true",
            "string",
            Some(false),
            "string",
            Some(true),
            "unknown",
        ),
        (
            "string-true-vs-string-false",
            "string",
            Some(true),
            "string",
            Some(false),
            "string",
        ),
        (
            "array-true-vs-false",
            "array",
            Some(true),
            "unknown",
            Some(false),
            "unknown",
        ),
        (
            "true-vs-string-null",
            "unknown",
            Some(true),
            "string",
            None,
            "string",
        ),
        (
            "array-true-vs-string-false",
            "array",
            Some(true),
            "string",
            Some(false),
            "string",
        ),
    ] {
        let old = array_pack(
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "items[]",
            old_type,
            old_flag,
        );
        let fresh = array_pack(
            "2026-01-04T00:00:00Z",
            "2026-01-05T00:00:00Z",
            "2026-01-05T00:00:00Z",
            "items[]",
            new_type,
            new_flag,
        );
        let (merged, notices) = environment::merge_with_notices(&old, &fresh).unwrap();
        assert!(
            notices
                .iter()
                .any(|n| n.code == "FIELD_ARRAY_SHAPE_CONFLICT"),
            "{label}: {notices:?}"
        );
        assert_eq!(field(&merged)["data_type"], expected_type, "{label}");
        assert_eq!(field(&merged)["is_array"], false, "{label}");
        assert_eq!(
            check_array_query(&merged, query, true).outcome,
            Outcome::NeedsContext,
            "{label}"
        );
    }

    // 3. Older consistent incoming with contradictory array shape (FieldUpdate::Keep) keeps
    //    retained evidence untouched and still surfaces FIELD_ARRAY_SHAPE_CONFLICT.
    let newer_retained = array_pack(
        "2026-01-04T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "2026-01-05T00:00:00Z",
        "items[]",
        "unknown",
        Some(false),
    );
    let older_conflicting = array_pack(
        "2026-01-02T00:00:00Z",
        "2026-01-06T00:00:00Z",
        "2026-01-06T00:00:00Z",
        "items[]",
        "array",
        Some(true),
    );
    let (kept, notices) =
        environment::merge_with_notices(&newer_retained, &older_conflicting).unwrap();
    assert_eq!(field(&kept), field(&newer_retained));
    assert!(
        notices
            .iter()
            .any(|n| n.code == "FIELD_ARRAY_SHAPE_CONFLICT"),
        "{notices:?}"
    );
}

/// Two windows end together. A search that saw nothing over one of them does not hide what the
/// search over the other one saw, whichever came first.
#[test]
fn a_zero_does_not_hide_what_a_search_with_the_same_end_saw() {
    let (day, quarter) = ("2026-01-02T00:00:00Z", "2026-01-02T23:45:00Z");
    let measured = |start: &str, retrieved: &str, observed| {
        let (id, end) = ("env:repo:events", "2026-01-03T00:00:00Z");
        dated_source_pack(
            id, "events", start, end, retrieved, retrieved, observed, true,
        )
    };
    for (zero, seen) in [(quarter, day), (day, quarter)] {
        for zero_first in [true, false] {
            let (earlier, later) = ("2026-01-03T01:00:00Z", "2026-01-04T00:00:00Z");
            let dates = if zero_first {
                (earlier, later)
            } else {
                (later, earlier)
            };
            let (zero, seen) = (
                measured(zero, dates.0, false),
                measured(seen, dates.1, true),
            );
            let (old, new) = if zero_first {
                (&zero, &seen)
            } else {
                (&seen, &zero)
            };
            let (merged, notices) = environment::merge_with_notices(old, new).unwrap();
            let import = |one, other| {
                let import = environment::import_update(one, other, &BTreeSet::new()).unwrap();
                (import.not_applied.len(), import.pack)
            };
            let (applied, kept) = (import(&zero, &seen), import(&seen, &zero));
            assert_eq!((applied.0, kept.0), (0, 2));
            for map in [&merged, &applied.1, &kept.1] {
                let (source, field) = (&map.data.sources[0], &map.data.fields[0]);
                assert_eq!(source["evidence"], seen.data.sources[0]["evidence"]);
                assert_eq!(field["coverage"]["observed"], true);
                let window = &seen.data.fields[0]["observation_window"];
                assert_eq!(field["observation_window"], *window);
            }
            let codes: Vec<_> = notices.iter().map(|notice| &*notice.code).collect();
            if zero_first {
                assert!(codes.is_empty(), "{notices:?}");
                continue;
            }
            let expected = [
                "SOURCE_MEASUREMENT_NOT_APPLIED",
                "FIELD_MEASUREMENT_NOT_APPLIED",
            ];
            assert_eq!(codes, expected);
            for notice in notices {
                let reason = "the map holds a positive result over a window with the same end";
                assert!(notice.message.contains(reason), "{}", notice.message);
            }
        }
    }
}

/// A snapshot of an earlier release has to come out again byte for byte. That release kept the empty
/// list of a field next to a count that saw the field.
#[test]
fn a_rebuilt_snapshot_keeps_an_empty_list_of_values() {
    let end = "2026-01-03T00:00:00Z";
    let measured = |start: &str, retrieved: &str, observed| {
        let id = "env:repo:events";
        let mut pack =
            dated_source_pack(id, "events", start, end, retrieved, retrieved, true, true);
        pack.data.sources[0]["evidence"]
            .as_object_mut()
            .unwrap()
            .remove("measured_fields");
        pack.data.fields[0]["coverage"]["observed"] = json!(observed);
        pack
    };
    let mut zero = measured("2026-01-02T00:00:00Z", "2026-01-03T01:00:00Z", false);
    let list = json!([{"field":"key","values":[],"truncated":false,"values_only":true}]);
    zero.data.sources[0]["relationship"] = json!({"record_kinds":list});
    let mut seen = measured("2026-01-02T23:45:00Z", "2026-01-04T00:00:00Z", true);
    for pack in [&mut zero, &mut seen] {
        pack.content_digest = pack.digest().unwrap();
        pack.validate().unwrap();
    }
    let lists = |pack: &Pack| pack.data.sources[0]["relationship"]["record_kinds"].clone();
    let rebuilt = environment::merge_historical(&zero, &seen).unwrap();
    assert_eq!(rebuilt.data.fields[0]["coverage"]["observed"], true);
    assert_eq!(lists(&rebuilt), list);
    let (merged, _) = environment::merge_with_notices(&zero, &seen).unwrap();
    assert_eq!(lists(&merged), Value::Null);
}

/// A source with events and one field. A search that did not see the field lists no values for it.
fn counted_field(start: &str, retrieved: &str, observed: bool) -> Pack {
    let (id, end) = ("env:repo:events", "2026-01-03T00:00:00Z");
    let mut pack = dated_source_pack(id, "events", start, end, retrieved, retrieved, true, true);
    pack.data.fields[0]["coverage"]["observed"] = json!(observed);
    if !observed {
        let list = json!({"field":"key","values":[],"truncated":false,"values_only":true});
        pack.data.sources[0]["relationship"] = json!({"record_kinds":[list]});
    }
    pack.content_digest = pack.digest().unwrap();
    pack.validate().unwrap();
    pack
}

/// The empty list of a field goes with its zero, also when the source has no other list and the
/// import leaves the count of the source as it is.
#[test]
fn an_import_takes_the_only_empty_list_away() {
    let (day, quarter) = ("2026-01-02T00:00:00Z", "2026-01-02T23:45:00Z");
    for (zero, seen) in [(quarter, day), (day, quarter)] {
        let zero = counted_field(zero, "2026-01-03T01:00:00Z", false);
        let seen = counted_field(seen, "2026-01-04T00:00:00Z", true);
        let map = environment::import_update(&zero, &seen, &BTreeSet::new()).unwrap();
        assert_eq!(map.pack.data.fields[0]["coverage"]["observed"], true);
        let lists = &map.pack.data.sources[0]["relationship"]["record_kinds"];
        assert!(lists.as_array().is_none_or(Vec::is_empty), "{lists}");
    }
}

/// Over one and the same window the later search counts. Where it did not see the field, its empty
/// list stays with its zero.
#[test]
fn a_later_zero_over_the_same_window_keeps_its_empty_list() {
    let day = "2026-01-02T00:00:00Z";
    let seen = counted_field(day, "2026-01-03T01:00:00Z", true);
    let zero = counted_field(day, "2026-01-04T00:00:00Z", false);
    let import = |one, other| {
        let import = environment::import_update(one, other, &BTreeSet::new());
        import.unwrap().pack
    };
    let (merged, _) = environment::merge_with_notices(&seen, &zero).unwrap();
    for map in [merged, import(&seen, &zero), import(&zero, &seen)] {
        assert_eq!(map.data.fields[0]["coverage"]["observed"], false);
        let lists = |pack: &Pack| pack.data.sources[0]["relationship"]["record_kinds"].clone();
        assert_eq!(lists(&map), lists(&zero));
    }
}
