#[path = "support/cli.rs"]
mod cli_support;

#[path = "support/earlier_release.rs"]
mod earlier_release;

use cqlmatic::{
    census_conflicts::{
        self, CENSUS_NO_CHANGE, MergePlan, NO_CHANGE_STATUS, SOURCE_CONFLICT_SKIPPED,
    },
    contracts::{Cloud, Diagnostic, EnvironmentId, Scope, Severity},
    discovery::{self, DiscoverReport, DiscoverRequest},
    environment::{Pack, PackData},
    mcp::{self, Transport},
    network::SearchBackend,
    sha256_hex, storage,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-01T01:00:00Z";
const OLD_CREATED: &str = "2026-01-01T02:00:00Z";
const NEW_CREATED: &str = "2026-01-01T03:00:00Z";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cqlmatic-census-conflicts-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn env_id() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    }
}

fn census_request(skip_conflicts: bool) -> DiscoverRequest {
    let mut value = json!({
        "schema_version": 1,
        "environment": env_id(),
        "start": START,
        "end": END,
        "census": true,
        "depth": "sources-only",
        "max_queries": 20,
        "max_seconds": 300
    });
    if skip_conflicts {
        value["skip_conflicts"] = json!(true);
    }
    serde_json::from_value(value).unwrap()
}

fn scout_only_request() -> DiscoverRequest {
    serde_json::from_value(json!({
        "schema_version": 1,
        "environment": env_id(),
        "start": START,
        "end": END,
        "census": true,
        "scout_only": true,
        "scout_repository": "search-all",
        "depth": "sources-only",
        "max_queries": 1,
        "max_seconds": 300
    }))
    .unwrap()
}

fn provenance(id: &str, window: Option<&str>) -> Value {
    let mut record = json!({
        "id": id,
        "source_type": "ngsiem-api",
        "canonical_source": "Synthetic Falcon NG-SIEM search API",
        "retrieved_at": OLD_CREATED,
        "redaction_status": "none",
        "coverage_status": "complete"
    });
    if let Some(window) = window {
        record["observation_window"] = json!(window);
    }
    record
}

fn make_source(id: &str, selectors: Value, status: &str, pid: &str, window: &str) -> Value {
    json!({
        "id": id,
        "kind": "repo",
        "name": format!("Name for {id}"),
        "inventory_status": status,
        "selectors": selectors,
        "relationship": {"datasets": []},
        "evidence": {
            "declared": false,
            "observed": true,
            "observation_window": window,
            "discovery_depth": "sources-only"
        },
        "provenance_ids": [pid]
    })
}

fn make_pack(created_at: &str, data: PackData) -> Pack {
    Pack::new(env_id(), created_at.into(), data).unwrap()
}

fn write_pack(path: &Path, pack: &Pack) -> Vec<u8> {
    let writer = storage::Writer::acquire(path).unwrap();
    writer.commit(pack).unwrap();
    fs::read(path).unwrap()
}

struct MockCensusBackend {
    census_rows: Vec<Value>,
    volume_by_selector: Vec<(String, u64)>,
    starts: usize,
    polls: usize,
    stops: usize,
    last_query: String,
}

impl MockCensusBackend {
    fn new(census_rows: Vec<Value>, volume_by_selector: Vec<(&str, u64)>) -> Self {
        Self {
            census_rows,
            volume_by_selector: volume_by_selector
                .into_iter()
                .map(|(k, v)| (k.into(), v))
                .collect(),
            starts: 0,
            polls: 0,
            stops: 0,
            last_query: String::new(),
        }
    }
}

impl SearchBackend for MockCensusBackend {
    fn start(
        &mut self,
        _: &str,
        query: &str,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        self.starts += 1;
        self.last_query = query.into();
        Ok(format!("synthetic-job-{}", self.starts))
    }

    fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
        self.polls += 1;
        let events = if self
            .last_query
            .contains("groupBy([#repo, #type, @sourcetype], function=[count(as=events), max(@timestamp, as=last_event), collect([#repo.cid]")
        {
            self.census_rows.clone()
        } else {
            let count = self
                .volume_by_selector
                .iter()
                .find(|(needle, _)| self.last_query.contains(needle.as_str()))
                .map_or(10, |(_, count)| *count);
            vec![json!({"events": count.to_string()})]
        };
        Ok(json!({
            "done": true,
            "cancelled": false,
            "metaData": {},
            "events": events
        }))
    }

    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        self.stops += 1;
        Ok(())
    }
}

#[test]
fn skip_conflicts_validation_and_off_layout_invariance() {
    let default_req = census_request(false);
    discovery::validate_request(&default_req).unwrap();
    let encoded = serde_json::to_value(&default_req).unwrap();
    assert!(
        encoded.get("skip_conflicts").is_none(),
        "skip_conflicts must be omitted when false: {encoded}"
    );
    let plan = discovery::initial_plan(&default_req).unwrap();
    assert!(plan.get("skip_conflicts").is_none());

    let enabled_req = census_request(true);
    discovery::validate_request(&enabled_req).unwrap();
    let enabled_json = serde_json::to_value(&enabled_req).unwrap();
    assert_eq!(enabled_json["skip_conflicts"], json!(true));
    assert_eq!(
        discovery::initial_plan(&enabled_req).unwrap()["skip_conflicts"],
        json!(true)
    );

    // Reject skip_conflicts on non-census, full depth, or scout_only requests.
    for mut bad in [
        serde_json::from_value::<DiscoverRequest>(json!({
            "schema_version": 1,
            "environment": env_id(),
            "start": START,
            "end": END,
            "census": false,
            "depth": "sources-only",
            "sources": [{"repo": "alpha"}],
            "skip_conflicts": true
        }))
        .unwrap(),
        serde_json::from_value::<DiscoverRequest>(json!({
            "schema_version": 1,
            "environment": env_id(),
            "start": START,
            "end": END,
            "census": true,
            "depth": "full",
            "skip_conflicts": true
        }))
        .unwrap(),
        scout_only_request(),
    ] {
        bad.skip_conflicts = true;
        assert_eq!(
            discovery::validate_request(&bad).unwrap_err().code,
            "DISCOVERY_EVIDENCE"
        );
    }
}

#[test]
fn plan_merge_filters_dependent_fields_values_annotations_and_exclusive_provenance() {
    let old = make_pack(
        OLD_CREATED,
        PackData {
            sources: vec![
                make_source(
                    "env:repo:restricted-family",
                    json!({"repo": "alpha", "type": "auth_log", "event_family": "login"}),
                    "observed-only",
                    "prov:old:family",
                    "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
                ),
                make_source(
                    "env:repo:restricted-st",
                    json!({"repo": "beta", "type": "net_log", "sourcetype": "custom_net"}),
                    "observed-only",
                    "prov:old:st",
                    "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
                ),
                make_source(
                    "env:repo:compat-st",
                    json!({"repo": "gamma", "type": "same_st", "sourcetype": "same_st"}),
                    "observed-only",
                    "prov:old:compat",
                    "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
                ),
            ],
            fields: vec![json!({
                "id": "env:field:old-restricted",
                "source_id": "env:repo:restricted-family",
                "path": "user.name",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "provenance_ids": ["prov:old:family"]
            })],
            values: vec![json!({
                "id": "env:value:old-restricted",
                "field_id": "env:field:old-restricted",
                "value_kind": "sample",
                "value": "alice",
                "vocabulary": "sampled",
                "evidence_kind": "observed",
                "provenance_ids": ["prov:old:family"]
            })],
            provenance: vec![
                provenance(
                    "prov:old:family",
                    Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
                ),
                provenance(
                    "prov:old:st",
                    Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
                ),
                provenance(
                    "prov:old:compat",
                    Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
                ),
            ],
            annotations: vec![json!({
                "source_id": "env:repo:restricted-family",
                "reviewed_at": OLD_CREATED,
                "notes": "Keep narrow event family"
            })],
        },
    );

    let new_window = format!("{START}/{END}");
    let candidate = make_pack(
        NEW_CREATED,
        PackData {
            sources: vec![
                make_source(
                    "env:repo:cand-family",
                    json!({"repo": "alpha", "type": "auth_log"}),
                    "observed-only",
                    "prov:cand:family-only",
                    &new_window,
                ),
                make_source(
                    "env:repo:cand-st",
                    json!({"repo": "beta", "type": "net_log"}),
                    "observed-only",
                    "prov:cand:st-only",
                    &new_window,
                ),
                make_source(
                    "env:repo:cand-compat",
                    json!({"repo": "gamma", "type": "same_st"}),
                    "observed-only",
                    "prov:cand:shared",
                    &new_window,
                ),
                make_source(
                    "env:repo:cand-new",
                    json!({"repo": "delta", "type": "dns_log"}),
                    "observed-only",
                    "prov:cand:new",
                    &new_window,
                ),
            ],
            fields: vec![
                json!({
                    "id": "env:field:cand-skipped",
                    "source_id": "env:repo:cand-family",
                    "path": "broad.field",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "provenance_ids": ["prov:cand:family-field-only", "prov:cand:shared"]
                }),
                json!({
                    "id": "env:field:cand-kept",
                    "source_id": "env:repo:cand-new",
                    "path": "dns.question",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "provenance_ids": ["prov:cand:new"]
                }),
            ],
            values: vec![
                json!({
                    "id": "env:value:cand-skipped",
                    "field_id": "env:field:cand-skipped",
                    "value_kind": "sample",
                    "value": "dropped",
                    "vocabulary": "sampled",
                    "evidence_kind": "observed",
                    "provenance_ids": ["prov:cand:family-value-only"]
                }),
                json!({
                    "id": "env:value:cand-kept",
                    "field_id": "env:field:cand-kept",
                    "value_kind": "sample",
                    "value": "example.invalid",
                    "vocabulary": "sampled",
                    "evidence_kind": "observed",
                    "provenance_ids": ["prov:cand:new"]
                }),
            ],
            provenance: vec![
                provenance("prov:cand:family-only", Some(&new_window)),
                provenance("prov:cand:family-field-only", Some(&new_window)),
                provenance("prov:cand:family-value-only", Some(&new_window)),
                provenance("prov:cand:st-only", Some(&new_window)),
                provenance("prov:cand:shared", Some(&new_window)),
                provenance("prov:cand:new", Some(&new_window)),
            ],
            annotations: vec![
                json!({
                    "source_id": "env:repo:cand-family",
                    "reviewed_at": NEW_CREATED,
                    "notes": "Should be filtered out"
                }),
                json!({
                    "source_id": "env:repo:cand-new",
                    "reviewed_at": NEW_CREATED,
                    "notes": "Kept new annotation"
                }),
            ],
        },
    );

    // Strict default refuses.
    let err = census_conflicts::plan_merge(Some(&old), &candidate, false).unwrap_err();
    assert_eq!(err.code, "PACK_INTEGRITY");

    // Opt-in skip_conflicts preserves restrictions and filters all dependent records cleanly.
    let MergePlan::Updated {
        pack,
        notices,
        skipped,
    } = census_conflicts::plan_merge(Some(&old), &candidate, true).unwrap()
    else {
        panic!("expected mixed update");
    };
    pack.validate().unwrap();
    assert_eq!(skipped.len(), 2);
    assert_eq!(skipped[0].retained_source_id, "env:repo:restricted-family");
    assert_eq!(
        skipped[0].retained_restrictions.event_family.as_deref(),
        Some("login")
    );
    assert_eq!(skipped[1].retained_source_id, "env:repo:restricted-st");
    assert_eq!(
        skipped[1].retained_restrictions.sourcetype.as_deref(),
        Some("custom_net")
    );
    assert_eq!(notices.len(), 2);
    assert!(
        notices
            .iter()
            .all(|d| d.code == SOURCE_CONFLICT_SKIPPED && d.severity == Severity::Warning)
    );
    assert_eq!(
        notices[0].reference.as_deref(),
        Some("env:repo:restricted-family")
    );
    assert_eq!(
        notices[1].reference.as_deref(),
        Some("env:repo:restricted-st")
    );

    // Original restricted sources & dependent data preserved verbatim.
    let family_source = pack
        .data
        .sources
        .iter()
        .find(|s| s["id"] == "env:repo:restricted-family")
        .unwrap();
    assert_eq!(family_source["selectors"]["event_family"], json!("login"));
    assert_eq!(family_source["provenance_ids"], json!(["prov:old:family"]));
    let st_source = pack
        .data
        .sources
        .iter()
        .find(|s| s["id"] == "env:repo:restricted-st")
        .unwrap();
    assert_eq!(st_source["selectors"]["sourcetype"], json!("custom_net"));
    assert_eq!(st_source["provenance_ids"], json!(["prov:old:st"]));

    // Compatible peer (sourcetype == type) updated and new source added.
    let compat = pack
        .data
        .sources
        .iter()
        .find(|s| s["id"] == "env:repo:compat-st")
        .unwrap();
    assert_eq!(compat["evidence"]["observation_window"], json!(new_window));
    assert!(
        pack.data
            .sources
            .iter()
            .any(|s| s["id"] == "env:repo:cand-new")
    );

    // Dependent fields, values, annotations, and exclusive provenance from skipped sources dropped.
    assert!(
        !pack
            .data
            .fields
            .iter()
            .any(|f| f["id"] == "env:field:cand-skipped")
    );
    assert!(
        pack.data
            .fields
            .iter()
            .any(|f| f["id"] == "env:field:old-restricted")
    );
    assert!(
        pack.data
            .fields
            .iter()
            .any(|f| f["id"] == "env:field:cand-kept")
    );
    assert!(
        !pack
            .data
            .values
            .iter()
            .any(|v| v["id"] == "env:value:cand-skipped")
    );
    assert!(
        pack.data
            .values
            .iter()
            .any(|v| v["id"] == "env:value:cand-kept")
    );
    for dropped_pid in [
        "prov:cand:family-only",
        "prov:cand:family-field-only",
        "prov:cand:family-value-only",
        "prov:cand:st-only",
    ] {
        assert!(
            !pack.data.provenance.iter().any(|p| p["id"] == dropped_pid),
            "dropped provenance leaked into merged pack: {dropped_pid}"
        );
    }
    assert!(
        pack.data
            .provenance
            .iter()
            .any(|p| p["id"] == "prov:cand:shared")
    );
    assert!(
        pack.data
            .annotations
            .iter()
            .any(|a| a["source_id"] == "env:repo:restricted-family"
                && a["notes"] == "Keep narrow event family")
    );
    assert!(
        pack.data
            .annotations
            .iter()
            .any(|a| a["source_id"] == "env:repo:cand-new")
    );
}

#[test]
fn plan_merge_rejects_corrupt_packs_identity_mismatch_and_broken_refs() {
    let old = make_pack(
        OLD_CREATED,
        PackData {
            sources: vec![
                make_source(
                    "env:repo:restricted",
                    json!({"repo": "alpha", "type": "auth_log", "event_family": "login"}),
                    "observed-only",
                    "prov:old:1",
                    "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
                ),
                json!({
                    "id": "env:repo:peer",
                    "kind": "repo",
                    "name": "Dated negative peer",
                    "inventory_status": "observed-only",
                    "selectors": {"repo": "beta", "type": "net_log"},
                    "relationship": {"datasets": []},
                    "evidence": {
                        "declared": false,
                        "observed": false,
                        "observation_window": "2026-01-01T00:30:00Z/2026-01-01T01:30:00Z",
                        "discovery_depth": "sources-only"
                    },
                    "provenance_ids": ["prov:old:2"]
                }),
            ],
            provenance: vec![
                provenance(
                    "prov:old:1",
                    Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
                ),
                provenance(
                    "prov:old:2",
                    Some("2026-01-01T00:30:00Z/2026-01-01T01:30:00Z"),
                ),
            ],
            ..PackData::default()
        },
    );

    let new_window = format!("{START}/{END}");
    let cand = make_pack(
        NEW_CREATED,
        PackData {
            sources: vec![make_source(
                "env:repo:cand-restricted",
                json!({"repo": "alpha", "type": "auth_log"}),
                "observed-only",
                "prov:cand:1",
                &new_window,
            )],
            provenance: vec![provenance("prov:cand:1", Some(&new_window))],
            ..PackData::default()
        },
    );

    // 1. Corrupt old pack (digest tampered) stops entire write.
    let mut corrupt_old = old.clone();
    corrupt_old.content_digest = "0".repeat(64);
    assert_eq!(
        census_conflicts::plan_merge(Some(&corrupt_old), &cand, true)
            .unwrap_err()
            .code,
        "PACK_DIGEST"
    );

    // 2. Corrupt candidate pack stops entire write.
    let mut corrupt_cand = cand.clone();
    corrupt_cand.content_digest = "0".repeat(64);
    assert_eq!(
        census_conflicts::plan_merge(Some(&old), &corrupt_cand, true)
            .unwrap_err()
            .code,
        "PACK_DIGEST"
    );

    // 3. Environment mismatch stops entire write.
    let wrong_env = Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "1".repeat(32),
            view: "search-all".into(),
        },
        NEW_CREATED.into(),
        cand.data.clone(),
    )
    .unwrap();
    assert_eq!(
        census_conflicts::plan_merge(Some(&old), &wrong_env, true)
            .unwrap_err()
            .code,
        "PACK_ENVIRONMENT_MISMATCH"
    );

    // 4. Older/same-time snapshot stops entire write.
    let same_time = make_pack(OLD_CREATED, cand.data.clone());
    assert_eq!(
        census_conflicts::plan_merge(Some(&old), &same_time, true)
            .unwrap_err()
            .code,
        "PACK_INTEGRITY"
    );

    // 5. Kept child source referencing skipped parent_repo_id stops entire write.
    let mut child = make_source(
        "env:repo:cand-child",
        json!({"repo": "gamma", "type": "child"}),
        "observed-only",
        "prov:cand:2",
        &new_window,
    );
    child["relationship"]["parent_repo_id"] = json!("env:repo:cand-restricted");
    let broken_parent = make_pack(
        NEW_CREATED,
        PackData {
            sources: vec![cand.data.sources[0].clone(), child],
            provenance: vec![
                provenance("prov:cand:1", Some(&new_window)),
                provenance("prov:cand:2", Some(&new_window)),
            ],
            ..PackData::default()
        },
    );
    assert_eq!(
        census_conflicts::plan_merge(Some(&old), &broken_parent, true)
            .unwrap_err()
            .code,
        "PACK_INTEGRITY"
    );

    // 6. A compatible peer that the map measured later keeps its result. The merge still completes.
    let ordering_conflict = make_pack(
        NEW_CREATED,
        PackData {
            sources: vec![
                cand.data.sources[0].clone(),
                make_source(
                    "env:repo:cand-peer",
                    json!({"repo": "beta", "type": "net_log"}),
                    "observed-only",
                    "prov:cand:2",
                    "2026-01-01T00:00:00Z/2026-01-01T01:00:00Z",
                ),
            ],
            provenance: vec![
                provenance("prov:cand:1", Some(&new_window)),
                provenance(
                    "prov:cand:2",
                    Some("2026-01-01T00:00:00Z/2026-01-01T01:00:00Z"),
                ),
            ],
            ..PackData::default()
        },
    );
    let MergePlan::Updated {
        pack,
        notices,
        skipped,
    } = census_conflicts::plan_merge(Some(&old), &ordering_conflict, true).unwrap()
    else {
        panic!("Expected an updated pack");
    };
    assert_eq!(skipped.len(), 1);
    assert_eq!(
        pack.data.sources[1]["evidence"],
        old.data.sources[1]["evidence"]
    );
    assert!(notices.iter().any(|notice| {
        notice.code == "SOURCE_MEASUREMENT_NOT_APPLIED" && notice.message.contains("env:repo:peer")
    }));
}

#[test]
fn partial_census_preserves_account_fingerprints_on_the_saved_map() {
    const FIRST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbb1234";
    const SECOND: &str = "cccccccccccccccccccccccccccc5678";
    let mut req = census_request(true);
    req.environment.tenant = format!("api-client:{}", "0".repeat(64));
    let old = Pack::new(
        req.environment.clone(),
        OLD_CREATED.into(),
        PackData {
            sources: vec![make_source(
                "env:repo:restricted",
                json!({"repo":"alpha","type":"auth_log","event_family":"login"}),
                "observed-only",
                "prov:old:restricted",
                &format!("{START}/{END}"),
            )],
            provenance: vec![provenance(
                "prov:old:restricted",
                Some(&format!("{START}/{END}")),
            )],
            ..PackData::default()
        },
    )
    .unwrap();
    let dir = TempDir::new("owner-evidence");
    let path = dir.path("pack.json");
    write_pack(&path, &old);
    for (i, owner) in [FIRST, SECOND].into_iter().enumerate() {
        let state = dir.path(&format!("state-{i}.json"));
        let receipt = dir.path(&format!("receipt-{i}.json"));
        mcp::init_resumable(req.clone(), &state, &path, &receipt, Transport::Native).unwrap();
        let mut backend = MockCensusBackend::new(
            vec![
                json!({"#repo":"alpha","#type":"auth_log","events":5,"#repo.cid":owner}),
                json!({"#repo":"zeta","#type":"net_log","events":7,"#repo.cid":owner}),
            ],
            vec![("alpha", 5), ("zeta", 7)],
        );
        let out = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(out.status, "complete", "{:?}", out.diagnostics);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == SOURCE_CONFLICT_SKIPPED)
        );
        assert_eq!(
            out.diagnostics
                .iter()
                .any(|d| d.code == discovery::ACCOUNT_NOTICE),
            i == 1,
            "{:?}",
            out.diagnostics
        );
        let pack = storage::read_pack(&path).unwrap();
        let fingerprint = format!("{}:{}", sha256_hex(owner.as_bytes()), &owner[28..]);
        let proof = pack
            .data
            .provenance
            .iter()
            .find(|p| p["event_owners"] == json!([fingerprint]));
        let proof =
            proof.unwrap_or_else(|| panic!("fingerprint missing from {:?}", pack.data.provenance));
        assert_ne!(proof["id"], "prov:old:restricted");
        assert!(!fs::read_to_string(&path).unwrap().contains(owner));
        if i == 1 {
            assert!(proof["notes"].as_str().unwrap().contains("5678"));
        }
    }
}

#[test]
fn native_resumable_mixed_and_all_skipped_and_strict_default() {
    let old = make_pack(
        OLD_CREATED,
        PackData {
            sources: vec![
                make_source(
                    "env:repo:restricted",
                    json!({"repo": "alpha", "type": "auth_log", "event_family": "login"}),
                    "observed-only",
                    "prov:old:restricted",
                    "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
                ),
                make_source(
                    "env:repo:peer",
                    json!({"repo": "beta", "type": "net_log"}),
                    "observed-only",
                    "prov:old:peer",
                    "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
                ),
            ],
            provenance: vec![
                provenance(
                    "prov:old:restricted",
                    Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
                ),
                provenance(
                    "prov:old:peer",
                    Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
                ),
            ],
            ..PackData::default()
        },
    );

    // 1. Strict default (skip_conflicts=false) fails and leaves predecessor untouched.
    {
        let dir = TempDir::new("native-strict");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        let before = write_pack(&pack_path, &old);
        mcp::init_resumable(
            census_request(false),
            &state,
            &pack_path,
            &receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = MockCensusBackend::new(
            vec![
                json!({"#repo": "alpha", "#type": "auth_log", "events": "5"}),
                json!({"#repo": "beta", "#type": "net_log", "events": "7"}),
            ],
            vec![("alpha", 5), ("beta", 7)],
        );
        let out = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(out.status, "failed");
        assert_eq!(out.exit_code(), 2);
        assert!(!out.active_pack_updated);
        assert_eq!(out.diagnostics[0].code, "PACK_INTEGRITY");
        assert_eq!(fs::read(&pack_path).unwrap(), before);
        assert!(!receipt.exists());
    }

    // 2. Mixed activation (skip_conflicts=true): 1 restricted skipped + 1 existing peer + 1 new source.
    {
        let dir = TempDir::new("native-mixed");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        let before = write_pack(&pack_path, &old);
        mcp::init_resumable(
            census_request(true),
            &state,
            &pack_path,
            &receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = MockCensusBackend::new(
            vec![
                json!({"#repo": "alpha", "#type": "auth_log", "events": "5"}),
                json!({"#repo": "beta", "#type": "net_log", "events": "7"}),
                json!({"#repo": "gamma", "#type": "dns_log", "events": "3"}),
            ],
            vec![("alpha", 5), ("beta", 7), ("gamma", 3)],
        );
        let out = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(out.status, "complete", "{:?}", out.diagnostics);
        assert_eq!(out.exit_code(), 0);
        assert!(out.active_pack_updated);
        assert!(out.completion.is_some());
        assert_eq!(out.diagnostics.len(), 1);
        assert_eq!(out.diagnostics[0].code, SOURCE_CONFLICT_SKIPPED);
        assert_eq!(
            out.diagnostics[0].reference.as_deref(),
            Some("env:repo:restricted")
        );
        assert_eq!(backend.starts, 4);

        let updated_bytes = fs::read(&pack_path).unwrap();
        assert_ne!(updated_bytes, before);
        let updated: Pack = storage::read_pack(&pack_path).unwrap();
        let restricted = updated
            .data
            .sources
            .iter()
            .find(|s| s["id"] == "env:repo:restricted")
            .unwrap();
        assert_eq!(restricted["selectors"]["event_family"], json!("login"));
        assert_eq!(restricted["provenance_ids"], json!(["prov:old:restricted"]));
        let peer = updated
            .data
            .sources
            .iter()
            .find(|s| s["id"] == "env:repo:peer")
            .unwrap();
        assert_eq!(
            peer["evidence"]["observation_window"],
            json!(format!("{START}/{END}"))
        );
        let gamma_id = discovery::source_id(&Scope {
            repo: Some("gamma".into()),
            type_: Some("dns_log".into()),
            event: None,
        });
        assert!(updated.data.sources.iter().any(|s| s["id"] == gamma_id));

        let (inspected, report) = mcp::inspect_completed_report(&state).unwrap();
        assert_eq!(inspected.status, "activated");
        assert!(!inspected.is_no_change_completion());
        assert_eq!(report.status, "complete");
        assert!(report.active_pack_updated);
        assert_eq!(report.captures.len(), 4);
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].code, SOURCE_CONFLICT_SKIPPED);

        // Reopen does not re-dispatch.
        let starts_before = backend.starts;
        let reopen = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(reopen.status, "complete");
        assert!(reopen.active_pack_updated);
        assert_eq!(reopen.diagnostics.len(), 1);
        assert_eq!(backend.starts, starts_before);
    }

    // 3. All-skipped terminal no-change: no pack mutation, readable receipt, no re-dispatch.
    {
        let dir = TempDir::new("native-all-skipped");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        let before = write_pack(&pack_path, &old);
        let before_hash = sha256_hex(&before);
        mcp::init_resumable(
            census_request(true),
            &state,
            &pack_path,
            &receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = MockCensusBackend::new(
            vec![json!({"#repo": "alpha", "#type": "auth_log", "events": "5"})],
            vec![("alpha", 5)],
        );
        let out = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(out.status, NO_CHANGE_STATUS, "{:?}", out.diagnostics);
        assert_eq!(out.exit_code(), 0);
        assert!(!out.active_pack_updated);
        assert!(out.completion.is_none());
        assert!(!out.terminal_failure);
        assert!(out.probes.is_empty());
        assert_eq!(out.diagnostics.len(), 2);
        assert_eq!(out.diagnostics[0].code, SOURCE_CONFLICT_SKIPPED);
        assert_eq!(
            out.diagnostics[0].reference.as_deref(),
            Some("env:repo:restricted")
        );
        assert_eq!(out.diagnostics[1].code, CENSUS_NO_CHANGE);
        assert_eq!(backend.starts, 2);

        // Predecessor pack is untouched byte-for-byte.
        assert_eq!(fs::read(&pack_path).unwrap(), before);

        // Checkpoint never fabricates an updated-pack activation.
        let state_json: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
        assert_eq!(state_json["status"], json!("activated"));
        assert!(state_json.get("pack_sha256").is_none());
        assert!(state_json.get("activation").is_none());
        assert_eq!(
            state_json["no_change"]["predecessor_pack_sha256"],
            json!(before_hash)
        );

        // Receipt on disk is independently readable and carries all captures + notices.
        let disk_receipt: DiscoverReport =
            serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
        assert_eq!(disk_receipt.status, NO_CHANGE_STATUS);
        assert!(!disk_receipt.active_pack_updated);
        assert_eq!(disk_receipt.captures.len(), 2);
        assert_eq!(disk_receipt.diagnostics.len(), 2);
        assert_eq!(disk_receipt.diagnostics[0].code, SOURCE_CONFLICT_SKIPPED);
        assert_eq!(disk_receipt.diagnostics[1].code, CENSUS_NO_CHANGE);

        let (inspected, report) = mcp::inspect_completed_report(&state).unwrap();
        assert!(inspected.is_no_change_completion());
        assert!(inspected.pack_sha256.is_none());
        assert_eq!(
            mcp::activation_predecessor(&inspected),
            Some(Some(before_hash.as_str()))
        );
        assert_eq!(report.status, NO_CHANGE_STATUS);
        assert!(!report.active_pack_updated);
        assert_eq!(report.captures.len(), 2);

        // Reopen / resume never re-dispatches; pause and dispatch are refused.
        let reopen = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(reopen.status, NO_CHANGE_STATUS);
        assert!(!reopen.active_pack_updated);
        assert!(reopen.completion.is_none());
        assert_eq!(reopen.diagnostics.len(), 2);
        assert_eq!(backend.starts, 2);

        let resumed = mcp::resume(&state).unwrap();
        assert_eq!(resumed.status, NO_CHANGE_STATUS);
        assert!(!resumed.active_pack_updated);
        assert!(mcp::pause(&state).is_err());

        // Later pack updates do not break reading the completed no-change census receipt.
        let later_pack = make_pack(
            NEW_CREATED,
            PackData {
                sources: vec![make_source(
                    "env:repo:other",
                    json!({"repo": "other", "type": "misc"}),
                    "observed-only",
                    "prov:later:1",
                    &format!("{START}/{END}"),
                )],
                provenance: vec![provenance("prov:later:1", Some(&format!("{START}/{END}")))],
                ..PackData::default()
            },
        );
        write_pack(&pack_path, &later_pack);
        let (_, still_readable) = mcp::inspect_completed_report(&state).unwrap();
        assert_eq!(still_readable.status, NO_CHANGE_STATUS);
        assert_eq!(still_readable.captures.len(), 2);
    }
}

#[test]
fn mcp_relay_mixed_and_all_skipped_and_scout_only() {
    let old = make_pack(
        OLD_CREATED,
        PackData {
            sources: vec![make_source(
                "env:repo:restricted",
                json!({"repo": "alpha", "type": "auth_log", "event_family": "login"}),
                "observed-only",
                "prov:old:restricted",
                "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
            )],
            provenance: vec![provenance(
                "prov:old:restricted",
                Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
            )],
            ..PackData::default()
        },
    );

    // Resumable MCP relay: all-skipped terminal no-change.
    {
        let dir = TempDir::new("mcp-all-skipped");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        let before = write_pack(&pack_path, &old);

        let mut step = mcp::init_resumable(
            census_request(true),
            &state,
            &pack_path,
            &receipt,
            Transport::Mcp,
        )
        .unwrap();
        let mut answer_index = 0usize;
        while step.status == "needs-probes" {
            let probe = &step.probes[0];
            let pid = probe["probe_id"].as_str().unwrap().to_string();
            let kind = probe["kind"].as_str().unwrap();
            let rows = if kind == "census" {
                json!([{"#repo": "alpha", "#type": "auth_log", "events": "5"}])
            } else {
                json!([{"events": "5"}])
            };
            answer_index += 1;
            let file = dir.path(&format!("ans-{answer_index}.json"));
            fs::write(&file, serde_json::to_vec(&json!({"result": rows})).unwrap()).unwrap();
            mcp::dispatch(&state, &pid).unwrap();
            step = mcp::step(&state, &[(pid, file)]).unwrap();
        }
        assert_eq!(step.status, NO_CHANGE_STATUS, "{:?}", step.diagnostics);
        assert_eq!(step.exit_code(), 0);
        assert!(!step.active_pack_updated);
        assert!(step.completion.is_none());
        assert_eq!(step.diagnostics.len(), 2);
        assert_eq!(step.diagnostics[0].code, SOURCE_CONFLICT_SKIPPED);
        assert_eq!(step.diagnostics[1].code, CENSUS_NO_CHANGE);
        assert_eq!(fs::read(&pack_path).unwrap(), before);
        assert!(receipt.exists());

        // Reopen with empty answers returns terminal no-change with zero probes.
        let reopen = mcp::step(&state, &[]).unwrap();
        assert_eq!(reopen.status, NO_CHANGE_STATUS);
        assert!(reopen.probes.is_empty());
        assert!(!reopen.active_pack_updated);
        assert_eq!(reopen.diagnostics.len(), 2);
        assert!(mcp::dispatch(&state, "p-0000000000000000").is_err());
    }

    // Resumable MCP relay: mixed activation preserves restriction and adds new peer.
    {
        let dir = TempDir::new("mcp-mixed");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        write_pack(&pack_path, &old);

        let mut step = mcp::init_resumable(
            census_request(true),
            &state,
            &pack_path,
            &receipt,
            Transport::Mcp,
        )
        .unwrap();
        let mut answer_index = 0usize;
        while step.status == "needs-probes" {
            let probe = &step.probes[0];
            let pid = probe["probe_id"].as_str().unwrap().to_string();
            let kind = probe["kind"].as_str().unwrap();
            let rows = if kind == "census" {
                json!([
                    {"#repo": "alpha", "#type": "auth_log", "events": "5"},
                    {"#repo": "beta", "#type": "dns_log", "events": "4"}
                ])
            } else {
                json!([{"events": "4"}])
            };
            answer_index += 1;
            let file = dir.path(&format!("ans-{answer_index}.json"));
            fs::write(&file, serde_json::to_vec(&json!({"result": rows})).unwrap()).unwrap();
            mcp::dispatch(&state, &pid).unwrap();
            step = mcp::step(&state, &[(pid, file)]).unwrap();
        }
        assert_eq!(step.status, "complete", "{:?}", step.diagnostics);
        assert_eq!(step.exit_code(), 0);
        assert!(step.active_pack_updated);
        assert!(step.completion.is_some());
        assert_eq!(step.diagnostics.len(), 1);
        assert_eq!(step.diagnostics[0].code, SOURCE_CONFLICT_SKIPPED);
        let updated = storage::read_pack(&pack_path).unwrap();
        assert_eq!(updated.data.sources.len(), 2);
        assert!(
            updated
                .data
                .sources
                .iter()
                .any(|s| s["id"] == "env:repo:restricted"
                    && s["selectors"]["event_family"] == "login")
        );
    }

    // Resumable native scout-only completes with terminal no-change and 1 capture.
    {
        let dir = TempDir::new("native-scout-only");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        mcp::init_resumable(
            scout_only_request(),
            &state,
            &pack_path,
            &receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = MockCensusBackend::new(
            vec![json!({"#repo": "alpha", "#type": "auth_log", "events": "5"})],
            vec![],
        );
        let out = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(out.status, NO_CHANGE_STATUS, "{:?}", out.diagnostics);
        assert_eq!(out.exit_code(), 0);
        assert!(!out.active_pack_updated);
        assert!(out.completion.is_none());
        assert!(out.diagnostics.is_empty());
        assert!(!pack_path.exists());
        assert_eq!(backend.starts, 1);

        let (inspected, report) = mcp::inspect_completed_report(&state).unwrap();
        assert!(inspected.is_no_change_completion());
        assert_eq!(report.status, "complete");
        assert!(!report.active_pack_updated);
        assert_eq!(report.captures.len(), 1);
        assert!(report.diagnostics.is_empty());

        let reopen = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(reopen.status, NO_CHANGE_STATUS);
        assert_eq!(backend.starts, 1);
    }
}

#[test]
fn one_shot_merge_handles_mixed_no_change_and_concurrent_predecessor_change() {
    let old = make_pack(
        OLD_CREATED,
        PackData {
            sources: vec![make_source(
                "env:repo:restricted",
                json!({"repo": "alpha", "type": "auth_log", "event_family": "login"}),
                "observed-only",
                "prov:old:restricted",
                "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
            )],
            provenance: vec![provenance(
                "prov:old:restricted",
                Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
            )],
            ..PackData::default()
        },
    );

    // 1. All-skipped one-shot: no pack write, terminal no-change report, readable receipt.
    {
        let dir = TempDir::new("oneshot-all-skipped");
        let pack_path = dir.path("pack.json");
        let receipt_path = dir.path("receipt.json");
        let before = write_pack(&pack_path, &old);
        let pred_hash = sha256_hex(&before);
        let writer = storage::Writer::acquire(&pack_path).unwrap();
        let mut backend = MockCensusBackend::new(
            vec![json!({"#repo": "alpha", "#type": "auth_log", "events": "5"})],
            vec![("alpha", 5)],
        );
        let req = census_request(true);
        let (candidate, mut report) = mcp::execute_native_one_shot(&req, &mut backend);
        let committed = mcp::apply_one_shot_merge(
            &writer,
            &pack_path,
            Some(&old),
            Some(&pred_hash),
            candidate.as_ref().unwrap(),
            req.skip_conflicts,
            &mut report,
        );
        assert!(committed.is_none());
        assert_eq!(report.status, NO_CHANGE_STATUS);
        assert!(!report.active_pack_updated);
        assert_eq!(report.diagnostics.len(), 2);
        assert_eq!(report.diagnostics[0].code, SOURCE_CONFLICT_SKIPPED);
        assert_eq!(report.diagnostics[1].code, CENSUS_NO_CHANGE);
        assert_eq!(fs::read(&pack_path).unwrap(), before);

        mcp::bind_native_one_shot(&mut report, Some(pred_hash), None).unwrap();
        let file = storage::reserve_receipt(&receipt_path).unwrap();
        storage::finish_receipt(file, &report).unwrap();
        let saved: DiscoverReport =
            serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
        assert_eq!(saved.status, NO_CHANGE_STATUS);
        assert!(!saved.active_pack_updated);
        assert_eq!(saved.captures.len(), 2);
    }

    // 2. Concurrent predecessor change before one-shot merge refuses without overwriting.
    {
        let dir = TempDir::new("oneshot-concurrent-change");
        let pack_path = dir.path("pack.json");
        let before = write_pack(&pack_path, &old);
        let pred_hash = sha256_hex(&before);
        let writer = storage::Writer::acquire(&pack_path).unwrap();
        let mut backend = MockCensusBackend::new(
            vec![
                json!({"#repo": "alpha", "#type": "auth_log", "events": "5"}),
                json!({"#repo": "beta", "#type": "dns_log", "events": "4"}),
            ],
            vec![("alpha", 5), ("beta", 4)],
        );
        let req = census_request(true);
        let (candidate, mut report) = mcp::execute_native_one_shot(&req, &mut backend);
        // Simulate external concurrent pack replacement while discovery ran.
        fs::write(&pack_path, b"{\"concurrent\":\"replacement\"}\n").unwrap();
        let committed = mcp::apply_one_shot_merge(
            &writer,
            &pack_path,
            Some(&old),
            Some(&pred_hash),
            candidate.as_ref().unwrap(),
            req.skip_conflicts,
            &mut report,
        );
        assert!(committed.is_none());
        assert_eq!(report.status, "error");
        assert!(!report.active_pack_updated);
        assert_eq!(report.diagnostics[0].code, "MCP_ACTIVATION_CONFLICT");
        assert_eq!(
            fs::read(&pack_path).unwrap(),
            b"{\"concurrent\":\"replacement\"}\n"
        );
    }
}

#[test]
fn legacy_mcp_all_skipped_no_change_and_corrupt_pack_refusal() {
    let old = make_pack(
        OLD_CREATED,
        PackData {
            sources: vec![make_source(
                "env:repo:restricted",
                json!({"repo": "alpha", "type": "auth_log", "event_family": "login"}),
                "observed-only",
                "prov:old:restricted",
                "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
            )],
            provenance: vec![provenance(
                "prov:old:restricted",
                Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
            )],
            ..PackData::default()
        },
    );

    // Legacy non-session MCP relay: all-skipped no-change terminal result + reopen without re-dispatch.
    {
        let dir = TempDir::new("legacy-mcp-all-skipped");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        let before = write_pack(&pack_path, &old);

        let mut step = mcp::init(census_request(true), &state, &pack_path, &receipt).unwrap();
        let mut idx = 0usize;
        while step.status == "needs-probes" {
            let answers = step
                .probes
                .iter()
                .map(|probe| {
                    let pid = probe["probe_id"].as_str().unwrap().to_string();
                    let rows = if probe["kind"] == "census" {
                        json!([{"#repo": "alpha", "#type": "auth_log", "events": "5"}])
                    } else {
                        json!([{"events": "5"}])
                    };
                    idx += 1;
                    let file = dir.path(&format!("legacy-{idx}.json"));
                    fs::write(&file, serde_json::to_vec(&json!({"result": rows})).unwrap())
                        .unwrap();
                    (pid, file)
                })
                .collect::<Vec<_>>();
            step = mcp::step(&state, &answers).unwrap();
        }
        assert_eq!(step.status, NO_CHANGE_STATUS, "{:?}", step.diagnostics);
        assert!(!step.active_pack_updated);
        assert!(step.completion.is_none());
        assert_eq!(step.exit_code(), 0);
        assert_eq!(fs::read(&pack_path).unwrap(), before);
        assert!(receipt.exists());

        let reopen = mcp::step(&state, &[]).unwrap();
        assert_eq!(reopen.status, NO_CHANGE_STATUS);
        assert!(reopen.probes.is_empty());
        assert!(!reopen.active_pack_updated);
        let (inspected, report) = mcp::inspect_completed_report(&state).unwrap();
        assert!(inspected.is_no_change_completion());
        assert_eq!(report.status, NO_CHANGE_STATUS);
        assert_eq!(report.captures.len(), 2);
    }

    // Corrupt predecessor pack on disk stops skip_conflicts activation completely.
    {
        let dir = TempDir::new("corrupt-pack-on-disk");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        write_pack(&pack_path, &old);
        mcp::init_resumable(
            census_request(true),
            &state,
            &pack_path,
            &receipt,
            Transport::Native,
        )
        .unwrap();
        // Corrupt the pack on disk before execution finishes.
        let mut corrupt = old.clone();
        corrupt.content_digest = "0".repeat(64);
        fs::write(&pack_path, serde_json::to_vec(&corrupt).unwrap()).unwrap();
        let corrupt_bytes = fs::read(&pack_path).unwrap();
        let mut backend = MockCensusBackend::new(
            vec![json!({"#repo": "alpha", "#type": "auth_log", "events": "5"})],
            vec![("alpha", 5)],
        );
        let err = mcp::run_native(&state, &mut backend).unwrap_err();
        assert_eq!(err.code, "MCP_ACTIVATION_CONFLICT");
        assert_eq!(fs::read(&pack_path).unwrap(), corrupt_bytes);
        assert!(!receipt.exists());
    }
}

#[test]
fn native_all_skipped_and_mixed_activation_cleanup_status_and_cli_reopen() {
    let old = make_pack(
        OLD_CREATED,
        PackData {
            sources: vec![
                make_source(
                    "env:repo:restricted",
                    json!({"repo": "alpha", "type": "auth_log", "event_family": "login"}),
                    "observed-only",
                    "prov:old:restricted",
                    "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
                ),
                make_source(
                    "env:repo:peer",
                    json!({"repo": "beta", "type": "net_log"}),
                    "observed-only",
                    "prov:old:peer",
                    "2025-12-01T00:00:00Z/2025-12-01T01:00:00Z",
                ),
            ],
            provenance: vec![
                provenance(
                    "prov:old:restricted",
                    Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
                ),
                provenance(
                    "prov:old:peer",
                    Some("2025-12-01T00:00:00Z/2025-12-01T01:00:00Z"),
                ),
            ],
            ..PackData::default()
        },
    );

    // 1. All-skipped native census: predecessor unchanged, cleanup-status reports all-skipped
    // no-change disposition rather than pack activation, and CLI reopen matches.
    {
        let dir = TempDir::new("native-all-skipped-status");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        let before = write_pack(&pack_path, &old);
        mcp::init_resumable(
            census_request(true),
            &state,
            &pack_path,
            &receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = MockCensusBackend::new(
            vec![json!({"#repo": "alpha", "#type": "auth_log", "events": "5"})],
            vec![("alpha", 5)],
        );
        let completed = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(completed.status, NO_CHANGE_STATUS);
        assert!(!completed.active_pack_updated);
        assert_eq!(fs::read(&pack_path).unwrap(), before);

        let lib_status = mcp::native_cleanup_status(&state).unwrap();
        let cli_out = cli_support::command_in(&dir.0)
            .args(["env", "discover", "--execute", "--state"])
            .arg(&state)
            .arg("--cleanup-status")
            .output()
            .unwrap();
        assert_eq!(cli_out.status.code(), Some(0), "{cli_out:?}");
        assert!(cli_out.stderr.is_empty());
        let cli_status: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
        assert_eq!(cli_status["status"], "activated");
        assert_eq!(cli_status["completion_outcome"], "all-skipped-no-change");
        assert_eq!(cli_status["active_pack_updated"], false);
        assert_eq!(
            cli_status["completion_outcome"],
            lib_status["completion_outcome"]
        );
        assert_eq!(
            cli_status["active_pack_updated"],
            lib_status["active_pack_updated"]
        );
        assert_eq!(cli_status["next_action"], lib_status["next_action"]);
        let next = cli_status["next_action"].as_str().unwrap();
        assert!(next.contains("no active pack change"), "{next}");
        assert!(
            next.contains("predecessor pack was left unchanged"),
            "{next}"
        );
        assert!(!next.contains("activated its output pack"), "{next}");
        assert!(!next.contains("import-native-scout"), "{next}");
        assert!(!next.contains("--resume"), "{next}");

        // CLI reopen (with and without --resume, without credentials) matches no-change and
        // leaves predecessor pack bytes intact.
        for extra in [&[][..], &["--resume"][..]] {
            let reopen_out = cli_support::command_in(&dir.0)
                .args(["env", "discover", "--execute", "--state"])
                .arg(&state)
                .args(extra)
                .output()
                .unwrap();
            assert_eq!(
                reopen_out.status.code(),
                Some(0),
                "{extra:?}: {reopen_out:?}"
            );
            assert!(reopen_out.stderr.is_empty());
            let reopen: Value = serde_json::from_slice(&reopen_out.stdout).unwrap();
            assert_eq!(reopen["status"], NO_CHANGE_STATUS);
            assert_eq!(reopen["active_pack_updated"], false);
            assert_eq!(reopen["probes"], json!([]));
            assert_eq!(reopen["diagnostics"][0]["code"], SOURCE_CONFLICT_SKIPPED);
            assert_eq!(reopen["diagnostics"][1]["code"], CENSUS_NO_CHANGE);
        }
        assert_eq!(fs::read(&pack_path).unwrap(), before);
        let after_reopen = mcp::native_cleanup_status(&state).unwrap();
        assert_eq!(after_reopen["completion_outcome"], "all-skipped-no-change");
        assert_eq!(after_reopen["active_pack_updated"], false);

        // Earlier-producer (0.1.19) all-skipped checkpoint stays read-only, reports
        // all-skipped-no-change / active_pack_updated=false, and never recommends --resume.
        let mut old_skipped: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
        earlier_release::relabel(&mut old_skipped, "0.1.19", "bounded-discovery-v6");
        let old_state = dir.path("old-all-skipped.json");
        fs::write(&old_state, serde_json::to_vec(&old_skipped).unwrap()).unwrap();
        let old_status = mcp::native_cleanup_status(&old_state).unwrap();
        assert_eq!(old_status["resumable_by_this_build"], false);
        assert_eq!(old_status["status"], "activated");
        assert_eq!(old_status["completion_outcome"], "all-skipped-no-change");
        assert_eq!(old_status["active_pack_updated"], false);
        let old_next = old_status["next_action"].as_str().unwrap();
        assert!(old_next.contains("0.1.19"), "{old_next}");
        assert!(old_next.contains("read-only"), "{old_next}");
        assert!(old_next.contains("no active pack change"), "{old_next}");
        assert!(
            !old_next.contains("activated its output pack"),
            "{old_next}"
        );
        assert!(!old_next.contains("--resume"), "{old_next}");
    }

    // 2. Mixed activation: pack actually updated, cleanup-status reports pack-activated.
    {
        let dir = TempDir::new("native-mixed-status");
        let state = dir.path("state.json");
        let pack_path = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        let before = write_pack(&pack_path, &old);
        mcp::init_resumable(
            census_request(true),
            &state,
            &pack_path,
            &receipt,
            Transport::Native,
        )
        .unwrap();
        let mut backend = MockCensusBackend::new(
            vec![
                json!({"#repo": "alpha", "#type": "auth_log", "events": "5"}),
                json!({"#repo": "beta", "#type": "net_log", "events": "7"}),
            ],
            vec![("alpha", 5), ("beta", 7)],
        );
        let completed = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(completed.status, "complete");
        assert!(completed.active_pack_updated);
        assert_ne!(fs::read(&pack_path).unwrap(), before);

        let status = mcp::native_cleanup_status(&state).unwrap();
        assert_eq!(status["status"], "activated");
        assert_eq!(status["completion_outcome"], "pack-activated");
        assert_eq!(status["active_pack_updated"], true);
        let next = status["next_action"].as_str().unwrap();
        assert!(next.contains("activated its output pack"), "{next}");
        assert!(!next.contains("--resume"), "{next}");

        let reopen_out = cli_support::command_in(&dir.0)
            .args(["env", "discover", "--execute", "--state"])
            .arg(&state)
            .output()
            .unwrap();
        assert_eq!(reopen_out.status.code(), Some(0), "{reopen_out:?}");
        assert!(reopen_out.stderr.is_empty());
        let reopen: Value = serde_json::from_slice(&reopen_out.stdout).unwrap();
        assert_eq!(reopen["status"], "complete");
        assert_eq!(reopen["active_pack_updated"], true);
        assert_eq!(reopen["diagnostics"][0]["code"], SOURCE_CONFLICT_SKIPPED);
    }
}
