#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Cloud, EnvironmentId, Scope},
    discovery,
    environment::{Pack, PackData},
    inventory::{
        DiscoveryMode, DiscoveryRun, InventoryHint, InventoryRunEvidence, InventoryState,
        MAX_STATE_BYTES, PackReference, Progress, QuickDepth, TargetScope, WorkRevision, assess,
        brief, summary,
    },
    storage::Writer,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const T0: &str = "2026-01-01T00:00:00Z";
const T1: &str = "2026-01-02T00:00:00Z";
const T2: &str = "2026-01-03T00:00:00Z";
const T3: &str = "2026-01-04T00:00:00Z";

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-pending-resolution-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_dir(&path);
        Self(path)
    }

    fn state_path(&self) -> PathBuf {
        self.0.join("workflow/state.json")
    }

    fn run_json(&self, args: &[&str]) -> (i32, Value) {
        let output = cli_support::command_in(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        (
            output.status.code().unwrap_or(-1),
            serde_json::from_slice(&output.stdout).unwrap(),
        )
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn environment() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "synthetic-view".into(),
    }
}

fn scope(repo: Option<&str>, type_: Option<&str>) -> Scope {
    Scope {
        repo: repo.map(str::to_owned),
        type_: type_.map(str::to_owned),
        event: None,
    }
}

fn save_state(path: &Path, state: &InventoryState) {
    state.validate().unwrap();
    private_dir(path.parent().unwrap());
    Writer::acquire(path)
        .unwrap()
        .commit_bytes(&serde_json::to_vec(state).unwrap(), MAX_STATE_BYTES)
        .unwrap();
}

fn read_state(path: &Path) -> InventoryState {
    let state: InventoryState = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    state.validate().unwrap();
    state
}

fn diagnostic(result: &Value, code: &str) -> bool {
    result["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == code)
}

fn refresh_host(session_id: &str, at: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema_version": 1,
        "environment": environment(),
        "session_id": session_id,
        "verified_at": at,
        "mechanism": "provider-enforced-search-lifetime",
        "max_search_seconds": 300,
        "capability_reference": "Synthetic provider search capability",
        "verification_evidence": "Synthetic session verification of provider search lifetime"
    }))
    .unwrap()
}

fn import_completed_refresh(state: &mut InventoryState, session_id: &str, raw: &[u8], at: &str) {
    let host = refresh_host(session_id, at);
    let id = state
        .prepare_refresh(session_id.into(), &host, false, at)
        .unwrap();
    let arguments = state.dispatch_refresh(&id, session_id, at).unwrap();
    let settlement = serde_json::to_vec(&json!({
        "schema_version": 1,
        "attempt_id": id,
        "environment": environment(),
        "session_id": session_id,
        "arguments": arguments,
        "termination": "completed",
        "recorded_at": at,
        "result_sha256": cqlmatic::sha256_hex(raw),
        "evidence": "Synthetic exact-attempt completion evidence"
    }))
    .unwrap();
    state.settle_refresh(&id, &settlement, at).unwrap();
    state.import_refresh(&id, raw, at).unwrap();
}

fn pack_for(sources: &[(&str, &str, &[&str])]) -> Pack {
    let mut pack_sources = Vec::new();
    let mut pack_fields = Vec::new();
    for (repo, type_, fields) in sources {
        let selectors = scope(Some(repo), Some(type_));
        let source_id = discovery::source_id(&selectors);
        pack_sources.push(json!({
            "id": source_id,
            "kind": "repo",
            "name": format!("{repo}:{type_}"),
            "selectors": {"repo": repo, "type": type_},
            "inventory_status": "observed-only",
            "evidence": {"observed": true},
            "provenance_ids": ["prov:synthetic"]
        }));
        for field in *fields {
            pack_fields.push(json!({
                "id": format!("env:field:{repo}:{type_}:{field}"),
                "source_id": source_id,
                "path": field,
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            }));
        }
    }
    Pack::new(
        environment(),
        T1.into(),
        PackData {
            sources: pack_sources,
            fields: pack_fields,
            provenance: vec![json!({
                "id": "prov:synthetic",
                "source_type": "ngsiem-api",
                "canonical_source": "Synthetic discovery measurement",
                "retrieved_at": T1,
                "redaction_status": "none",
                "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap()
}

fn population_capture(source: &Scope, counts: &[(&str, u64)], at: &str) -> discovery::Capture {
    let mut row = json!({"total": 10});
    let mut fields = Vec::new();
    for (index, (field, count)) in counts.iter().enumerate() {
        fields.push((*field).to_owned());
        row[format!("c{index}")] = json!(count);
    }
    let query = format!("synthetic-population:{fields:?}");
    serde_json::from_value(json!({
        "probe": {
            "kind": "population",
            "source": source,
            "query": query,
            "start": T0,
            "end": T1,
            "fields": fields
        },
        "retrieved_at": at,
        "receipt": {
            "query": query,
            "start": T0,
            "end": T1,
            "job_id": "synthetic-job",
            "completion": "complete",
            "cleanup": "delegated",
            "polls": 1,
            "events": [row],
            "metadata": null,
            "diagnostic": null
        }
    }))
    .unwrap()
}

#[test]
fn confirm_retires_existence_question_only_and_preserves_fields_types_revisions_and_acks() {
    let mut state = InventoryState::new(T0).unwrap();
    let baseline = scope(Some("base"), Some("base-type"));
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic initial target".into(),
            vec![baseline.clone()],
            T0,
        )
        .unwrap();

    let s1 = scope(Some("r1"), Some("t1"));
    let s2 = scope(Some("r2"), Some("t2"));
    let s3 = scope(Some("r3"), Some("t3"));
    let s4 = scope(Some("r4"), Some("t4"));

    // S1: existence-only, S2: existence + field, S4: existence-only (uncovered by confirm).
    state
        .record_inventory_hints(
            &environment(),
            vec![
                InventoryHint {
                    source: s1.clone(),
                    fields: vec![],
                },
                InventoryHint {
                    source: s2.clone(),
                    fields: vec!["f1".into()],
                },
                InventoryHint {
                    source: s4.clone(),
                    fields: vec![],
                },
            ],
        )
        .unwrap();
    // S3: existence + novel @sourcetype from refresh.
    let refresh_raw =
        br##"{"result":[{"#repo":"r3","#type":"t3","@sourcetype":"novel-st","events":5}]}"##;
    import_completed_refresh(&mut state, "sess-1", refresh_raw, T1);

    // Acknowledge and defer S2 before confirmation so we verify acknowledgement is preserved.
    let s2_id = discovery::source_id(&s2);
    state
        .acknowledge_inventory_work(
            &[WorkRevision {
                id: s2_id.clone(),
                revision: 1,
            }],
            true,
        )
        .unwrap();

    // Confirm S1, S2, S3 (NOT S4).
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic confirmed target".into(),
            vec![baseline, s1.clone(), s2.clone(), s3.clone()],
            T2,
        )
        .unwrap();
    state.validate().unwrap();

    let by_scope = |target: &Scope| {
        let id = discovery::source_id(target);
        state
            .pending_inventory
            .iter()
            .find(|w| w.id == id)
            .unwrap()
            .clone()
    };

    // S1: existence-only cleared by confirmation; revision preserved.
    let w1 = by_scope(&s1);
    assert!(!w1.new_source);
    assert_eq!(w1.revision, 1);
    assert!(w1.existence_confirmed_at.is_some());
    assert!(w1.resolution.is_none());
    assert!(!state.has_open_pending_work(&w1));

    // S2: existence retired, field + revision + deferred acknowledgement preserved.
    let w2 = by_scope(&s2);
    assert!(!w2.new_source);
    assert_eq!(w2.fields, ["f1"]);
    assert_eq!(w2.revision, 1);
    assert_eq!(w2.notified_revision, 1);
    assert!(w2.deferred);
    assert!(w2.resolution.is_none());

    // S3: existence retired, novel source_type + unacknowledged revision preserved.
    let w3 = by_scope(&s3);
    assert!(!w3.new_source);
    assert_eq!(w3.source_types, ["novel-st"]);
    assert_eq!(w3.revision, 1);
    assert_eq!(w3.notified_revision, 0);
    assert!(w3.resolution.is_none());

    // S4: uncovered by confirmation -> completely untouched.
    let w4 = by_scope(&s4);
    assert!(w4.new_source);
    assert_eq!(w4.revision, 1);
    assert!(w4.resolution.is_none());

    // Status reflects only S2, S3, S4; notifications reflect only unacknowledged S3 and S4.
    let status = assess(&state, &[]).unwrap();
    assert_eq!(status.pending_inventory.len(), 3);
    assert_eq!(status.inventory_notification_count, 2);
    assert!(status.settings_attention);
    // Strict map completion: confirmed sources still require measurements.
    assert!(!status.full_map_complete);
    assert!(!status.selected_scope_complete);
    assert!(!status.quick_scope_complete);
}

#[test]
fn reopening_after_confirmation_increments_revision_and_rejects_stale_revision() {
    let mut state = InventoryState::new(T0).unwrap();
    let baseline = scope(Some("base"), Some("base-type"));
    let target = scope(Some("app"), Some("app-type"));
    let other = scope(Some("other"), Some("other-type"));
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Initial".into(),
            vec![baseline],
            T0,
        )
        .unwrap();
    state
        .record_inventory_hints(
            &environment(),
            vec![InventoryHint {
                source: target.clone(),
                fields: vec![],
            }],
        )
        .unwrap();
    let target_id = discovery::source_id(&target);
    assert_eq!(state.pending_inventory[0].revision, 1);

    // Confirm target -> retired at revision 1.
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Confirm app".into(),
            vec![target.clone()],
            T1,
        )
        .unwrap();
    state.validate().unwrap();
    assert!(assess(&state, &[]).unwrap().pending_inventory.is_empty());
    assert!(!assess(&state, &[]).unwrap().settings_attention);

    // Switching selected sources away keeps the state valid and does not reopen existence.
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Switch selection".into(),
            vec![other],
            T1,
        )
        .unwrap();
    state.validate().unwrap();
    assert!(assess(&state, &[]).unwrap().pending_inventory.is_empty());

    // Substantive new evidence (novel @sourcetype) reopens at revision 2 without new_source.
    let baseline_refresh =
        br##"{"result":[{"#repo":"app","#type":"app-type","@sourcetype":"v1","events":3}]}"##;
    import_completed_refresh(&mut state, "sess-base", baseline_refresh, T2);
    assert!(assess(&state, &[]).unwrap().pending_inventory.is_empty());

    let novel_refresh =
        br##"{"result":[{"#repo":"app","#type":"app-type","@sourcetype":"v2","events":3}]}"##;
    import_completed_refresh(&mut state, "sess-novel", novel_refresh, T3);
    let reopened = state
        .pending_inventory
        .iter()
        .find(|w| w.id == target_id)
        .unwrap();
    assert!(!reopened.new_source);
    assert_eq!(reopened.source_types, ["v2"]);
    assert_eq!(reopened.revision, 2);
    assert_eq!(reopened.notified_revision, 1);
    assert!(reopened.resolution.is_none());
    assert_eq!(state.inventory_notifications().len(), 1);

    // Stale revision 1 is rejected; current revision 2 succeeds.
    assert!(
        state
            .acknowledge_inventory_work(
                &[WorkRevision {
                    id: target_id.clone(),
                    revision: 1,
                }],
                true,
            )
            .is_err()
    );
    state
        .acknowledge_inventory_work(
            &[WorkRevision {
                id: target_id,
                revision: 2,
            }],
            true,
        )
        .unwrap();
    assert!(state.inventory_notifications().is_empty());
}

#[test]
fn repo_only_checks_and_typos_stay_out_of_pending_and_keep_reconciliation_digest_stable() {
    for mode in [DiscoveryMode::Quick, DiscoveryMode::Full] {
        let dir = Temp::new();
        let state_path = dir.state_path();
        let pack_path = dir.0.join("workflow/pack.json");
        let pack = pack_for(&[
            ("rep", "alpha", &["known_field"]),
            ("multi", "first", &["shared"]),
            ("multi", "second", &["shared"]),
        ]);
        private_dir(pack_path.parent().unwrap());
        Writer::acquire(&pack_path).unwrap().commit(&pack).unwrap();

        let mut state = InventoryState::new(T0).unwrap();
        state.discovery_mode = mode;
        state
            .confirm(
                environment(),
                TargetScope::SelectedSources,
                "Synthetic reconciled target".into(),
                vec![
                    scope(Some("rep"), Some("alpha")),
                    scope(Some("multi"), Some("first")),
                    scope(Some("multi"), Some("second")),
                ],
                T0,
            )
            .unwrap();
        let reference = PackReference {
            pruned_at: None,
            cleanup_pending: false,
            path: pack_path.to_string_lossy().into_owned(),
            content_digest: pack.content_digest.clone(),
            input_content_digest: None,
            imported_at: T1.into(),
            discovery_run: None,
        };
        state.packs.push(reference.clone());
        state.active_pack = Some(reference);
        let digest_before = state.evidence_digest().unwrap();
        state.reconciled_evidence_sha256 = Some(digest_before.clone());
        state.reconciled_at = Some(T1.into());
        save_state(&state_path, &state);

        // Replay repeated repo-only checks, ambiguous multi-type repo checks, and deliberate typos.
        for query in [
            "#repo=rep | count()",
            "#repo=rep | known_field=* | count()",
            "#repo=rep | deliberate_typppo=* | count()",
            "#repo=rep | deliberate_typppo=* | count()",
            "#repo=rep #type=alpha | deliberate_typppo=* | count()",
            "#repo=multi | count()",
            "#repo=multi | ambiguous_field=* | count()",
        ] {
            let (code, result) = dir.run_json(&[
                "check",
                query,
                "--inventory-state",
                state_path.to_str().unwrap(),
                "--json",
            ]);
            assert_eq!(code, 0, "{mode:?} {query}: {result}");
            assert!(
                !diagnostic(&result, "CQL_INVENTORY_PENDING"),
                "{mode:?} {query}: {result}"
            );
        }

        let after_hints = read_state(&state_path);
        assert!(
            after_hints.pending_inventory.is_empty(),
            "{mode:?}: {:?}",
            after_hints.pending_inventory
        );
        // Repo-only hints preserve exact repo-only scope without collapsing onto a single known type.
        assert!(after_hints.unverified_leads.iter().any(|lead| {
            lead.source == scope(Some("rep"), None) && lead.field == "deliberate_typppo"
        }));
        assert!(after_hints.unverified_leads.iter().any(|lead| {
            lead.source == scope(Some("multi"), None) && lead.field == "ambiguous_field"
        }));
        // Reconciliation digest remains stable across query-only hints.
        assert_eq!(after_hints.evidence_digest().unwrap(), digest_before);
        let status = assess(&after_hints, std::slice::from_ref(&pack)).unwrap();
        assert_eq!(status.reconciliation, Progress::Done);
        assert!(!status.settings_attention);
        assert_eq!(summary(&status)["counts"]["pending_inventory"], 0);
        assert!(
            summary(&status)["counts"]["unverified_leads"]
                .as_u64()
                .unwrap()
                >= 3
        );
        assert_eq!(brief(&status, None)["counts"]["pending_inventory"], 0);

        // Repeating the same query cannot rewrite state or grow counts.
        let bytes_before = fs::read(&state_path).unwrap();
        let (code, repeat) = dir.run_json(&[
            "check",
            "#repo=rep | deliberate_typppo=* | count()",
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "{repeat}");
        assert_eq!(fs::read(&state_path).unwrap(), bytes_before);

        // A type that the map does not have is no evidence that the type exists. The check says so
        // and queues nothing.
        let (code, new_type) = dir.run_json(&[
            "check",
            "#repo=rep #type=beta | beta_typo=* | count()",
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 1, "{new_type}");
        assert!(diagnostic(&new_type, "CQL_UNMAPPED_SOURCE"));
        assert!(
            !diagnostic(&new_type, "CQL_INVENTORY_PENDING"),
            "{new_type}"
        );
        let mut with_beta = read_state(&state_path);
        assert!(with_beta.pending_inventory.is_empty());

        // A search that returned rows for it creates new-source work.
        with_beta
            .record_inventory_hints(
                &environment(),
                vec![InventoryHint {
                    source: scope(Some("rep"), Some("beta")),
                    fields: vec![],
                }],
            )
            .unwrap();
        assert_eq!(with_beta.pending_inventory.len(), 1);
        let beta_work = &with_beta.pending_inventory[0];
        assert_eq!(beta_work.source, scope(Some("rep"), Some("beta")));
        assert!(beta_work.new_source);
        assert!(beta_work.fields.is_empty());
        assert_eq!(beta_work.revision, 1);

        // Acknowledge/defer beta, then check another typo on beta -> must not revive or bump revision.
        let beta_rev = WorkRevision {
            id: beta_work.id.clone(),
            revision: 1,
        };
        with_beta
            .acknowledge_inventory_work(&[beta_rev], true)
            .unwrap();
        save_state(&state_path, &with_beta);
        let (code, after_ack) = dir.run_json(&[
            "check",
            "#repo=rep #type=beta | another_typo=* | count()",
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 1, "{after_ack}");
        assert!(diagnostic(&after_ack, "CQL_UNMAPPED_SOURCE"));
        assert!(
            !diagnostic(&after_ack, "CQL_INVENTORY_PENDING"),
            "{after_ack}"
        );
        let still_ack = read_state(&state_path);
        assert_eq!(still_ack.pending_inventory[0].revision, 1);
        assert!(still_ack.pending_inventory[0].deferred);
        assert!(still_ack.pending_inventory[0].fields.is_empty());

        // Confirming beta clears its existence-only work cleanly.
        let mut confirmed = still_ack;
        confirmed
            .confirm(
                environment(),
                TargetScope::SelectedSources,
                "Confirm beta too".into(),
                vec![
                    scope(Some("rep"), Some("alpha")),
                    scope(Some("rep"), Some("beta")),
                    scope(Some("multi"), Some("first")),
                    scope(Some("multi"), Some("second")),
                ],
                T2,
            )
            .unwrap();
        let status = assess(&confirmed, &[pack]).unwrap();
        assert!(status.pending_inventory.is_empty());
        assert!(!status.settings_attention);
    }
}

#[test]
fn field_work_resolves_only_from_qualifying_measurements_and_zero_rows_clear_nothing() {
    let mut state = InventoryState::new(T0).unwrap();
    state.discovery_mode = DiscoveryMode::Quick;
    let baseline = scope(Some("base"), Some("t0"));
    let target = scope(Some("rep"), Some("alpha"));
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Initial".into(),
            vec![baseline],
            T0,
        )
        .unwrap();
    state
        .record_inventory_hints(
            &environment(),
            vec![InventoryHint {
                source: target.clone(),
                fields: vec!["target_field".into()],
            }],
        )
        .unwrap();

    // Confirming retires new_source only; field work remains open.
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Confirm target".into(),
            vec![target.clone()],
            T1,
        )
        .unwrap();
    assert!(!state.pending_inventory[0].new_source);
    assert_eq!(state.pending_inventory[0].fields, ["target_field"]);
    assert!(state.pending_inventory[0].resolution.is_none());

    let target_id = discovery::source_id(&target);
    let baseline_id = state.sources[0].id.clone();
    let make_run = |name: &str, depth: QuickDepth, quiet: bool| -> DiscoveryRun {
        serde_json::from_value(json!({
            "state_path": name,
            "pack_path": format!("{name}.pack"),
            "receipt_path": format!("{name}.receipt"),
            "start": T0,
            "end": T1,
            "source_ids": if quiet { vec![baseline_id.clone(), target_id.clone()] } else { vec![target_id.clone()] },
            "quiet_source_ids": if quiet { vec![target_id.clone()] } else { vec![] },
            "value_fields": [],
            "max_queries": 20,
            "max_seconds": 300,
            "answered": 1,
            "elapsed_seconds": 1.0,
            "status": "complete",
            "mode": "quick",
            "quick_depth": depth
        }))
        .unwrap()
    };

    // 1. Quiet / zero-row discovery run clears nothing.
    state.discovery_runs.push(make_run(
        "quiet-run.json",
        QuickDepth::SourcesAndFields,
        true,
    ));
    let mut status = assess(&state, &[]).unwrap();
    status.sources[1].status = Progress::Done;
    status.sources[1].fields.push(
        serde_json::from_value(json!({
            "field": "target_field",
            "declared": false,
            "observed": false,
            "measured": true,
            "status": "done",
            "values": "pending",
            "values_requested": false,
            "evidence_dates": [],
            "not_reobserved": false
        }))
        .unwrap(),
    );
    state
        .resolve_inventoried_work_with_evidence(
            &status,
            &[InventoryRunEvidence {
                run: "quiet-run.json".into(),
                request_sha256: "a".repeat(64),
                captures: vec![population_capture(&target, &[("target_field", 0)], T2)],
            }],
        )
        .unwrap();
    assert!(state.pending_inventory[0].resolution.is_none());

    // 2. SourcesOnly discovery run clears nothing for field work.
    state.discovery_runs.push(make_run(
        "sources-only-run.json",
        QuickDepth::SourcesOnly,
        false,
    ));
    state
        .resolve_inventoried_work_with_evidence(
            &status,
            &[InventoryRunEvidence {
                run: "sources-only-run.json".into(),
                request_sha256: "b".repeat(64),
                captures: vec![population_capture(&target, &[("target_field", 1)], T2)],
            }],
        )
        .unwrap();
    assert!(state.pending_inventory[0].resolution.is_none());

    // 3. Qualifying post-work SourcesAndFields measurement resolves field work.
    state.discovery_runs.push(make_run(
        "qualifying-run.json",
        QuickDepth::SourcesAndFields,
        false,
    ));
    state
        .resolve_inventoried_work_with_evidence(
            &status,
            &[InventoryRunEvidence {
                run: "qualifying-run.json".into(),
                request_sha256: "c".repeat(64),
                captures: vec![population_capture(&target, &[("target_field", 0)], T2)],
            }],
        )
        .unwrap();
    assert_eq!(
        serde_json::to_value(&state.pending_inventory[0].resolution).unwrap()["kind"],
        "inventoried"
    );
    assert!(!assess(&state, &[]).unwrap().settings_attention);
}

#[test]
fn existing_saved_leads_upgrade_cleanly_across_confirmed_repo_only_and_open_work() {
    let mut state = InventoryState::new(T0).unwrap();
    let s_confirmed_only = scope(Some("r1"), Some("t1"));
    let s_confirmed_with_field = scope(Some("r2"), Some("t2"));
    let s_repo_only = scope(Some("r1"), None);
    let s_real_new_type = scope(Some("r1"), Some("t-new"));
    let s_unconfirmed = scope(Some("r3"), Some("t3"));

    // Scout before confirmation (T1), then confirm (T2) -> SelectedSources covering s1 and s2.
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Legacy 0.1.16 state".into(),
            vec![s_confirmed_only.clone(), s_confirmed_with_field.clone()],
            T2,
        )
        .unwrap();
    state.sources.push(cqlmatic::inventory::InventorySource {
        id: discovery::source_id(&s_unconfirmed),
        selectors: s_unconfirmed.clone(),
        scouted_events: Some(4),
        last_event: None,
        expected: false,
        review: None,
        binding: None,
    });

    // Inject legacy 0.1.16 pending_inventory shapes (all resolution: None, new_source: true).
    state.pending_inventory = serde_json::from_value(json!([
        {
            "id": discovery::source_id(&s_confirmed_only),
            "source": s_confirmed_only,
            "fields": [],
            "source_types": [],
            "new_source": true,
            "revision": 4,
            "notified_revision": 0,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_confirmed_with_field),
            "source": s_confirmed_with_field,
            "fields": ["real_field"],
            "source_types": [],
            "new_source": true,
            "revision": 3,
            "notified_revision": 3,
            "deferred": true,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_repo_only),
            "source": s_repo_only,
            "fields": [],
            "source_types": [],
            "new_source": true,
            "revision": 7,
            "notified_revision": 0,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_real_new_type),
            "source": s_real_new_type,
            "fields": [],
            "source_types": [],
            "new_source": true,
            "revision": 1,
            "notified_revision": 0,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_unconfirmed),
            "source": s_unconfirmed,
            "fields": [],
            "source_types": [],
            "new_source": true,
            "revision": 1,
            "notified_revision": 0,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        }
    ]))
    .unwrap();
    state.validate().unwrap();

    // Read-only assessment retires s_confirmed_only and s_repo_only, projects s_confirmed_with_field
    // with new_source=false while preserving its field, revision and deferral, and keeps
    // s_real_new_type + s_unconfirmed open and notifying.
    let status = assess(&state, &[]).unwrap();
    let open_ids: Vec<&str> = status
        .pending_inventory
        .iter()
        .map(|w| w.id.as_str())
        .collect();
    assert_eq!(open_ids.len(), 3, "{:?}", status.pending_inventory);
    assert!(!open_ids.contains(&discovery::source_id(&s_confirmed_only).as_str()));
    assert!(!open_ids.contains(&discovery::source_id(&s_repo_only).as_str()));
    assert!(open_ids.contains(&discovery::source_id(&s_confirmed_with_field).as_str()));
    assert!(open_ids.contains(&discovery::source_id(&s_real_new_type).as_str()));
    assert!(open_ids.contains(&discovery::source_id(&s_unconfirmed).as_str()));

    let field_work = status
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_confirmed_with_field))
        .unwrap();
    assert!(!field_work.new_source);
    assert_eq!(field_work.fields, ["real_field"]);
    assert_eq!(field_work.revision, 3);
    assert_eq!(field_work.notified_revision, 3);
    assert!(field_work.deferred);

    // Notifications and notification_snapshot agree across state and brief().
    assert_eq!(status.inventory_notification_count, 2);
    let snapshot = state.notification_snapshot().unwrap().unwrap();
    assert_eq!(snapshot.count, 2);
    assert_eq!(
        brief(&status, None)["notification_snapshot"],
        serde_json::to_value(&snapshot).unwrap()
    );

    // Reopening the legacy confirmed entry (revision 4) via substantive refresh evidence
    // increments revision to 5 and clears stale new_source.
    let base_raw = br##"{"result":[{"#repo":"r1","#type":"t1","@sourcetype":"st1","events":2}]}"##;
    import_completed_refresh(&mut state, "sess-1", base_raw, T2);
    let new_st = br##"{"result":[{"#repo":"r1","#type":"t1","@sourcetype":"st2","events":2}]}"##;
    import_completed_refresh(&mut state, "sess-2", new_st, T3);
    let reopened = state
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_confirmed_only))
        .unwrap();
    assert_eq!(reopened.revision, 5);
    assert!(!reopened.new_source);
    assert_eq!(reopened.source_types, ["st2"]);
}

#[test]
fn full_environment_post_confirm_scout_remains_open_until_confirmed_or_inventoried() {
    let mut state = InventoryState::new(T0).unwrap();
    state
        .confirm(
            environment(),
            TargetScope::FullEnvironment,
            "Full target".into(),
            vec![scope(Some("rep"), Some("known"))],
            T0,
        )
        .unwrap();
    let plan = state
        .prepare_scout(environment(), T0.into(), T1.into())
        .unwrap();
    state
        .import_scout(
            plan.arguments,
            br##"{"result":[{"#repo":"rep","#type":"known","events":5},{"#repo":"rep","#type":"fresh","events":2}]}"##,
            T1,
        )
        .unwrap();
    // Newly scouted source after confirm stays open and notifying until confirmed.
    let status = assess(&state, &[]).unwrap();
    assert_eq!(status.pending_inventory.len(), 1);
    assert!(status.pending_inventory[0].new_source);
    assert_eq!(status.inventory_notification_count, 1);

    // Explicit confirm retires its existence question cleanly.
    state
        .confirm(
            environment(),
            TargetScope::FullEnvironment,
            "Full target confirmed".into(),
            vec![],
            T2,
        )
        .unwrap();
    let status = assess(&state, &[]).unwrap();
    assert!(status.pending_inventory.is_empty());
    assert_eq!(status.inventory_notification_count, 0);
    assert!(!status.full_map_complete);
}

#[test]
fn validate_rejects_forged_confirmed_work_resolution() {
    let mut base = InventoryState::new(T0).unwrap();
    let tracked = scope(Some("rep"), Some("alpha"));
    let untracked = scope(Some("other"), Some("beta"));
    base.confirm(
        environment(),
        TargetScope::SelectedSources,
        "Tracked".into(),
        vec![tracked.clone()],
        T0,
    )
    .unwrap();

    for (case, work) in [
        (
            "new_source_still_true",
            json!({
                "id": discovery::source_id(&tracked),
                "source": tracked,
                "fields": [],
                "source_types": [],
                "new_source": true,
                "revision": 1,
                "notified_revision": 1,
                "deferred": false,
                "after_run": 0,
                "existence_confirmed_at": T1
            }),
        ),
        (
            "fields_remaining",
            json!({
                "id": discovery::source_id(&tracked),
                "source": tracked,
                "fields": ["f1"],
                "source_types": [],
                "new_source": false,
                "revision": 1,
                "notified_revision": 1,
                "deferred": false,
                "after_run": 0,
                "existence_confirmed_at": T1
            }),
        ),
        (
            "source_types_remaining",
            json!({
                "id": discovery::source_id(&tracked),
                "source": tracked,
                "fields": [],
                "source_types": ["st1"],
                "new_source": false,
                "revision": 1,
                "notified_revision": 1,
                "deferred": false,
                "after_run": 0,
                "existence_confirmed_at": T1
            }),
        ),
        (
            "untracked_source",
            json!({
                "id": discovery::source_id(&untracked),
                "source": untracked,
                "fields": [],
                "source_types": [],
                "new_source": false,
                "revision": 1,
                "notified_revision": 1,
                "deferred": false,
                "after_run": 0,
                "existence_confirmed_at": T1
            }),
        ),
        (
            "bad_timestamp",
            json!({
                "id": discovery::source_id(&tracked),
                "source": tracked,
                "fields": [],
                "source_types": [],
                "new_source": false,
                "revision": 1,
                "notified_revision": 1,
                "deferred": false,
                "after_run": 0,
                "existence_confirmed_at": "not-a-date"
            }),
        ),
    ] {
        let mut state = base.clone();
        if let Ok(entry) = serde_json::from_value(work) {
            state.pending_inventory = vec![entry];
            assert!(state.validate().is_err(), "{case}");
        }
    }
}

#[test]
fn type_only_multi_repo_ambiguity_and_non_qualifying_pack_records_stay_unresolved() {
    let s_a = scope(Some("repo_a"), Some("shared_type"));
    let s_b = scope(Some("repo_b"), Some("shared_type"));
    let id_a = discovery::source_id(&s_a);
    let id_b = discovery::source_id(&s_b);
    let pack = Pack::new(
        environment(),
        T1.into(),
        PackData {
            sources: vec![
                json!({
                    "id": id_a,
                    "kind": "repo",
                    "name": "repo_a:shared_type",
                    "selectors": {"repo": "repo_a", "type": "shared_type"},
                    "inventory_status": "observed-only",
                    "evidence": {"observed": true},
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": id_b,
                    "kind": "repo",
                    "name": "repo_b:shared_type",
                    "selectors": {"repo": "repo_b", "type": "shared_type"},
                    "inventory_status": "observed-only",
                    "evidence": {"observed": true},
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:view:selectorless",
                    "kind": "view",
                    "name": "selectorless-view",
                    "selectors": {},
                    "inventory_status": "observed-only",
                    "evidence": {"observed": true},
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:source:restricted-a",
                    "kind": "source",
                    "name": "restricted-a",
                    "selectors": {"repo": "repo_a", "type": "restricted_type", "event_family": "EventAlpha"},
                    "inventory_status": "observed-only",
                    "evidence": {"observed": true},
                    "provenance_ids": ["prov:qualified"]
                }),
            ],
            fields: vec![
                json!({
                    "id": "env:field:a:shared",
                    "source_id": id_a,
                    "path": "shared_field",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:field:b:shared",
                    "source_id": id_b,
                    "path": "shared_field",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:field:a:only",
                    "source_id": id_a,
                    "path": "repo_a_only",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:field:a:documented",
                    "source_id": id_a,
                    "path": "documented_only",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "documented",
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:field:a:declared",
                    "source_id": id_a,
                    "path": "declared_only",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "declared",
                    "coverage": {"declared": true},
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:field:a:stale",
                    "source_id": id_a,
                    "path": "stale_field",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "provenance_ids": ["prov:stale"]
                }),
                json!({
                    "id": "env:field:a:not_reobserved",
                    "source_id": id_a,
                    "path": "not_reobserved_field",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "refresh_status": "not-reobserved",
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:field:a:neg",
                    "source_id": id_a,
                    "path": "neg_field",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": false, "rate": 0.0},
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:field:view:only",
                    "source_id": "env:view:selectorless",
                    "path": "view_only_field",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "provenance_ids": ["prov:qualified"]
                }),
                json!({
                    "id": "env:field:restricted:only",
                    "source_id": "env:source:restricted-a",
                    "path": "restricted_only",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "provenance_ids": ["prov:qualified"]
                }),
            ],
            provenance: vec![
                json!({
                    "id": "prov:qualified",
                    "source_type": "ngsiem-api",
                    "canonical_source": "Synthetic qualified measurement",
                    "retrieved_at": T1,
                    "redaction_status": "none",
                    "coverage_status": "complete"
                }),
                json!({
                    "id": "prov:stale",
                    "source_type": "ngsiem-api",
                    "canonical_source": "Synthetic stale measurement",
                    "retrieved_at": T0,
                    "redaction_status": "none",
                    "coverage_status": "stale"
                }),
            ],
            ..PackData::default()
        },
    )
    .unwrap();

    let mut state = InventoryState::new(T0).unwrap();
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Multi-repo type-only target".into(),
            vec![s_a.clone(), s_b],
            T0,
        )
        .unwrap();

    let type_only = scope(None, Some("shared_type"));
    let restricted = scope(Some("repo_a"), Some("restricted_type"));
    assert!(!state.field_hint_is_covered(Some(&pack), &restricted, "restricted_only"));
    assert!(state.is_type_represented(&type_only));
    assert!(state.field_hint_is_covered(Some(&pack), &type_only, "shared_field"));
    assert!(!state.field_hint_is_covered(Some(&pack), &type_only, "repo_a_only"));
    for uncovered in [
        "documented_only",
        "declared_only",
        "stale_field",
        "not_reobserved_field",
        "neg_field",
        "view_only_field",
        "restricted_only",
    ] {
        assert!(
            !state.field_hint_is_covered(Some(&pack), &s_a, uncovered),
            "non-qualifying field {uncovered} must stay unresolved on exact scope"
        );
        assert!(
            !state.field_hint_is_covered(Some(&pack), &type_only, uncovered),
            "non-qualifying field {uncovered} must stay unresolved on type-only scope"
        );
    }
}

#[test]
fn quick_generate_filters_mapped_fields_without_false_notice() {
    let dir = Temp::new();
    let state_path = dir.state_path();
    let pack_path = dir.0.join("workflow/pack.json");
    let pack = pack_for(&[("example", "alpha", &["account"])]);
    private_dir(pack_path.parent().unwrap());
    Writer::acquire(&pack_path).unwrap().commit(&pack).unwrap();

    let mut state = InventoryState::new(T0).unwrap();
    state.discovery_mode = DiscoveryMode::Quick;
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic Quick generate target".into(),
            vec![scope(Some("example"), Some("alpha"))],
            T0,
        )
        .unwrap();
    let reference = PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: pack_path.to_string_lossy().into_owned(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: T1.into(),
        discovery_run: None,
    };
    state.packs.push(reference.clone());
    state.active_pack = Some(reference);
    save_state(&state_path, &state);
    let before = fs::read(&state_path).unwrap();

    // Mapped field generates cleanly with no false CQL_QUICK_LEADS notice and no state rewrite.
    let (code, mapped) = dir.run_json(&[
        "generate",
        "--intent",
        "count events where account equals \"synthetic-value\"",
        "--repo",
        "example",
        "--inventory-state",
        state_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{mapped}");
    assert!(!diagnostic(&mapped, "CQL_QUICK_LEADS"), "{mapped}");
    assert_eq!(fs::read(&state_path).unwrap(), before);

    // Unmapped field still saves the unresolved hint and reports CQL_QUICK_LEADS accurately.
    let (code, unmapped) = dir.run_json(&[
        "generate",
        "--intent",
        "count events where unknown_acct equals \"synthetic-value\"",
        "--repo",
        "example",
        "--inventory-state",
        state_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{unmapped}");
    assert!(diagnostic(&unmapped, "CQL_QUICK_LEADS"), "{unmapped}");
    let saved = read_state(&state_path);
    assert_eq!(saved.unverified_leads.len(), 1);
    assert_eq!(saved.unverified_leads[0].field, "unknown_acct");
    assert!(saved.pending_inventory.is_empty());
}

#[test]
fn discovery_activation_reevaluates_stored_mixed_leads_and_keeps_notices_in_sync() {
    let dir = Temp::new();
    let state_path = dir.state_path();
    let s_repo = scope(Some("synth_repo"), None);
    let s_alpha = scope(Some("synth_repo"), Some("alpha_type"));
    let s_other = scope(Some("other_repo"), Some("other_type"));

    let mut state = InventoryState::new(T0).unwrap();
    state.discovery_mode = DiscoveryMode::Quick;
    state.quick_depth = QuickDepth::SourcesAndFields;
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic discovery activation target".into(),
            vec![s_alpha.clone()],
            T0,
        )
        .unwrap();
    state
        .add_unverified_leads(vec![
            cqlmatic::inventory::UnverifiedFieldLead {
                source: s_repo.clone(),
                field: "known_field".into(),
            },
            cqlmatic::inventory::UnverifiedFieldLead {
                source: s_repo.clone(),
                field: "typo_field".into(),
            },
        ])
        .unwrap();
    state.pending_inventory = serde_json::from_value(json!([
        {
            "id": discovery::source_id(&s_repo),
            "source": s_repo,
            "fields": ["known_field", "typo_field"],
            "source_types": [],
            "new_source": false,
            "revision": 2,
            "notified_revision": 2,
            "deferred": true,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_alpha),
            "source": s_alpha,
            "fields": ["known_field"],
            "source_types": [],
            "new_source": false,
            "revision": 1,
            "notified_revision": 0,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_other),
            "source": s_other,
            "fields": ["other_field"],
            "source_types": [],
            "new_source": true,
            "revision": 4,
            "notified_revision": 1,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        }
    ]))
    .unwrap();
    save_state(&state_path, &state);

    let run_action = |action: Value| -> Value {
        let req = dir.0.join("action.json");
        fs::write(
            &req,
            serde_json::to_vec(&json!({"schema_version": 1, "action": action})).unwrap(),
        )
        .unwrap();
        let (code, reply) = dir.run_json(&[
            "env",
            "inventory",
            "--state",
            state_path.to_str().unwrap(),
            "--request",
            req.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "{reply}");
        reply
    };

    let mut progress = run_action(json!({
        "kind": "prepare-discovery",
        "start": T0,
        "end": T1,
        "max_queries": 30,
        "max_seconds": 300
    }));
    for step in 0..30 {
        let relay = &progress["action"]["relay"];
        if relay["status"] == "complete" {
            break;
        }
        assert_eq!(relay["status"], "needs-probes", "{relay}");
        let probe = &relay["probes"][0];
        let pid = &probe["probe_id"];
        let rows = match probe["kind"].as_str().unwrap() {
            "volume" => json!([{"events": 10}]),
            "volume-dataset" => json!([{"total": 10}]),
            "fieldset" => json!([{"field": "known_field"}]),
            "value-sample" => json!([]),
            "population" | "tag-batch" => {
                let mut row = json!({"total": 10});
                for (idx, field) in probe["fields"].as_array().unwrap().iter().enumerate() {
                    row[format!("c{idx}")] = json!(if field == "known_field" { 10 } else { 0 });
                }
                json!([row])
            }
            other => panic!("unexpected probe kind {other}: {probe}"),
        };
        run_action(json!({"kind":"dispatch-discovery","probe_id":pid}));
        let answer_file = dir.0.join(format!("answer-{step}.json"));
        fs::write(
            &answer_file,
            serde_json::to_vec(&json!({"result":rows})).unwrap(),
        )
        .unwrap();
        progress = run_action(
            json!({"kind":"discovery-step","answers":[{"probe_id":pid,"result_file":answer_file}]}),
        );
    }
    assert_eq!(progress["action"]["relay"]["status"], "complete");

    let after = read_state(&state_path);
    assert!(after.active_pack.is_some());
    assert_eq!(after.unverified_leads.len(), 1);
    assert_eq!(after.unverified_leads[0].field, "typo_field");

    let repo_work = after
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_repo))
        .unwrap();
    assert_eq!(repo_work.fields, vec!["known_field", "typo_field"]);
    assert_eq!(repo_work.revision, 2);
    assert_eq!(repo_work.notified_revision, 2);
    assert!(repo_work.deferred);

    let other_work = after
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_other))
        .unwrap();
    assert_eq!(other_work.revision, 4);
    assert_eq!(other_work.notified_revision, 1);

    let active_pack_bytes = fs::read(&after.active_pack.as_ref().unwrap().path).unwrap();
    let active_pack: Pack = serde_json::from_slice(&active_pack_bytes).unwrap();
    let status = assess(&after, std::slice::from_ref(&active_pack)).unwrap();
    let open = after
        .open_pending_work_with_pack(repo_work, Some(&active_pack))
        .unwrap();
    assert_eq!(open.fields, vec!["typo_field"]);
    assert_eq!(status.inventory_notification_count, 1);
    let snap = after
        .notification_snapshot_with_pack(Some(&active_pack))
        .unwrap()
        .unwrap();
    assert_eq!(snap.count, 1);
    assert_eq!(
        brief(&status, None)["notification_snapshot"],
        serde_json::to_value(&snap).unwrap()
    );

    let mut ack_state = after;
    let acked = ack_state
        .acknowledge_inventory_notice_with_pack(&snap.snapshot_sha256, true, Some(&active_pack))
        .unwrap();
    assert_eq!(acked, snap);
    assert!(
        ack_state
            .notification_snapshot_with_pack(Some(&active_pack))
            .unwrap()
            .is_none()
    );
    assert!(
        ack_state
            .acknowledge_inventory_notice_with_pack(&snap.snapshot_sha256, true, Some(&active_pack))
            .is_err()
    );
}

#[test]
fn a_map_with_more_sources_than_pending_work_holds_names_a_way_on() {
    let dir = Temp::new();
    let types: Vec<_> = (0..1_002).map(|n| format!("type_{n}")).collect();
    let sources: Vec<(&str, &str, &[&str])> = types
        .iter()
        .map(|type_| ("synthetic_repo", type_.as_str(), &["user"][..]))
        .collect();
    let pack = dir.0.join("wide-pack.json");
    fs::write(&pack, serde_json::to_vec(&pack_for(&sources)).unwrap()).unwrap();
    let act = |action: Value| {
        let request = dir.0.join("request.json");
        fs::write(
            &request,
            json!({"schema_version":1,"action":action}).to_string(),
        )
        .unwrap();
        cli_support::command_in(&dir.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(dir.state_path())
            .arg("--request")
            .arg(request)
            .output()
            .unwrap()
    };
    let confirm = |types: &[String]| {
        let expected: Vec<_> = types
            .iter()
            .map(|type_| scope(Some("synthetic_repo"), Some(type_)))
            .collect();
        let output = act(json!({"kind":"confirm-target","environment":environment(),
            "scope":"selected-sources","context":"Synthetic wide map",
            "expected_sources":expected}));
        assert!(output.status.success(), "{output:?}");
    };
    let import = json!({"kind":"import-pack","pack_file":pack});

    confirm(&types[..1]);
    let refused = act(import.clone());
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    let message = String::from_utf8(refused.stderr).unwrap();
    assert!(
        message.contains("confirm-target with every source of this step in expected_sources"),
        "{message}"
    );

    confirm(&types);
    let imported = act(import);
    assert!(imported.status.success(), "{imported:?}");
    confirm(&types[..1]);
    let state = read_state(&dir.state_path());
    assert!(state.active_pack.is_some());
    assert!(state.pending_inventory.is_empty());
    assert_eq!(state.sources.iter().filter(|s| s.expected).count(), 1);
}
