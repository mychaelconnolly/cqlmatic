use cqlmatic::{
    contracts::{Cloud, Diagnostic, EnvironmentId, Scope},
    discovery::{self, DiscoverRequest, PARTIAL_LISTING_BUDGET, PARTIAL_LISTING_METHOD},
    environment::{Pack, PackData},
    mcp::{self, Transport},
    network::SearchBackend,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

fn target_env() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    }
}

fn target_scope() -> Scope {
    Scope {
        repo: Some("synthetic".into()),
        type_: Some("events".into()),
        event: None,
    }
}

fn day(day: u32) -> String {
    format!("2026-01-{day:02}T00:00:00Z")
}

fn day_after_minute(day: u32) -> String {
    format!("2026-01-{day:02}T00:01:00Z")
}

fn write_json(path: &Path, value: &impl serde::Serialize) {
    fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

struct Workspace {
    root: PathBuf,
    next_run: AtomicU64,
}

impl Workspace {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cqlmatic-inv-cum-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self {
            root,
            next_run: AtomicU64::new(0),
        }
    }

    fn state(&self) -> PathBuf {
        self.root.join("inventory").join("state.json")
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
        for key in [
            "HOME",
            "USERPROFILE",
            "LOCALAPPDATA",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
        ] {
            command.env(key, &self.root);
        }
        command
    }

    fn call(&self, action: Value) -> Value {
        let output = self.send(action.clone());
        assert!(output.status.success(), "{action}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn send(&self, action: Value) -> Output {
        let request = self.root.join("request.json");
        write_json(&request, &json!({"schema_version": 1, "action": action}));
        self.command()
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.state())
            .arg("--request")
            .arg(&request)
            .output()
            .unwrap()
    }

    fn confirm_full_selected(&self) {
        self.call(json!({"kind": "set-discovery-mode", "mode": "full"}));
        self.call(json!({
            "kind": "confirm-target",
            "environment": target_env(),
            "scope": "selected-sources",
            "context": "Synthetic cumulative inventory check",
            "expected_sources": [target_scope()],
        }));
    }

    fn finish_relay_full(&self, start_day: u32, end_day: u32, fields: &[&str]) -> Value {
        let prepared = self.call(json!({
            "kind": "prepare-discovery",
            "start": day(start_day),
            "end": day(end_day),
            "max_queries": 40,
            "max_seconds": 600,
        }));
        let index = prepared["action"]["run_index"].clone();
        let mut result = prepared;
        for _ in 0..40 {
            let relay = &result["action"]["relay"];
            if relay["status"] == "complete" {
                assert_eq!(relay["active_pack_updated"], true, "{result}");
                return result;
            }
            assert_eq!(relay["status"], "needs-probes", "{result}");
            let probe = &relay["probes"][0];
            let rows = match probe["kind"].as_str().unwrap() {
                "volume" => json!([{"events": 10}]),
                "volume-dataset" => json!([{"total": 10}]),
                "fieldset" => {
                    Value::Array(fields.iter().map(|field| json!({"field": field})).collect())
                }
                "tag-detect" => json!([{"events": 0}]),
                "tag-batch" => {
                    let mut row = json!({"total": 10});
                    for i in 0..probe["fields"].as_array().unwrap().len() {
                        row[format!("c{i}")] = json!(0);
                    }
                    json!([row])
                }
                "population" => {
                    let mut row = json!({"total": 10});
                    for i in 0..probe["fields"].as_array().unwrap().len() {
                        row[format!("c{i}")] = json!(10);
                    }
                    json!([row])
                }
                "value-facet" => json!([{"user": "synthetic", "events": 10}]),
                "value-sample" => json!([]),
                kind => panic!("Unexpected relay probe kind: {kind}"),
            };
            let answer = self.root.join("relay-answer.json");
            write_json(&answer, &json!({"result": rows}));
            self.call(json!({
                "kind": "dispatch-discovery",
                "run_index": index,
                "probe_id": probe["probe_id"],
            }));
            result = self.call(json!({
                "kind": "discovery-step",
                "run_index": index,
                "answers": [{"probe_id": probe["probe_id"], "result_file": answer}],
            }));
        }
        panic!("Relay discovery did not finish within 40 steps");
    }

    fn run_native(
        &self,
        request: DiscoverRequest,
        fields: &[&str],
        predecessor: Option<&Pack>,
    ) -> NativeArtifacts {
        let id = self.next_run.fetch_add(1, Ordering::Relaxed);
        let dir = self.root.join(format!("native-run-{id}"));
        fs::create_dir(&dir).unwrap();
        let state = dir.join("state.json");
        let pack = dir.join("pack.json");
        let receipt = dir.join("receipt.json");
        if let Some(pred) = predecessor {
            write_json(&pack, pred);
        }
        mcp::init_resumable(request.clone(), &state, &pack, &receipt, Transport::Native).unwrap();
        let mut backend = NativeBackend::for_request(&request, fields);
        let output = mcp::run_native(&state, &mut backend).unwrap();
        assert_eq!(output.status, "complete", "{:?}", output.diagnostics);
        NativeArtifacts { state, pack }
    }

    fn import_native(&self, run: &NativeArtifacts) -> Value {
        self.call(json!({
            "kind": "import-pack",
            "mode": "update",
            "pack_file": run.pack,
            "native_proof_file": run.state,
        }))
    }

    fn import_plain_pack(&self, name: &str, pack: &Pack) -> Value {
        let path = self.root.join(name);
        write_json(&path, pack);
        self.call(json!({
            "kind": "import-pack",
            "mode": "update",
            "pack_file": path,
        }))
    }

    fn check_json(&self, query: &str) -> (i32, Value) {
        let output = self
            .command()
            .args(["check", query, "--json", "--inventory-state"])
            .arg(self.state())
            .output()
            .unwrap();
        let code = output.status.code().unwrap_or(-1);
        let json = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid check JSON ({e}): stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (code, json)
    }

    fn assert_typo_blocked_unmapped(&self) {
        let (code, result) =
            self.check_json("#repo=synthetic #type=events | typo_field=* | count()");
        assert_eq!(
            code, 1,
            "expected CQL_UNMAPPED_FIELD to block typo: {result}"
        );
        assert_eq!(result["outcome"], "needs-fix", "{result}");
        assert!(
            result["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "CQL_UNMAPPED_FIELD" && d["severity"] == "warning"),
            "expected blocking CQL_UNMAPPED_FIELD warning for typo: {result}"
        );
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct NativeArtifacts {
    state: PathBuf,
    pack: PathBuf,
}

struct NativeBackend {
    answers: BTreeMap<String, Vec<Value>>,
    active: BTreeMap<String, Vec<Value>>,
    next_job: usize,
}

impl NativeBackend {
    fn for_request(request: &DiscoverRequest, fields: &[&str]) -> Self {
        let mut answers = BTreeMap::new();
        loop {
            let probes = discovery::frontier(request, &answers).unwrap();
            if probes.is_empty() {
                break;
            }
            for probe in probes {
                let rows = match probe.kind.as_str() {
                    "census" => vec![json!({
                        "#repo": "synthetic",
                        "#type": "events",
                        "events": 25
                    })],
                    "volume" => vec![json!({"events": 25})],
                    "volume-dataset" => vec![json!({"total": 25})],
                    "fieldset" => fields.iter().map(|field| json!({"field": field})).collect(),
                    "tag-batch" => {
                        let mut row = json!({"total": 25});
                        for i in 0..probe.fields.len() {
                            row[format!("c{i}")] = json!(0);
                        }
                        vec![row]
                    }
                    "population" => {
                        let mut row = json!({"total": 25});
                        for i in 0..probe.fields.len() {
                            row[format!("c{i}")] = json!(25);
                        }
                        vec![row]
                    }
                    "value-sample" => vec![],
                    kind => panic!("Unexpected native probe kind: {kind}"),
                };
                answers.insert(discovery::probe_id(request.repository(), &probe), rows);
            }
        }
        Self {
            answers,
            active: BTreeMap::new(),
            next_job: 0,
        }
    }
}

impl SearchBackend for NativeBackend {
    fn start(
        &mut self,
        repository: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        let probe_id = discovery::probe_id_for(repository, query, start, end);
        let rows = self
            .answers
            .get(&probe_id)
            .unwrap_or_else(|| panic!("Missing answer for native probe {probe_id}: {query}"))
            .clone();
        self.next_job += 1;
        let job = format!("synthetic-native-job-{}", self.next_job);
        self.active.insert(job.clone(), rows);
        Ok(job)
    }

    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        let rows = self.active.get(job).cloned().unwrap_or_default();
        Ok(json!({
            "done": true,
            "cancelled": false,
            "metaData": {},
            "events": rows,
        }))
    }

    fn stop(&mut self, _: &str, job: &str, _: Instant) -> Result<(), Diagnostic> {
        self.active.remove(job);
        Ok(())
    }
}

fn native_full_request(
    start_day: u32,
    end_day: u32,
    max_population_fields_per_source: Option<usize>,
) -> DiscoverRequest {
    let mut body = json!({
        "schema_version": 1,
        "environment": target_env(),
        "start": day(start_day),
        "end": day(end_day),
        "sources": [target_scope()],
        "depth": "full",
        "max_queries": 40,
        "max_seconds": 600,
    });
    if let Some(limit) = max_population_fields_per_source {
        body["max_population_fields_per_source"] = json!(limit);
    }
    serde_json::from_value(body).unwrap()
}

fn native_sources_only_census_request(start_day: u32, end_day: u32) -> DiscoverRequest {
    serde_json::from_value(json!({
        "schema_version": 1,
        "environment": target_env(),
        "start": day(start_day),
        "end": day(end_day),
        "census": true,
        "depth": "sources-only",
        "max_queries": 10,
        "max_seconds": 600,
    }))
    .unwrap()
}

fn native_partial_full_request(
    start_day: u32,
    end_day: u32,
    max_population_fields_per_source: Option<usize>,
) -> DiscoverRequest {
    let mut request = native_full_request(start_day, end_day, max_population_fields_per_source);
    request.partial_listing = true;
    request
}

fn partial_sentinel_fields(tail: &str) -> Vec<&str> {
    let mut fields = vec!["user"; 4000];
    fields.push(tail);
    fields
}

fn newer_partial_pack(start_day: u32, end_day: u32) -> Pack {
    let sid = discovery::source_id(&target_scope());
    let win = format!("{}/{}", day(start_day), day(end_day));
    let at = day_after_minute(end_day);
    Pack::new(
        target_env(),
        at.clone(),
        PackData {
            sources: vec![json!({
                "id": sid,
                "kind": "repo",
                "name": "events",
                "inventory_status": "observed-only",
                "selectors": {"repo": "synthetic", "type": "events"},
                "evidence": {
                    "observed": true,
                    "observation_window": win,
                    "measured_fields": ["user"],
                },
                "provenance_ids": ["prov:vol:partial", "prov:fs:partial"],
            })],
            fields: vec![json!({
                "id": format!("env:field:{sid}:user"),
                "source_id": sid,
                "path": "user",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "observation_window": win,
                "coverage": {
                    "observed": true,
                    "rate": 1.0,
                },
                "provenance_ids": ["prov:pop:partial"],
            })],
            values: vec![],
            provenance: vec![
                json!({
                    "id": "prov:vol:partial",
                    "source_type": "mcp-observation",
                    "canonical_source": "synthetic-partial-pack",
                    "retrieved_at": at,
                    "observation_window": win,
                    "redaction_status": "none",
                    "coverage_status": "observed-only",
                }),
                json!({
                    "id": "prov:pop:partial",
                    "source_type": "mcp-observation",
                    "canonical_source": "synthetic-partial-pack",
                    "retrieved_at": at,
                    "observation_window": win,
                    "redaction_status": "none",
                    "coverage_status": "observed-only",
                }),
                json!({
                    "id": "prov:fs:partial",
                    "source_type": "mcp-observation",
                    "canonical_source": "synthetic-partial-pack",
                    "retrieved_at": at,
                    "observation_window": win,
                    "redaction_status": "none",
                    "coverage_status": "partial",
                    "sampling": {
                        "method": PARTIAL_LISTING_METHOD,
                        "budget": PARTIAL_LISTING_BUDGET,
                    },
                }),
            ],
            annotations: vec![],
        },
    )
    .unwrap()
}

fn unproven_pack_with_measured_field(start_day: u32, end_day: u32, field_name: &str) -> Pack {
    let sid = discovery::source_id(&target_scope());
    let win = format!("{}/{}", day(start_day), day(end_day));
    let at = day_after_minute(end_day);
    Pack::new(
        target_env(),
        at.clone(),
        PackData {
            sources: vec![json!({
                "id": sid,
                "kind": "repo",
                "name": "events",
                "inventory_status": "observed-only",
                "selectors": {"repo": "synthetic", "type": "events"},
                "evidence": {
                    "observed": true,
                    "observation_window": win,
                    "measured_fields": [field_name],
                },
                "provenance_ids": ["prov:unproven:vol"],
            })],
            fields: vec![json!({
                "id": format!("env:field:{sid}:{field_name}"),
                "source_id": sid,
                "path": field_name,
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "observation_window": win,
                "coverage": {
                    "observed": true,
                    "rate": 0.5,
                },
                "provenance_ids": ["prov:unproven:pop"],
            })],
            values: vec![],
            provenance: vec![
                json!({
                    "id": "prov:unproven:vol",
                    "source_type": "mcp-observation",
                    "canonical_source": "synthetic-unproven-predecessor",
                    "retrieved_at": at,
                    "observation_window": win,
                    "redaction_status": "none",
                    "coverage_status": "observed-only",
                }),
                json!({
                    "id": "prov:unproven:pop",
                    "source_type": "mcp-observation",
                    "canonical_source": "synthetic-unproven-predecessor",
                    "retrieved_at": at,
                    "observation_window": win,
                    "redaction_status": "none",
                    "coverage_status": "observed-only",
                }),
            ],
            annotations: vec![],
        },
    )
    .unwrap()
}

#[test]
fn batch_rejects_missing_retained_native_measurement_proof_atomically() {
    assert_batch_rejects_invalid_native_measurement_proof(true);
}

#[test]
fn batch_rejects_truncated_retained_native_measurement_proof_atomically() {
    assert_batch_rejects_invalid_native_measurement_proof(false);
}

fn assert_batch_rejects_invalid_native_measurement_proof(missing: bool) {
    let ws = Workspace::new("batch-native-proof");
    ws.confirm_full_selected();
    let run = ws.run_native(native_full_request(1, 2, None), &["user"], None);
    let imported = ws.import_native(&run);
    let review = |purpose: &str| {
        json!({"kind":"review-source",
        "source_id":imported["status"]["sources"][0]["source_id"],
        "purpose":purpose,"data_model":"Synthetic records",
        "reviewed_at":day(3),"evidence":"Synthetic review"})
    };
    let reconcile = json!({"kind":"reconcile","reviewed_at":day(3)});
    let control = ws.call(json!({"kind":"batch","actions":[review("Control"),reconcile]}));
    assert_eq!(control["action"]["commit"], "committed");
    assert_eq!(control["status"]["sources"][0]["measurements"], "done");
    let before = fs::read(ws.state()).unwrap();
    let saved: Value = serde_json::from_slice(&before).unwrap();
    let proof = saved["native_runs"][0]["path"].as_str().unwrap();
    if missing {
        fs::remove_file(proof).unwrap();
    } else {
        fs::write(proof, b"{").unwrap();
    }
    let single = ws.send(review("Updated"));
    let status = ws
        .command()
        .args(["status", "--json", "--state"])
        .arg(ws.state())
        .output()
        .unwrap();
    assert_eq!(single.status.code(), Some(2), "{single:?}");
    assert_eq!(status.status.code(), Some(2), "{status:?}");
    let diagnostic: Value = serde_json::from_slice(&single.stderr).unwrap();
    let status_diagnostic: Value = serde_json::from_slice(&status.stderr).unwrap();
    assert_eq!(diagnostic, status_diagnostic);
    let output = ws.send(json!({"kind":"batch","actions":[review("Updated"),reconcile]}));
    assert_eq!(
        output.status.code(),
        Some(2),
        "batch must reject invalid retained proof"
    );
    assert!(output.stdout.is_empty(), "{output:?}");
    let batch_diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(batch_diagnostic, diagnostic);
    assert_eq!(fs::read(ws.state()).unwrap(), before);
}

#[test]
fn native_full_then_native_sources_only_census_retains_complete_listing_and_done_including_quick_sources_and_fields()
 {
    let ws = Workspace::new("native-full-then-census");
    ws.confirm_full_selected();

    let full_run = ws.run_native(native_full_request(1, 2, None), &["user"], None);
    let after_full = ws.import_native(&full_run);
    assert_eq!(after_full["action"]["native_proof_added"], true);
    let source = &after_full["status"]["sources"][0];
    assert_eq!(source["field_coverage"]["listing"], "complete", "{source}");
    assert_eq!(source["measurements"], "done", "{source}");

    let census_run = ws.run_native(native_sources_only_census_request(2, 3), &[], None);
    let after_census = ws.import_native(&census_run);
    assert_eq!(
        after_census["action"]["native_proof_added"], true,
        "{after_census}"
    );
    let source = &after_census["status"]["sources"][0];
    assert_eq!(
        source["field_coverage"]["listing"], "complete",
        "later native sources-only census must retain complete listing: {source}"
    );
    assert_eq!(
        source["field_coverage"]["counts"]["unmeasured"], 0,
        "{source}"
    );
    assert_eq!(
        source["measurements"], "done",
        "later native sources-only census must retain Full measurements done: {source}"
    );

    let quick = ws.call(json!({
        "kind": "set-discovery-mode",
        "mode": "quick",
        "quick_depth": "sources-and-fields",
    }));
    let quick_source = &quick["status"]["sources"][0];
    assert_eq!(
        quick_source["field_coverage"]["listing"], "complete",
        "Quick SourcesAndFields must retain complete listing: {quick_source}"
    );
    assert_eq!(
        quick_source["measurements"], "done",
        "Quick SourcesAndFields must retain measurements done: {quick_source}"
    );
    assert_eq!(
        quick_source["status"], "done",
        "Quick SourcesAndFields must retain source status done: {quick_source}"
    );
}

#[test]
fn completed_relay_then_native_sources_only_import_preserves_full_proof() {
    let ws = Workspace::new("relay-then-native-census");
    ws.confirm_full_selected();

    let after_relay = ws.finish_relay_full(1, 2, &["user"]);
    let source = &after_relay["status"]["sources"][0];
    assert_eq!(source["field_coverage"]["listing"], "complete", "{source}");
    assert_eq!(source["measurements"], "done", "{source}");

    let census_run = ws.run_native(native_sources_only_census_request(2, 3), &[], None);
    let after_census = ws.import_native(&census_run);
    assert_eq!(
        after_census["action"]["native_proof_added"], true,
        "{after_census}"
    );
    let source = &after_census["status"]["sources"][0];
    assert_eq!(
        source["field_coverage"]["listing"], "complete",
        "later native sources-only import after completed relay must preserve complete listing: {source}"
    );
    assert_eq!(
        source["field_coverage"]["counts"]["unmeasured"], 0,
        "{source}"
    );
    assert_eq!(
        source["measurements"], "done",
        "later native sources-only import after completed relay must preserve Full measurements done: {source}"
    );
    let with_proof = read_json(&ws.state());
    let mut historical = with_proof.clone();
    historical["discovery_runs"][0]
        .as_object_mut()
        .unwrap()
        .remove("measured_fields");
    write_json(&ws.state(), &historical);
    let legacy = ws.call(json!({"kind": "reconcile", "reviewed_at": day(4)}));
    assert_eq!(legacy["status"]["sources"][0]["measurements"], "done");
    let digest = || {
        serde_json::from_value::<cqlmatic::inventory::InventoryState>(read_json(&ws.state()))
            .unwrap()
            .evidence_digest()
            .unwrap()
    };
    let before_prune = digest();
    ws.call(json!({"kind":"prune","dry_run":false}));
    assert_eq!(digest(), before_prune);
    assert_eq!(
        read_json(&ws.state())["discovery_runs"][0]["measured_fields"],
        with_proof["discovery_runs"][0]["measured_fields"]
    );
    assert!(read_json(&ws.state())["discovery_runs"][0]["pruned_at"].is_string());
    let pruned = ws.call(json!({"kind": "reconcile", "reviewed_at": day(4)}));
    assert_eq!(pruned["status"]["sources"][0]["measurements"], "done");
}

#[test]
fn newer_partial_pack_cannot_leave_full_done_after_native_or_relay() {
    // Sub-case A: prior native Full done, then newer partial pack (all known fields measured).
    let ws_native = Workspace::new("partial-after-native");
    ws_native.confirm_full_selected();
    let full_run = ws_native.run_native(native_full_request(1, 2, None), &["user"], None);
    let after_full = ws_native.import_native(&full_run);
    assert_eq!(after_full["status"]["sources"][0]["measurements"], "done");
    assert_eq!(
        after_full["status"]["sources"][0]["field_coverage"]["listing"],
        "complete"
    );

    let after_partial = ws_native.import_plain_pack("partial.json", &newer_partial_pack(3, 4));
    assert_eq!(
        after_partial["action"]["not_applied"],
        json!([]),
        "partial pack should apply cleanly: {after_partial}"
    );
    let source = &after_partial["status"]["sources"][0];
    assert_eq!(
        source["field_coverage"]["listing"], "partial",
        "{after_partial}"
    );
    assert_eq!(
        source["field_coverage"]["counts"]["unmeasured"], 0,
        "{source}"
    );
    assert_ne!(
        source["measurements"], "done",
        "newer partial pack after native Full must not leave Full measurements done: {source}"
    );

    // Sub-case B: prior completed Full relay, then newer partial pack.
    let ws_relay = Workspace::new("partial-after-relay");
    ws_relay.confirm_full_selected();
    let after_relay = ws_relay.finish_relay_full(1, 2, &["user"]);
    assert_eq!(after_relay["status"]["sources"][0]["measurements"], "done");
    assert_eq!(
        after_relay["status"]["sources"][0]["field_coverage"]["listing"],
        "complete"
    );

    let after_partial = ws_relay.import_plain_pack("partial.json", &newer_partial_pack(3, 4));
    assert_eq!(
        after_partial["action"]["not_applied"],
        json!([]),
        "partial pack should apply cleanly: {after_partial}"
    );
    let source = &after_partial["status"]["sources"][0];
    assert_eq!(
        source["field_coverage"]["listing"], "partial",
        "{after_partial}"
    );
    assert_eq!(
        source["field_coverage"]["counts"]["unmeasured"], 0,
        "{source}"
    );
    assert_ne!(
        source["measurements"], "done",
        "newer partial pack after completed relay must not leave Full measurements done: {source}"
    );
}

#[test]
fn sources_only_census_after_newer_partial_pack_must_not_restore_full_done() {
    let ws = Workspace::new("partial-then-census");
    ws.confirm_full_selected();
    let full_run = ws.run_native(native_full_request(1, 2, None), &["user"], None);
    let after_full = ws.import_native(&full_run);
    assert_eq!(after_full["status"]["sources"][0]["measurements"], "done");
    assert_eq!(
        after_full["status"]["sources"][0]["field_coverage"]["listing"],
        "complete"
    );

    let after_partial = ws.import_plain_pack("partial.json", &newer_partial_pack(3, 4));
    assert_eq!(after_partial["action"]["not_applied"], json!([]));
    assert_eq!(
        after_partial["status"]["sources"][0]["field_coverage"]["listing"],
        "partial"
    );
    assert_ne!(
        after_partial["status"]["sources"][0]["measurements"],
        "done"
    );

    let census_run = ws.run_native(native_sources_only_census_request(4, 5), &[], None);
    let after_census = ws.import_native(&census_run);
    assert_eq!(
        after_census["action"]["native_proof_added"], true,
        "{after_census}"
    );
    let source = &after_census["status"]["sources"][0];
    assert_eq!(
        source["field_coverage"]["listing"], "partial",
        "later sources-only census after newer partial pack must not resurrect complete listing: {source}"
    );
    assert_ne!(
        source["measurements"], "done",
        "later sources-only census after newer partial pack must not restore Full done: {source}"
    );
}

#[test]
fn capped_cumulative_native_import_after_completed_relay_does_not_grant_full_done_for_unproven_fields()
 {
    let ws = Workspace::new("capped-native-unproven-field");
    ws.confirm_full_selected();

    // 1. Prior completed Full relay measures only "user".
    let after_relay = ws.finish_relay_full(1, 2, &["user"]);
    let source = &after_relay["status"]["sources"][0];
    assert_eq!(source["field_coverage"]["listing"], "complete", "{source}");
    assert_eq!(source["measurements"], "done", "{source}");

    // 2. Capped native Full run starts from an unproven predecessor pack that carries a newly
    //    added measured field "z_unproven". The native run lists both ["user", "z_unproven"]
    //    completely but its population cap (1) measures only "user", while its cumulative output
    //    pack inherits "z_unproven" as measured from the unproven predecessor.
    let unproven = unproven_pack_with_measured_field(2, 3, "z_unproven");
    let capped_run = ws.run_native(
        native_full_request(3, 4, Some(1)),
        &["user", "z_unproven"],
        Some(&unproven),
    );
    let after_capped = ws.import_native(&capped_run);
    assert_eq!(
        after_capped["action"]["native_proof_added"], true,
        "{after_capped}"
    );

    // Confirm the state actually has the intended shape: complete listing, both fields measured in
    // the active pack, and only "user" proven by the adopted native run.
    let saved = read_json(&ws.state());
    let sid = discovery::source_id(&target_scope());
    let native_fields = saved["native_runs"][0]["sources"][&sid]["fields"]
        .as_array()
        .unwrap();
    assert!(
        native_fields.iter().any(|f| f == "user")
            && !native_fields.iter().any(|f| f == "z_unproven"),
        "expected capped native proof to cover only user, got {native_fields:?}"
    );

    let source = &after_capped["status"]["sources"][0];
    assert_eq!(source["field_coverage"]["listing"], "complete", "{source}");
    assert_eq!(
        source["field_coverage"]["counts"]["unmeasured"], 0,
        "{source}"
    );
    let unproven_field = source["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["field"] == "z_unproven")
        .unwrap_or_else(|| panic!("expected z_unproven field in status: {source}"));
    assert_eq!(unproven_field["measured"], true, "{unproven_field}");
    assert_eq!(
        unproven_field["needs_measurement_proof"], true,
        "{unproven_field}"
    );
    assert_ne!(
        source["measurements"], "done",
        "capped cumulative native import after completed relay must not grant Full completion for unproven inherited fields: {source}"
    );

    let residual = ws.call(json!({
        "kind": "prepare-native-residual", "source_id": sid, "start": day(4), "end": day(5),
        "max_fields": 20, "max_queries": 40, "max_seconds": 600
    }));
    let request: DiscoverRequest =
        serde_json::from_value(residual["action"]["request"].clone()).unwrap();
    assert_eq!(request.population_fields[0].fields, ["z_unproven"]);
    let follow_up = ws.run_native(request, &[], None);
    let status = ws.import_native(&follow_up);
    assert_eq!(status["status"]["sources"][0]["measurements"], "done");
}

#[test]
fn sources_only_native_census_then_complete_native_listing_gives_complete_and_blocks_typo() {
    let ws = Workspace::new("census-then-native-complete-check");
    ws.confirm_full_selected();

    let census_run = ws.run_native(native_sources_only_census_request(1, 2), &[], None);
    let after_census = ws.import_native(&census_run);
    assert_eq!(after_census["action"]["native_proof_added"], true);
    assert_eq!(
        after_census["status"]["sources"][0]["field_coverage"]["listing"],
        "unknown"
    );

    let full_run = ws.run_native(native_full_request(2, 3, None), &["user"], None);
    let after_full = ws.import_native(&full_run);
    assert_eq!(after_full["action"]["native_proof_added"], true);
    let source = &after_full["status"]["sources"][0];
    assert_eq!(source["field_coverage"]["listing"], "complete", "{source}");
    assert_eq!(source["measurements"], "done", "{source}");

    ws.assert_typo_blocked_unmapped();
}

#[test]
fn partial_native_then_newer_complete_relay_or_native_then_census_stays_complete() {
    for (label, use_relay) in [
        ("partial-native-then-relay-then-census", true),
        ("partial-native-then-native-then-census", false),
    ] {
        let ws = Workspace::new(label);
        ws.confirm_full_selected();

        let partial_fields = partial_sentinel_fields("user");
        let partial_run = ws.run_native(
            native_partial_full_request(1, 2, None),
            &partial_fields,
            None,
        );
        let after_partial = ws.import_native(&partial_run);
        assert_eq!(
            after_partial["status"]["sources"][0]["field_coverage"]["listing"], "partial",
            "{label}: {after_partial}"
        );

        let after_complete = if use_relay {
            ws.finish_relay_full(2, 3, &["user"])
        } else {
            let full_run = ws.run_native(native_full_request(2, 3, None), &["user"], None);
            ws.import_native(&full_run)
        };
        assert_eq!(
            after_complete["status"]["sources"][0]["field_coverage"]["listing"], "complete",
            "{label}: {after_complete}"
        );
        assert_eq!(
            after_complete["status"]["sources"][0]["measurements"], "done",
            "{label}: {after_complete}"
        );

        let census_run = ws.run_native(native_sources_only_census_request(3, 4), &[], None);
        let after_census = ws.import_native(&census_run);
        let source = &after_census["status"]["sources"][0];
        assert_eq!(
            source["field_coverage"]["listing"], "complete",
            "{label}: later sources-only census must stay complete: {source}"
        );
        assert_eq!(
            source["measurements"], "done",
            "{label}: later sources-only census must keep measurements done: {source}"
        );
        ws.assert_typo_blocked_unmapped();
    }
}

#[test]
fn stale_carried_documented_partial_field_cannot_downgrade_later_complete_listing_on_census() {
    for (label, use_relay) in [
        ("stale-doc-partial-then-native-census", false),
        ("stale-doc-partial-then-relay-census", true),
    ] {
        let ws = Workspace::new(label);
        ws.confirm_full_selected();

        // Cap at 1 measured field so "user" is measured and "z_stale_partial" stays documented
        // under the partial fieldset provenance.
        let partial_fields = partial_sentinel_fields("z_stale_partial");
        let partial_run = ws.run_native(
            native_partial_full_request(1, 2, Some(1)),
            &partial_fields,
            None,
        );
        let after_partial = ws.import_native(&partial_run);
        assert_eq!(
            after_partial["status"]["sources"][0]["field_coverage"]["listing"], "partial",
            "{label}: {after_partial}"
        );

        let after_complete = if use_relay {
            ws.finish_relay_full(1, 2, &["user"])
        } else {
            let full_run = ws.run_native(native_full_request(2, 3, None), &["user"], None);
            ws.import_native(&full_run)
        };
        assert_eq!(
            after_complete["status"]["sources"][0]["field_coverage"]["listing"], "complete",
            "{label}: newer complete listing must supersede partial: {after_complete}"
        );

        let census_run = ws.run_native(native_sources_only_census_request(3, 4), &[], None);
        let after_census = ws.import_native(&census_run);
        let source = &after_census["status"]["sources"][0];
        let stale = source["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["field"] == "z_stale_partial")
            .unwrap_or_else(|| {
                panic!("{label}: expected carried documented z_stale_partial in status: {source}")
            });
        assert_eq!(stale["listed_only"], true, "{label}: {stale}");
        assert_eq!(stale["measured"], false, "{label}: {stale}");
        assert_eq!(
            source["field_coverage"]["listing"], "complete",
            "{label}: stale carried documented partial field must not downgrade later complete listing on census: {source}"
        );
        ws.assert_typo_blocked_unmapped();
    }
}

#[test]
fn completed_relay_then_plain_pack_adding_unproven_field_stays_pending_needs_measurement_proof() {
    let ws = Workspace::new("relay-full-then-plain-unproven-field");
    ws.confirm_full_selected();

    let after_relay = ws.finish_relay_full(1, 2, &["user"]);
    let source = &after_relay["status"]["sources"][0];
    assert_eq!(source["field_coverage"]["listing"], "complete", "{source}");
    assert_eq!(source["measurements"], "done", "{source}");

    let after_plain = ws.import_plain_pack(
        "unproven-later.json",
        &unproven_pack_with_measured_field(1, 2, "z_unproven"),
    );
    assert_eq!(after_plain["action"]["counts"]["fields_added"], 1);
    assert_eq!(
        after_plain["action"]["not_applied"][0]["reason"],
        "older-observation"
    );
    let source = &after_plain["status"]["sources"][0];
    let unproven_field = source["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["field"] == "z_unproven")
        .unwrap_or_else(|| panic!("expected z_unproven field in status: {source}"));
    assert_eq!(unproven_field["measured"], true, "{unproven_field}");
    assert_eq!(
        unproven_field["needs_measurement_proof"], true,
        "plain pack field after relay Full must require measurement proof: {unproven_field}"
    );
    assert_eq!(
        source["measurements"], "pending",
        "plain pack adding unproven measured field after relay Full must stay pending: {source}"
    );
}
