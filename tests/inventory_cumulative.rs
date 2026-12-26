#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Cloud, Diagnostic, EnvironmentId, Scope},
    discovery::{self, DiscoverRequest, PARTIAL_LISTING_BUDGET, PARTIAL_LISTING_METHOD},
    environment::{Pack, PackData},
    inventory,
    mcp::{self, Transport},
    network::SearchBackend,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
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

#[cfg(unix)]
#[test]
fn inventory_discovery_resubmits_the_answer_after_a_checkpoint_write_failure() {
    use std::os::unix::fs::PermissionsExt;

    let workspace = Workspace::new("relay-save");
    workspace.confirm_full_selected();
    let prepared = workspace.call(json!({
        "kind":"prepare-discovery", "start":day(1), "end":day(2),
        "max_queries":40, "max_seconds":600,
    }));
    let id = &prepared["action"]["relay"]["probes"][0]["probe_id"];
    let index = &prepared["action"]["run_index"];
    workspace.call(json!({"kind":"dispatch-discovery", "run_index":index, "probe_id":id}));
    let state = workspace.state();
    let saved = read_json(&state);
    let checkpoint = Path::new(saved["discovery_runs"][0]["state_path"].as_str().unwrap());
    let directory = checkpoint.parent().unwrap();
    let answer = workspace.root.join("saved-answer.json");
    write_json(&answer, &json!({"result":[{"total":10}]}));
    let submit = json!({"kind":"discovery-step", "run_index":index,
        "answers":[{"probe_id":id, "result_file":answer}]});
    let before = fs::read(checkpoint).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(directory.join("probe.tmp"), []).is_ok() {
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("skipped: this account can write a directory without write permission");
        return;
    }
    let blocked = workspace.send(submit.clone());
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(blocked.status.success(), "{blocked:?}");
    let reply: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(reply["action"]["diagnostics"][0]["code"], "LOCAL_IO");
    assert_eq!(fs::read(checkpoint).unwrap(), before);
    assert_eq!(
        read_json(&state)["discovery_runs"][0]["status"],
        "needs-probes"
    );
    let retried = workspace.call(submit);
    assert_eq!(retried["action"]["relay"]["answered"], 1);
    assert_eq!(retried["action"]["relay"]["cost"]["searches"]["used"], 1);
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
        cli_support::command_in(&self.root)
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
        self.finish_relay(start_day, end_day, fields, Value::Null)
    }

    /// `sources` holds the IDs of the selected sources, or null for all of them. Only the
    /// repository after an `@` lists that field.
    fn finish_relay(&self, start_day: u32, end_day: u32, fields: &[&str], sources: Value) -> Value {
        let mut request = json!({
            "kind": "prepare-discovery",
            "start": day(start_day),
            "end": day(end_day),
            "max_queries": 40,
            "max_seconds": 600,
        });
        if !sources.is_null() {
            request["source_ids"] = sources;
        }
        let prepared = self.call(request);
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
                    let search = probe["mcp"].to_string();
                    let listed = |field: &&str| match field.split_once('@') {
                        Some((name, repo)) => search.contains(repo).then(|| json!({"field": name})),
                        None => Some(json!({"field": field})),
                    };
                    Value::Array(fields.iter().filter_map(listed).collect())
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
        self.run_native_with_presence(request, fields, predecessor, true)
    }

    fn run_native_with_presence(
        &self,
        request: DiscoverRequest,
        fields: &[&str],
        predecessor: Option<&Pack>,
        present: bool,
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
        if !present {
            for row in backend.answers.values_mut().flatten() {
                if let Some(object) = row.as_object_mut() {
                    for (key, value) in object {
                        if key.starts_with('c') && key[1..].bytes().all(|c| c.is_ascii_digit()) {
                            *value = json!(0);
                        }
                    }
                }
            }
        }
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

/// A listing of exactly 10,000 rows, which counts as cut off.
fn cut_off_listing(tail: &str) -> Vec<&str> {
    let mut fields = vec!["user"; 9_999];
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

fn residual_fixture(undated_positive: bool) -> Pack {
    let old = unproven_pack_with_measured_field(3, 4, "a_items");
    let mut data = old.data.clone();
    if undated_positive {
        data.fields[0]
            .as_object_mut()
            .unwrap()
            .remove("observation_window");
    }
    data.fields.push(json!({
        "id":"env:field:later","source_id":data.sources[0]["id"],"path":"z_request",
        "is_tag":false,"data_type":"unknown","evidence_kind":"documented",
        "provenance_ids":["prov:unproven:pop"]
    }));
    Pack::new(target_env(), old.created_at, data).unwrap()
}

fn residual_request(retry: bool) -> Value {
    json!({"kind":"prepare-native-residual","source_id":discovery::source_id(&target_scope()),
        "start":day(2),"end":day(4),"max_fields":1,"max_queries":40,"max_seconds":600,"retry":retry})
}

#[test]
fn residual_predictable_conflict_allows_later_fields_and_reports_all_blocked() {
    let ws = Workspace::new("residual-order");
    ws.confirm_full_selected();
    ws.import_plain_pack("initial.json", &residual_fixture(false));
    let census = ws.run_native(native_sources_only_census_request(4, 5), &[], None);
    ws.import_native(&census);
    let before = fs::read(ws.state()).unwrap();
    let prepared = ws.call(residual_request(false));
    assert_eq!(
        prepared["action"]["request"]["population_fields"][0]["fields"],
        json!(["z_request"])
    );
    assert_eq!(
        prepared["action"]["residual"]["reason_counts"]["older-field-window"],
        1
    );
    assert_eq!(fs::read(ws.state()).unwrap(), before);
    let followup = ws.run_native(
        serde_json::from_value(prepared["action"]["request"].clone()).unwrap(),
        &[],
        None,
    );
    let imported = ws.import_native(&followup);
    assert!(
        imported["action"]["native_adoption"]["credited_fields"]
            .as_u64()
            .unwrap()
            >= 1
    );
    let blocked = ws.call(residual_request(false));
    assert!(blocked["action"]["request"].is_null(), "{blocked}");
    assert_eq!(blocked["action"]["residual"]["pending"], true);
    assert_eq!(blocked["action"]["authorization_required"], false);
    let deliberate = ws.call(residual_request(true));
    assert_eq!(
        deliberate["action"]["request"]["population_fields"][0]["fields"],
        json!(["a_items"])
    );
    let mut newer = residual_request(false);
    newer["end"] = json!(day(5));
    assert_eq!(
        ws.call(newer)["action"]["request"]["population_fields"][0]["fields"],
        json!(["a_items"])
    );
}

#[test]
fn residual_result_dependent_conflict_survives_reload_and_matching_positive_clears_it() {
    let ws = Workspace::new("residual-contradiction");
    ws.confirm_full_selected();
    ws.import_plain_pack("initial.json", &residual_fixture(true));
    let census = ws.run_native(native_sources_only_census_request(4, 5), &[], None);
    ws.import_native(&census);
    let first = ws.call(residual_request(false));
    assert_eq!(
        first["action"]["request"]["population_fields"][0]["fields"],
        json!(["a_items"])
    );
    let request: DiscoverRequest =
        serde_json::from_value(first["action"]["request"].clone()).unwrap();
    let zero = ws.run_native_with_presence(request.clone(), &[], None, false);
    let imported = ws.import_native(&zero);
    assert_eq!(
        imported["action"]["native_adoption"]["reason_counts"]["conflicting-field"], 1,
        "{imported}"
    );
    assert_eq!(
        imported["action"]["residual_retry_record"]["status"],
        "saved"
    );
    assert_eq!(
        imported["status"]["sources"][0]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field["field"] == "a_items")
            .unwrap()["observed"],
        true
    );
    let saved = read_json(&ws.state());
    let active: Pack =
        serde_json::from_slice(&fs::read(saved["active_pack"]["path"].as_str().unwrap()).unwrap())
            .unwrap();
    let mut data = active.data.clone();
    data.fields.push(
        json!({"id":"env:field:unrelated","source_id":data.sources[0]["id"],
        "path":"zz_misc","is_tag":false,"data_type":"unknown","evidence_kind":"documented",
        "provenance_ids":data.fields[0]["provenance_ids"]}),
    );
    ws.import_plain_pack(
        "unrelated.json",
        &Pack::new(target_env(), active.created_at, data).unwrap(),
    );
    let second = ws.call(residual_request(false));
    assert_eq!(
        second["action"]["request"]["population_fields"][0]["fields"],
        json!(["z_request"]),
        "{second}"
    );
    assert_eq!(
        second["action"]["residual"]["reason_counts"]["conflicting-field"],
        1
    );
    let mut different_window = residual_request(false);
    different_window["start"] = json!(day(1));
    assert_eq!(
        ws.call(different_window)["action"]["request"]["population_fields"][0]["fields"],
        json!(["a_items"])
    );
    let retry = ws.call(residual_request(true));
    assert_eq!(
        retry["action"]["request"]["population_fields"][0]["fields"],
        json!(["a_items"])
    );
    let positive = ws.run_native(request, &[], None);
    let matched = ws.import_native(&positive);
    assert!(
        matched["action"]["native_adoption"]["credited_fields"]
            .as_u64()
            .unwrap()
            >= 1
    );
    let remaining = ws.call(residual_request(false));
    assert_eq!(remaining["action"]["residual"]["blocked_total"], 0);
    assert_eq!(
        remaining["action"]["request"]["population_fields"][0]["fields"],
        json!(["z_request"])
    );
}

#[test]
fn the_proof_comparison_tells_when_a_later_import_replaced_the_source_count() {
    let full = |start, end| native_full_request(start, end, None);
    let census = native_sources_only_census_request;
    // The later pack arrives without its run. A count measures no field.
    for (earlier, later, fields_kept) in [
        (native_partial_full_request(1, 2, None), census(4, 5), true),
        (census(1, 2), census(4, 5), true),
        (full(1, 2), full(4, 5), false),
    ] {
        let ws = Workspace::new("native-audit-older-source");
        ws.confirm_full_selected();
        let run = ws.run_native(earlier, &["items"], None);
        let imported = ws.import_native(&run);
        let audit = &imported["action"]["native_adoption"];
        assert_eq!(audit["credited_sources"], 1);
        let credited = audit["credited_fields"].as_u64().unwrap();

        let run_later = ws.run_native(later, &["items"], None);
        let pack: Pack = serde_json::from_slice(&fs::read(&run_later.pack).unwrap()).unwrap();
        ws.import_plain_pack("later-count.json", &pack);
        let compared = ws.call(json!({"kind":"inspect-native-proof","proof_file":run.state}));
        let audit = &compared["action"]["native_adoption"];
        assert_eq!(audit["credited_sources"], 0, "{audit}");
        let reasons: Vec<_> = audit["sources"].as_object().unwrap().values().collect();
        assert_eq!(reasons, ["older-source"]);
        let kept = if fields_kept { credited } else { 0 };
        assert_eq!(audit["credited_fields"], kept, "{audit}");
    }
}

#[test]
fn native_adoption_pages_are_bounded_and_inspection_is_read_only() {
    let ws = Workspace::new("native-audit-pages");
    ws.confirm_full_selected();
    let names: Vec<_> = (0..125).map(|i| format!("items_{i:03}")).collect();
    let fields: Vec<_> = names.iter().map(String::as_str).collect();
    let run = ws.run_native(native_partial_full_request(1, 2, None), &fields, None);
    let pack: Pack = serde_json::from_slice(&fs::read(&run.pack).unwrap()).unwrap();
    ws.import_plain_pack("before-proof.json", &pack);
    let unattached = ws.call(json!({"kind":"inspect-native-proof","proof_file":run.state}));
    assert_eq!(
        unattached["action"]["native_adoption"]["credited_fields"],
        0
    );
    let imported = ws.import_native(&run);
    assert_eq!(
        imported["action"]["pack_updated"], false,
        "exact proof can attach without replacing data"
    );
    assert_eq!(imported["action"]["native_proof_added"], true);
    let audit = &imported["action"]["native_adoption"];
    assert_eq!(audit["fields"].as_array().unwrap().len(), 50);
    assert!(audit["requested_fields"].as_u64().unwrap() >= 125);
    let before = fs::read(ws.state()).unwrap();
    let mut next = audit["next_offset"].as_u64();
    let mut seen: BTreeSet<String> = audit["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field["field"].as_str().unwrap().into())
        .collect();
    while let Some(offset) = next {
        let page = ws.call(json!({"kind":"inspect-native-proof","proof_file":run.state,"offset":offset,"limit":50}));
        let audit = &page["action"]["native_adoption"];
        for field in audit["fields"].as_array().unwrap() {
            assert!(seen.insert(field["field"].as_str().unwrap().into()));
        }
        next = audit["next_offset"].as_u64();
    }
    assert!(names.iter().all(|name| seen.contains(name)));
    assert_eq!(fs::read(ws.state()).unwrap(), before);
}

#[test]
fn invalid_and_missing_retry_history_stays_explainable_without_changing_inventory() {
    let ws = Workspace::new("residual-invalid-history");
    ws.confirm_full_selected();
    ws.import_plain_pack("initial.json", &residual_fixture(true));
    let census = ws.run_native(native_sources_only_census_request(4, 5), &[], None);
    ws.import_native(&census);
    let retry_file = retry_sidecar(&ws);
    fs::write(&retry_file, b"{").unwrap();
    let before = fs::read(ws.state()).unwrap();
    let invalid = ws.call(residual_request(false));
    assert!(invalid["action"]["request"].is_null());
    assert_eq!(invalid["action"]["residual"]["retry_history"], "invalid");
    assert_eq!(invalid["action"]["residual"]["pending"], true);
    assert_eq!(fs::read(&retry_file).unwrap(), b"{");
    assert_eq!(
        ws.call(residual_request(true))["action"]["request"]["population_fields"][0]["fields"],
        json!(["a_items"])
    );
    fs::remove_file(&retry_file).unwrap();
    let missing = ws.call(residual_request(false));
    assert_eq!(missing["action"]["residual"]["retry_history"], "missing");
    assert_eq!(
        missing["action"]["residual"]["retry_history_uncertain"],
        true
    );
    assert_eq!(
        missing["action"]["request"]["population_fields"][0]["fields"],
        json!(["a_items"])
    );
    assert_eq!(fs::read(ws.state()).unwrap(), before);
}

#[test]
fn intentional_retry_recovers_readable_invalid_history_and_preserves_its_bytes() {
    let ws = Workspace::new("residual-recover-history");
    ws.confirm_full_selected();
    ws.import_plain_pack("initial.json", &residual_fixture(true));
    let census = ws.run_native(native_sources_only_census_request(4, 5), &[], None);
    ws.import_native(&census);
    let retry_file = retry_sidecar(&ws);
    fs::write(&retry_file, b"{").unwrap();
    let prepared = ws.call(residual_request(true));
    let run = ws.run_native(
        serde_json::from_value(prepared["action"]["request"].clone()).unwrap(),
        &[],
        None,
    );
    let imported = ws.import_native(&run);
    assert_eq!(
        imported["action"]["residual_retry_record"]["status"],
        "saved"
    );
    assert_eq!(
        imported["action"]["residual_retry_record"]["history_recovered"],
        true
    );
    assert_eq!(
        fs::read(retry_file.with_extension("invalid.json")).unwrap(),
        b"{"
    );
    assert!(serde_json::from_slice::<Value>(&fs::read(&retry_file).unwrap()).is_ok());
    let after = ws.call(residual_request(false));
    assert_eq!(after["action"]["residual"]["retry_history"], "valid");
    assert_eq!(after["action"]["residual"]["retry_history_uncertain"], true);
}

#[test]
fn read_only_native_inspection_and_preparation_create_no_inventory_lock() {
    let ws = Workspace::new("native-read-only");
    ws.confirm_full_selected();
    let run = ws.run_native(native_partial_full_request(1, 2, None), &["items"], None);
    let imported = ws.import_native(&run);
    let inspection = imported["action"]["native_adoption"]["inspect"].clone();
    assert!(inspection["offset"].is_number());
    let lock = cqlmatic::storage::writer_lock_path(&ws.state()).unwrap();
    fs::remove_file(&lock).unwrap();
    let before = fs::read(ws.state()).unwrap();
    ws.call(inspection);
    ws.call(residual_request(false));
    assert!(!lock.exists());
    assert_eq!(fs::read(ws.state()).unwrap(), before);
}

fn retry_sidecar(ws: &Workspace) -> PathBuf {
    fs::read_dir(ws.state().parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-residual-retries.json")
        })
        .unwrap()
}

#[test]
fn auxiliary_sample_conflict_does_not_suppress_an_untried_full_window_positive() {
    let ws = Workspace::new("residual-sample-conflict");
    ws.confirm_full_selected();
    ws.import_plain_pack("initial.json", &residual_fixture(true));
    let census = ws.run_native(native_sources_only_census_request(4, 5), &[], None);
    ws.import_native(&census);
    let run = ws.run_native_with_presence(
        native_partial_full_request(2, 4, None),
        &["a_items"],
        None,
        false,
    );
    let imported = ws.import_native(&run);
    assert_eq!(
        imported["action"]["native_adoption"]["reason_counts"]["conflicting-field"],
        1
    );
    let next = ws.call(residual_request(false));
    assert_eq!(
        next["action"]["request"]["population_fields"][0]["fields"],
        json!(["a_items"])
    );
    assert_eq!(next["action"]["residual"]["retry_history_uncertain"], true);
}

#[test]
fn corrupt_retry_history_preserves_the_verified_field_blocker() {
    let ws = Workspace::new("residual-corrupt-blocker");
    ws.confirm_full_selected();
    ws.import_plain_pack("initial.json", &residual_fixture(false));
    let census = ws.run_native(native_sources_only_census_request(4, 5), &[], None);
    ws.import_native(&census);
    fs::write(retry_sidecar(&ws), b"{").unwrap();
    let next = ws.call(residual_request(false));
    assert!(next["action"]["request"].is_null());
    assert_eq!(
        next["action"]["residual"]["reason_counts"]["older-field-window"],
        1
    );
    assert_eq!(
        next["action"]["residual"]["reason_counts"]["retry-history-invalid"],
        1
    );
}

#[test]
fn retry_history_failure_after_commit_does_not_claim_to_roll_back_the_import() {
    let ws = Workspace::new("residual-write-failure");
    ws.confirm_full_selected();
    ws.import_plain_pack("initial.json", &residual_fixture(true));
    let census = ws.run_native(native_sources_only_census_request(4, 5), &[], None);
    ws.import_native(&census);
    let first = ws.call(residual_request(false));
    let request = serde_json::from_value(first["action"]["request"].clone()).unwrap();
    let retry_file = retry_sidecar(&ws);
    fs::remove_file(&retry_file).unwrap();
    fs::create_dir(&retry_file).unwrap();
    let positive = ws.run_native(request, &[], None);
    let before = fs::read(ws.state()).unwrap();
    let imported = ws.import_native(&positive);
    assert_eq!(imported["action"]["pack_updated"], true);
    assert_eq!(imported["action"]["native_proof_added"], true);
    assert_eq!(
        imported["action"]["residual_retry_record"]["status"],
        "not-saved"
    );
    assert_eq!(
        imported["action"]["residual_retry_record"]["inventory_saved"],
        true
    );
    assert_ne!(fs::read(ws.state()).unwrap(), before);
    assert!(retry_file.is_dir());
    let blocked = ws.call(residual_request(false));
    assert!(blocked["action"]["request"].is_null());
    assert_eq!(blocked["action"]["residual"]["retry_history"], "invalid");
}

#[test]
fn premerged_native_pack_explains_retained_older_field_without_skipped_field_records() {
    let ws = Workspace::new("residual-premerged");
    ws.confirm_full_selected();
    let fixture = residual_fixture(false);
    let mut data = fixture.data;
    data.fields[0]["coverage"]["rate"] = json!(1.0);
    ws.import_plain_pack(
        "initial.json",
        &Pack::new(target_env(), fixture.created_at, data).unwrap(),
    );
    let census = ws.run_native(native_sources_only_census_request(4, 5), &[], None);
    ws.import_native(&census);
    let saved = read_json(&ws.state());
    let active: Pack =
        serde_json::from_slice(&fs::read(saved["active_pack"]["path"].as_str().unwrap()).unwrap())
            .unwrap();
    let first = ws.call(residual_request(true));
    let request = serde_json::from_value(first["action"]["request"].clone()).unwrap();
    let run = ws.run_native(request, &[], Some(&active));
    let imported = ws.import_native(&run);
    assert!(
        imported["action"]["not_applied"]
            .as_array()
            .unwrap()
            .iter()
            .all(|record| record["collection"] != "fields"),
        "{imported}"
    );
    let field = imported["action"]["native_adoption"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["field"] == "a_items")
        .unwrap();
    assert_eq!(field["reason"], "older-field");
    assert_eq!(field["credited"], false);
    assert_eq!(imported["action"]["native_adoption"]["requested_fields"], 1);
    assert_eq!(
        imported["action"]["native_adoption"]["requested_credited_fields"],
        0
    );
    let repeated = ws.call(residual_request(false));
    assert_eq!(
        repeated["action"]["request"]["population_fields"][0]["fields"],
        json!(["z_request"])
    );
}

#[test]
fn batch_rejects_missing_retained_native_measurement_proof_atomically() {
    assert_batch_rejects_invalid_native_measurement_proof(true);
}

#[test]
fn batch_rejects_truncated_retained_native_measurement_proof_atomically() {
    assert_batch_rejects_invalid_native_measurement_proof(false);
}

#[test]
fn import_refuses_changed_retained_proof_and_damaged_new_proof() {
    let ws = Workspace::new("import-native-proof");
    ws.confirm_full_selected();
    let first = ws.run_native(native_full_request(1, 2, None), &["user"], None);
    let next = ws.run_native(
        native_full_request(2, 3, None),
        &["user", "source_ip"],
        None,
    );
    ws.import_native(&first);
    let saved = fs::read(ws.state()).unwrap();
    let state: Value = serde_json::from_slice(&saved).unwrap();
    let retained = state["native_runs"][0]["path"].as_str().unwrap();
    let retained_bytes = fs::read(retained).unwrap();
    let action = json!({"kind":"import-pack","mode":"update","pack_file":next.pack,
        "native_proof_file":next.state});
    let refuse = |code: &str| {
        let output = ws.send(action.clone());
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(diagnostic["code"], code, "{diagnostic}");
        assert_eq!(fs::read(ws.state()).unwrap(), saved);
    };
    fs::write(retained, fs::read(&next.state).unwrap()).unwrap();
    refuse("INVENTORY_INPUT");
    let mut reformatted = retained_bytes.clone();
    reformatted.push(b'\n');
    fs::write(retained, reformatted).unwrap();
    refuse("INVENTORY_INPUT");
    fs::write(retained, retained_bytes).unwrap();

    fs::write(&next.state, b"{").unwrap();
    refuse("MCP_STATE_TAMPERED");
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
fn relay_keeping_a_map_measurement_can_promote_and_start_the_next_inventory_run() {
    let ws = Workspace::new("relay-keeps-measurement");
    ws.confirm_full_selected();
    let old = unproven_pack_with_measured_field(3, 4, "user");
    ws.import_plain_pack("initial.json", &old);

    let earlier = ws.finish_relay_full(1, 2, &["user", "earlier_only"]);
    let relay = &earlier["action"]["relay"];
    let warning = relay["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["code"] == "FIELD_MEASUREMENT_NOT_APPLIED")
        .unwrap();
    let poll = ws.call(json!({
        "kind":"discovery-step","run_index":earlier["action"]["run_index"],"answers":[]
    }));
    assert!(
        poll["action"]["relay"]["diagnostics"]
            .as_array()
            .unwrap()
            .contains(warning)
    );
    let saved = read_json(&ws.state());
    let active: Pack =
        serde_json::from_slice(&fs::read(saved["active_pack"]["path"].as_str().unwrap()).unwrap())
            .unwrap();
    assert!(active.data.fields.contains(&old.data.fields[0]));
    assert!(
        active
            .data
            .fields
            .iter()
            .any(|f| f["path"] == "earlier_only")
    );

    let later = ws.finish_relay_full(5, 6, &["user", "earlier_only"]);
    assert_eq!(later["action"]["relay"]["status"], "complete");
    let saved = read_json(&ws.state());
    let active: Pack =
        serde_json::from_slice(&fs::read(saved["active_pack"]["path"].as_str().unwrap()).unwrap())
            .unwrap();
    let user = active
        .data
        .fields
        .iter()
        .find(|f| f["path"] == "user")
        .unwrap();
    assert_eq!(user["coverage"]["rate"], 1.0);
    assert_eq!(saved["discovery_runs"][0]["status"], "complete");
    assert_eq!(saved["discovery_runs"][1]["status"], "complete");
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

        let partial_fields = cut_off_listing("user");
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
        let partial_fields = cut_off_listing("z_stale_partial");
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
    assert_plain_pack_needs_proof_after_relay(false);
}

#[test]
fn legacy_relay_snapshot_supplies_its_fields_after_import() {
    assert_plain_pack_needs_proof_after_relay(true);
}

fn assert_plain_pack_needs_proof_after_relay(legacy: bool) {
    let ws = Workspace::new("relay-full-then-plain-unproven-field");
    ws.confirm_full_selected();

    let after_relay = ws.finish_relay_full(1, 2, &["user"]);
    let source = &after_relay["status"]["sources"][0];
    assert_eq!(source["field_coverage"]["listing"], "complete", "{source}");
    assert_eq!(source["measurements"], "done", "{source}");

    if legacy {
        let mut saved = read_json(&ws.state());
        let fields = saved["discovery_runs"][0]
            .as_object_mut()
            .unwrap()
            .remove("measured_fields");
        assert!(fields.is_some());
        write_json(&ws.state(), &saved);
    }

    let after_plain = ws.import_plain_pack(
        "unproven-later.json",
        &unproven_pack_with_measured_field(1, 2, "z_unproven"),
    );
    assert_eq!(after_plain["action"]["counts"]["fields_added"], 1);
    assert_eq!(
        after_plain["action"]["not_applied"][0]["reason"],
        "older-observation"
    );
    // A presence check after the import proves no field either.
    ws.call(json!({"kind": "set-discovery-mode", "mode": "quick", "quick_depth": "sources-only"}));
    ws.finish_relay_full(2, 3, &[]);
    let after_presence = ws.call(json!({"kind": "set-discovery-mode", "mode": "full"}));

    for reply in [after_plain, after_presence] {
        let source = &reply["status"]["sources"][0];
        let fields = source["fields"].as_array().unwrap();
        let user = fields.iter().find(|f| f["field"] == "user").unwrap();
        assert!(user.get("needs_measurement_proof").is_none(), "{user}");
        let unproven_field = fields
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
}

#[test]
fn a_native_run_finishes_a_failed_run_and_stands_after_a_presence_check() {
    let ws = Workspace::new("failed-native-presence");
    ws.confirm_full_selected();
    let prepared = ws.call(
        json!({"kind": "prepare-discovery", "start": day(1), "end": day(2),
        "max_queries": 40, "max_seconds": 600}),
    );
    let fail = |prepared: &Value, kind: &str, count: &str| {
        let index = &prepared["action"]["run_index"];
        let probe = &prepared["action"]["relay"]["probes"][0];
        assert_eq!(probe["kind"], kind, "{probe}");
        let answer = ws.root.join("no-events.json");
        write_json(&answer, &json!({"result": [{count: 0}]}));
        ws.call(json!({"kind": "dispatch-discovery", "run_index": index,
            "probe_id": probe["probe_id"]}));
        let ended = ws.call(json!({"kind": "discovery-step", "run_index": index,
            "answers": [{"probe_id": probe["probe_id"], "result_file": answer}]}));
        assert_eq!(ended["action"]["relay"]["status"], "failed", "{ended}");
    };
    fail(&prepared, "volume-dataset", "total");
    let unfinished = || {
        let output = ws
            .command()
            .args(["status", "--json", "--brief", "--state"])
            .arg(ws.state())
            .output()
            .unwrap();
        let brief: Value = serde_json::from_slice(&output.stdout).unwrap();
        brief["counts"]["discovery_unfinished"].clone()
    };
    assert_eq!(unfinished(), 1);

    // Counting events is not the measurement that failed.
    ws.import_native(&ws.run_native(native_sources_only_census_request(2, 3), &[], None));
    assert_eq!(unfinished(), 1);
    let imported =
        ws.import_native(&ws.run_native(native_full_request(3, 4, None), &["user"], None));
    let source = &imported["status"]["sources"][0];
    assert_eq!(source["measurements"], "done", "{source}");
    assert_eq!(unfinished(), 0);

    // An import from before a failed run does not finish it.
    ws.call(json!({"kind": "set-discovery-mode", "mode": "quick", "quick_depth": "sources-only"}));
    let late = ws.call(
        json!({"kind": "prepare-discovery", "start": day(4), "end": day(5),
        "max_queries": 40, "max_seconds": 600}),
    );
    fail(&late, "volume", "events");
    assert_eq!(unfinished(), 1);
    ws.import_native(&ws.run_native(native_sources_only_census_request(5, 6), &[], None));
    assert_eq!(unfinished(), 0);
    ws.finish_relay_full(6, 7, &[]);
    let after = ws.call(json!({"kind": "set-discovery-mode", "mode": "full"}));
    let source = &after["status"]["sources"][0];
    assert_eq!(source["measurements"], "done", "{source}");
    assert!(source["native_measurement"].is_object(), "{source}");
}

/// Whether each named field of the first source needs proof, and the state of its measurements.
fn proof_state(reply: &Value, fields: &[&str]) -> (Vec<bool>, String) {
    let source = reply["status"]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["selectors"]["repo"] == "synthetic")
        .unwrap();
    let needs_proof = |name: &&str| {
        let mut saved = source["fields"].as_array().unwrap().iter();
        let field = saved.find(|field| field["field"] == **name);
        let field = field.unwrap_or_else(|| panic!("no field {name}: {source}"));
        assert_eq!(field["measured"], true, "{field}");
        field["needs_measurement_proof"] == true
    };
    (
        fields.iter().map(needs_proof).collect(),
        source["measurements"].as_str().unwrap().into(),
    )
}

#[test]
fn a_newer_measurement_after_a_relay_needs_its_own_proof() {
    for newer in ["later window", "same window"] {
        let ws = Workspace::new("newer-measurement-after-relay");
        ws.confirm_full_selected();
        let own = ws.finish_relay_full(1, 2, &["user", "action"]);
        let both = &["user", "action"];
        assert_eq!(proof_state(&own, both), (vec![false; 2], "done".into()));

        // Someone else's map holds a newer measurement of `user`.
        let pack = if newer == "later window" {
            unproven_pack_with_measured_field(2, 3, "user")
        } else {
            // The same searches, sent again after the relay.
            let repeated = ws.run_native(native_full_request(1, 2, None), &["user"], None);
            serde_json::from_slice(&fs::read(&repeated.pack).unwrap()).unwrap()
        };
        let imported = ws.import_plain_pack("newer.json", &pack);
        assert_eq!(
            proof_state(&imported, both),
            (vec![true, false], "pending".into()),
            "{newer}"
        );

        // A search of the newer window by this inventory proves the field.
        let own = ws.finish_relay_full(2, 3, &["user", "action"]);
        assert_eq!(
            proof_state(&own, both),
            (vec![false; 2], "done".into()),
            "{newer}"
        );
    }
}

#[test]
fn a_relay_saves_the_times_of_the_answers_that_measured_its_fields() {
    let ws = Workspace::new("saved-answer-times");
    ws.confirm_full_selected();
    let own = ws.finish_relay_full(1, 2, &["user", "action"]);
    let pack = read_json(Path::new(
        own["status"]["active_pack"]["path"].as_str().unwrap(),
    ));
    let data = &pack["data"];
    let fields = data["fields"].as_array().unwrap();
    let cited: Vec<_> = fields
        .iter()
        .flat_map(|field| field["provenance_ids"].as_array().unwrap())
        .collect();
    let answers = data["provenance"].as_array().unwrap();
    let times: BTreeSet<_> = answers
        .iter()
        .filter(|answer| cited.contains(&&answer["id"]))
        .map(|answer| answer["retrieved_at"].as_str().unwrap())
        .collect();
    assert!(!times.is_empty() && times.len() < answers.len(), "{pack}");
    assert_eq!(
        read_json(&ws.state())["discovery_runs"][0]["measured_at"],
        json!(times)
    );
}

#[test]
fn a_newer_measurement_after_a_native_run_needs_its_own_proof() {
    let ws = Workspace::new("newer-measurement-after-native");
    ws.confirm_full_selected();
    let older = ws.run_native(native_full_request(1, 2, None), &["user"], None);
    let imported = ws.import_native(&older);
    assert_eq!(
        proof_state(&imported, &["user"]),
        (vec![false], "done".into())
    );

    let newer = ws.run_native(native_full_request(2, 3, None), &["user"], None);
    let pack: Pack = serde_json::from_slice(&fs::read(&newer.pack).unwrap()).unwrap();
    let alone = ws.import_plain_pack("newer.json", &pack);
    assert_eq!(
        proof_state(&alone, &["user"]),
        (vec![true], "pending".into())
    );

    let proved = ws.import_native(&newer);
    assert_eq!(
        proof_state(&proved, &["user"]),
        (vec![false], "done".into())
    );
}

#[test]
fn runs_saved_without_answer_times_keep_their_own_measurements_only() {
    for native in [false, true] {
        let ws = Workspace::new("saved-without-answer-times");
        ws.confirm_full_selected();
        if native {
            let run = ws.run_native(native_full_request(1, 2, None), &["user"], None);
            ws.import_native(&run);
        } else {
            ws.finish_relay_full(1, 2, &["user"]);
        }
        let mut saved: inventory::InventoryState =
            serde_json::from_value(read_json(&ws.state())).unwrap();
        for run in &mut saved.discovery_runs {
            assert!(!std::mem::take(&mut run.measured_at).is_empty());
        }
        for run in &mut saved.native_runs {
            for coverage in run.sources.values_mut() {
                assert!(!std::mem::take(&mut coverage.measured_at).is_empty());
            }
            run.rebind();
        }
        write_json(&ws.state(), &saved);
        let kept = ws.call(json!({"kind": "reconcile", "reviewed_at": day(4)}));
        assert_eq!(proof_state(&kept, &["user"]), (vec![false], "done".into()));

        let pack = unproven_pack_with_measured_field(2, 3, "user");
        let imported = ws.import_plain_pack("newer.json", &pack);
        assert_eq!(
            proof_state(&imported, &["user"]),
            (vec![true], "pending".into())
        );
    }
}

/// Releases before 0.1.17 pruned a run without saving which fields it had measured.
#[test]
fn a_run_that_an_old_release_pruned_keeps_the_measurements_of_its_window() {
    let ws = Workspace::new("pruned-without-names");
    let other = Scope {
        repo: Some("synthetic_other".into()),
        ..target_scope()
    };
    ws.call(json!({"kind": "set-discovery-mode", "mode": "full"}));
    ws.call(json!({
        "kind": "confirm-target",
        "environment": target_env(),
        "scope": "selected-sources",
        "context": "Synthetic cumulative inventory check",
        "expected_sources": [target_scope(), other],
    }));
    for scope in [target_scope(), other] {
        ws.finish_relay(1, 2, &["user"], json!([discovery::source_id(&scope)]));
    }
    ws.call(json!({"kind":"prune","dry_run":false}));
    let mut saved = read_json(&ws.state());
    let run = saved["discovery_runs"][0].as_object_mut().unwrap();
    assert!(run["pruned_at"].is_string());
    run.remove("measured_fields").unwrap();
    run.remove("measured_at").unwrap();
    write_json(&ws.state(), &saved);
    let kept = ws.call(json!({"kind": "reconcile", "reviewed_at": day(4)}));
    assert_eq!(proof_state(&kept, &["user"]), (vec![false], "done".into()));

    let pack = unproven_pack_with_measured_field(2, 3, "user");
    let imported = ws.import_plain_pack("newer.json", &pack);
    assert_eq!(
        proof_state(&imported, &["user"]),
        (vec![true], "pending".into())
    );
}

#[test]
fn a_quick_run_proves_the_fields_it_measured_in_a_later_window() {
    let ws = Workspace::new("quick-then-older-full");
    ws.confirm_full_selected();
    ws.call(json!({
        "kind": "set-discovery-mode", "mode": "quick", "quick_depth": "sources-and-fields",
    }));
    ws.finish_relay_full(2, 3, &["user"]);
    ws.call(json!({"kind": "set-discovery-mode", "mode": "full"}));
    let full = ws.finish_relay_full(1, 2, &["user"]);
    assert_eq!(proof_state(&full, &["user"]), (vec![false], "done".into()));
}

/// Releases up to 0.1.20 saved the names of a Full run only, also when they pruned the Quick run.
#[test]
fn a_quick_run_of_an_earlier_release_proves_the_fields_it_measured() {
    for pruned in [false, true] {
        let ws = Workspace::new("quick-without-names");
        ws.confirm_full_selected();
        ws.call(json!({
            "kind": "set-discovery-mode", "mode": "quick", "quick_depth": "sources-and-fields",
        }));
        ws.finish_relay_full(2, 3, &["user"]);
        ws.call(json!({"kind": "set-discovery-mode", "mode": "full"}));
        ws.finish_relay_full(1, 2, &["user"]);
        if pruned {
            ws.call(json!({"kind": "prune", "dry_run": false}));
        }
        let mut saved = read_json(&ws.state());
        for run in saved["discovery_runs"].as_array_mut().unwrap() {
            let run = run.as_object_mut().unwrap();
            run.remove("measured_at").unwrap();
            if run["mode"] == "quick" {
                run.remove("measured_fields").unwrap();
                assert_eq!(run.contains_key("pruned_at"), pruned);
            }
        }
        write_json(&ws.state(), &saved);
        let proved = (vec![false], "done".to_owned());
        let kept = ws.call(json!({"kind": "reconcile", "reviewed_at": day(4)}));
        assert_eq!(proof_state(&kept, &["user"]), proved, "pruned: {pruned}");

        ws.call(json!({"kind": "prune", "dry_run": false}));
        let quick = &read_json(&ws.state())["discovery_runs"][0];
        assert_eq!(quick["measured_fields"].is_object(), !pruned, "{quick}");
        let kept = ws.call(json!({"kind": "reconcile", "reviewed_at": day(4)}));
        assert_eq!(proof_state(&kept, &["user"]), proved, "pruned: {pruned}");

        let pack = unproven_pack_with_measured_field(3, 4, "user");
        let imported = ws.import_plain_pack("newer.json", &pack);
        assert_eq!(
            proof_state(&imported, &["user"]),
            (vec![true], "pending".into())
        );
    }
}

#[test]
fn measuring_one_source_leaves_the_missing_proof_of_another() {
    let ws = Workspace::new("proof-per-source");
    let other = Scope {
        repo: Some("synthetic_other".into()),
        ..target_scope()
    };
    ws.call(json!({"kind": "set-discovery-mode", "mode": "full"}));
    ws.call(json!({
        "kind": "confirm-target",
        "environment": target_env(),
        "scope": "selected-sources",
        "context": "Synthetic cumulative inventory check",
        "expected_sources": [target_scope(), other],
    }));
    let relay = |start, end, fields: &[&str], scope: &Scope| {
        ws.finish_relay(start, end, fields, json!([discovery::source_id(scope)]))
    };
    let both = &["user", "z_unproven"];
    relay(1, 2, &["user"], &target_scope());
    let pack = unproven_pack_with_measured_field(1, 2, "z_unproven");
    let imported = ws.import_plain_pack("unproven.json", &pack);
    let missing = (vec![false, true], "pending".to_owned());
    assert_eq!(proof_state(&imported, both), missing);

    let measured = relay(1, 2, &["user"], &other);
    assert_eq!(proof_state(&measured, both), missing);

    // A run that finds no such field in its window proves nothing about it.
    let earlier = ws.finish_relay_full(1, 2, &["user"]);
    assert_eq!(proof_state(&earlier, both), missing);

    // Neither does a run that measures the name for another source only.
    let elsewhere = ws.finish_relay_full(1, 2, &["user", "z_unproven@synthetic_other"]);
    assert_eq!(proof_state(&elsewhere, both), missing);

    let own = relay(1, 2, both, &target_scope());
    assert_eq!(proof_state(&own, both), (vec![false; 2], "done".to_owned()));
}

#[test]
fn a_cut_off_listing_stays_pending_and_does_not_reject_other_names() {
    for relayed in [false, true] {
        let ws = Workspace::new("cut-off");
        ws.confirm_full_selected();
        let fields = cut_off_listing("Vendor.last");
        let mut status = if relayed {
            ws.finish_relay_full(1, 2, &fields)
        } else {
            let run = ws.run_native(native_full_request(1, 2, None), &fields, None);
            ws.import_native(&run)
        };
        for later_census in [false, true] {
            if later_census {
                let census = ws.run_native(native_sources_only_census_request(2, 3), &[], None);
                status = ws.import_native(&census);
                let native = &status["status"]["sources"][0]["native_measurement"];
                assert_eq!(native["listing_complete"], false, "{native}");
            }
            let source = &status["status"]["sources"][0];
            assert_eq!(source["field_coverage"]["listing"], "partial", "{source}");
            assert_eq!(
                source["field_coverage"]["counts"]["unmeasured"], 0,
                "{source}"
            );
            assert_eq!(source["measurements"], "pending", "{source}");
            let (code, result) =
                ws.check_json("#repo=synthetic #type=events | typo_field=* | count()");
            assert_eq!(code, 0, "{result}");
            let codes: Vec<_> = result["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d["code"].as_str().unwrap())
                .collect();
            assert!(codes.contains(&"CQL_INCOMPLETE_MAP"), "{result}");
            assert!(!codes.contains(&"CQL_UNMAPPED_FIELD"), "{result}");
        }
    }
}

#[test]
fn a_follow_up_is_optional_once_four_thousand_fields_are_measured() {
    // A partial listing stays pending, but its listed names need no more measurements either.
    for partial in [false, true] {
        let ws = Workspace::new("optional-follow-up");
        ws.confirm_full_selected();
        ws.call(json!({"kind": "set-discovery-mode", "mode": "quick"}));
        let mut request = native_full_request(1, 2, None);
        request.max_population_fields_per_source = Some(20);
        ws.import_native(&ws.run_native(request, &["user"], None));
        let follow_up = || {
            let prepared = ws.call(json!({
                "kind": "prepare-native-residual", "source_id": discovery::source_id(&target_scope()),
                "start": day(3), "end": day(4), "max_fields": 20, "max_queries": 40, "max_seconds": 600
            }));
            assert!(prepared["action"]["request"].is_object(), "{prepared}");
            let residual = &prepared["action"]["residual"];
            let advice = residual["next_action"].as_str().unwrap();
            let finished = advice.starts_with("This source needs no more measurements.");
            (residual["pending"] == true, finished)
        };
        for measured in [3_900, 4_000] {
            let base = unproven_pack_with_measured_field(3, 4, "f_0000");
            let mut data = base.data.clone();
            if partial {
                let mut listing = data.provenance[0].clone();
                listing["id"] = json!("prov:unproven:listing");
                listing["coverage_status"] = json!("partial");
                listing["sampling"] =
                    json!({"method": "bounded-fieldset-head", "budget": "20000-retained"});
                data.provenance.push(listing);
                let proofs = data.sources[0]["provenance_ids"].as_array_mut().unwrap();
                proofs.push(json!("prov:unproven:listing"));
            }
            let field = data.fields.remove(0);
            for i in 0..4_050 {
                let mut record = field.clone();
                record["id"] = json!(format!("env:field:wide:{i}"));
                record["path"] = json!(format!("f_{i:04}"));
                if i >= measured {
                    record["evidence_kind"] = json!("documented");
                    record["coverage"] = json!({"observed": null, "rate": null});
                }
                data.fields.push(record);
            }
            let pack = Pack::new(target_env(), base.created_at, data).unwrap();
            let status = ws.import_plain_pack(&format!("wide-{measured}.json"), &pack);
            let coverage = &status["status"]["sources"][0]["field_coverage"];
            assert_eq!(coverage["listing"] == "partial", partial, "{coverage}");
            assert_eq!(coverage["counts"]["listed_only"], 4_050 - measured);
            let enough = measured == 4_000;
            assert_eq!(follow_up(), (partial || !enough, enough), "{partial}");
        }
        // Full mode counts a measurement only with the proof of its run, which this pack lacks.
        ws.call(json!({"kind": "set-discovery-mode", "mode": "full"}));
        assert_eq!(follow_up(), (true, false), "{partial}");
    }
}

#[test]
fn repeated_runs_do_not_fill_the_map_with_old_proofs() {
    let workspace = Workspace::new("repeated-runs");
    workspace.confirm_full_selected();
    let mut proofs = Vec::new();
    for run in 1..=5 {
        let result = workspace.finish_relay_full(run, run + 1, &["user", "action"]);
        let active = result["status"]["active_pack"]["path"].as_str().unwrap();
        let records = read_json(Path::new(active))["data"]["provenance"].take();
        let records = records.as_array().unwrap().iter();
        proofs.push(
            records
                .filter(|proof| proof["source_type"] == "mcp-observation")
                .count(),
        );
        workspace.assert_typo_blocked_unmapped();
        let (code, result) = workspace.check_json("#repo=synthetic #type=events | user=*");
        assert_eq!(code, 0, "{result}");
    }
    assert_eq!(proofs[1..], [proofs[1]; 4], "{proofs:?}");
}
