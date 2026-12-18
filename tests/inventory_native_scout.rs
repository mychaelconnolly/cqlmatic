use cqlmatic::{
    contracts::Diagnostic,
    discovery::{self, DiscoverRequest},
    inventory::{self, InventoryState, TargetScope, VerifiedNativeScout},
    mcp,
    network::SearchBackend,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-native-scout-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn action(&self, action: Value) -> Value {
        let output = self.send(action);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn send(&self, action: Value) -> std::process::Output {
        let request = self.0.join("request.json");
        fs::write(
            &request,
            serde_json::to_vec(&json!({"schema_version":1,"action":action})).unwrap(),
        )
        .unwrap();
        Command::new(env!("CARGO_BIN_EXE_cqlmatic"))
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.0.join("inventory/state.json"))
            .arg("--request")
            .arg(request)
            .output()
            .unwrap()
    }

    fn status(&self) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_cqlmatic"))
            .args(["status", "--json", "--state"])
            .arg(self.0.join("inventory/state.json"))
            .output()
            .unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn native_scout_preparation_keeps_the_named_default_view_and_one_search_budget() {
    let dir = Temp::new();
    let environment = json!({
        "cloud":"us1", "tenant":"00000000000000000000000000000000", "view":"analyst-view"
    });
    dir.action(json!({
        "kind":"confirm-target", "environment":environment,
        "scope":"full-environment", "context":"Synthetic inventory", "expected_sources":[]
    }));
    let prepared = dir.action(json!({
        "kind":"prepare-native-scout", "environment":environment,
        "start":"2026-01-01T00:00:00Z", "end":"2026-01-02T00:00:00Z", "max_seconds":60
    }));
    let action = &prepared["action"];
    assert_eq!(action["executes_searches"], false);
    assert_eq!(action["authorization_required"], true);
    assert_eq!(action["arguments"]["repository"], "search-all");
    assert_eq!(action["request"]["environment"], environment);
    assert_eq!(action["request"]["scout_repository"], "search-all");
    assert_eq!(action["request"]["scout_only"], true);
    assert_eq!(action["request"]["depth"], "sources-only");
    assert_eq!(action["request"]["census"], true);
    assert_eq!(action["request"]["sources"], json!([]));
    assert_eq!(action["request"]["max_queries"], 1);
    assert_eq!(action["request"]["max_seconds"], 60);
    assert_eq!(prepared["status"]["discovery_runs"], json!([]));
    assert_eq!(prepared["status"]["scouting"], "pending");
}

fn scout_request() -> DiscoverRequest {
    serde_json::from_value(json!({
        "schema_version":1,
        "environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"analyst-view"},
        "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z",
        "census":true,"depth":"sources-only","scout_only":true,"scout_repository":"search-all",
        "max_queries":1,"max_seconds":60
    })).unwrap()
}

#[derive(Default)]
struct CensusBackend {
    rows: Vec<Value>,
    started: usize,
    stopped: usize,
    fail_cleanup: bool,
    last_census: bool,
}

impl SearchBackend for CensusBackend {
    fn start(
        &mut self,
        repository: &str,
        query: &str,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        assert_eq!(repository, "search-all");
        self.last_census = query == cqlmatic::inventory::SCOUT_QUERY;
        assert!(
            self.last_census || query.ends_with("| count(as=events)"),
            "{query}"
        );
        self.started += 1;
        Ok(format!("native-scout-{}", self.started))
    }

    fn poll(&mut self, repository: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
        assert_eq!(repository, "search-all");
        let rows = if self.last_census {
            self.rows.clone()
        } else {
            vec![json!({"events":1})]
        };
        Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":rows}))
    }

    fn stop(&mut self, repository: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        assert_eq!(repository, "search-all");
        self.stopped += 1;
        if self.fail_cleanup {
            return Err(Diagnostic::error(
                "SYNTHETIC_CLEANUP",
                "Cleanup did not complete.",
            ));
        }
        Ok(())
    }
}

fn census_rows(count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| json!({"#repo":format!("source-{index}"),"#type":"events","events":1}))
        .collect()
}

#[test]
fn native_scout_only_accepts_101_sources_without_expansion_or_pack_activation() {
    let request = scout_request();
    let plan = discovery::initial_plan(&request).unwrap();
    assert_eq!(plan["deferred_stages"], json!([]));
    assert_eq!(plan["searches"]["expected_high"], 1);
    let mut backend = CensusBackend {
        rows: census_rows(101),
        ..Default::default()
    };
    let (pack, report) = discovery::execute(&request, &mut backend);
    assert!(pack.is_none());
    assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
    assert!(!report.active_pack_updated);
    assert_eq!(report.captures.len(), 1);
    assert_eq!(report.captures[0].receipt.events.len(), 101);
    assert_eq!(report.environment, request.environment);
    assert_eq!((backend.started, backend.stopped), (1, 1));
    let capture = &report.captures[0];
    let answered = [(
        discovery::probe_id(request.repository(), &capture.probe),
        capture.receipt.events.clone(),
    )]
    .into();
    assert!(discovery::frontier(&request, &answered).unwrap().is_empty());

    let mut ordinary = request.clone();
    ordinary.scout_only = false;
    ordinary.scout_repository = None;
    let ordinary_answered = [(
        discovery::probe_id(ordinary.repository(), &capture.probe),
        capture.receipt.events.clone(),
    )]
    .into();
    assert!(
        discovery::frontier(&ordinary, &ordinary_answered)
            .unwrap_err()
            .message
            .contains("100 sources")
    );
}

#[test]
fn native_scout_only_rejects_empty_malformed_and_capped_censuses() {
    let request = scout_request();
    for rows in [
        vec![],
        vec![json!({"#repo":7,"#type":"events","events":1})],
        vec![json!({"#repo":"synthetic","events":-1})],
        census_rows(10_000),
    ] {
        let mut backend = CensusBackend {
            rows,
            ..Default::default()
        };
        let (pack, report) = discovery::execute(&request, &mut backend);
        assert!(pack.is_none());
        assert_eq!(report.status, "error");
        assert!(!report.diagnostics.is_empty());
        assert_eq!((backend.started, backend.stopped), (1, 1));
    }
    let mut backend = CensusBackend {
        rows: census_rows(9_999),
        ..Default::default()
    };
    let (pack, report) = discovery::execute(&request, &mut backend);
    assert!(pack.is_none());
    assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
    assert_eq!((backend.started, backend.stopped), (1, 1));
}

#[test]
fn native_scout_only_preserves_failed_cleanup_and_never_repeats_the_call() {
    let mut backend = CensusBackend {
        rows: census_rows(1),
        fail_cleanup: true,
        ..Default::default()
    };
    let (pack, report) = discovery::execute(&scout_request(), &mut backend);
    assert!(pack.is_none());
    assert_eq!(report.status, "error");
    assert_eq!(report.captures[0].receipt.cleanup, "unconfirmed");
    assert_eq!((backend.started, backend.stopped), (1, 1));
}

#[test]
fn native_scout_request_rejects_broader_or_narrower_execution() {
    let base = serde_json::to_value(scout_request()).unwrap();
    for (key, replacement) in [
        ("scout_only", json!(false)),
        ("scout_repository", json!("analyst-view")),
        ("census", json!(false)),
        ("depth", json!("full")),
        ("sources", json!([{"repo":"source-0"}])),
        ("max_queries", json!(2)),
        ("max_seconds", json!(601)),
        ("partial_listing", json!(true)),
        ("skip_conflicts", json!(true)),
        ("value_fields", json!(["user"])),
    ] {
        let mut value = base.clone();
        value[key] = replacement;
        let request: DiscoverRequest = serde_json::from_value(value).unwrap();
        assert!(discovery::validate_request(&request).is_err(), "{key}");
    }
}

#[test]
fn native_scout_only_refuses_both_relay_initialization_paths() {
    let dir = Temp::new();
    let state = dir.0.join("state.json");
    let pack = dir.0.join("pack.json");
    let receipt = dir.0.join("receipt.json");
    assert_eq!(
        mcp::init(scout_request(), &state, &pack, &receipt)
            .unwrap_err()
            .code,
        "DISCOVERY_TRANSPORT"
    );
    assert_eq!(
        mcp::init_resumable(
            scout_request(),
            &state,
            &pack,
            &receipt,
            mcp::Transport::Mcp
        )
        .unwrap_err()
        .code,
        "DISCOVERY_TRANSPORT"
    );
    assert!(!state.exists());
    assert!(!pack.exists());
    assert!(!receipt.exists());
}

struct AmbiguousStart(usize);

impl SearchBackend for AmbiguousStart {
    fn start(
        &mut self,
        repository: &str,
        _: &str,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        assert_eq!(repository, "search-all");
        self.0 += 1;
        Err(Diagnostic::error(
            "HTTP_START_AMBIGUOUS",
            "The start response was lost.",
        ))
    }
    fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
        panic!("An uncertain start has no known job to poll")
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        panic!("An uncertain start has no known job to stop")
    }
}

#[test]
fn ambiguous_native_scout_stays_pending_and_is_not_dispatched_again() {
    let dir = Temp::new();
    let state = dir.0.join("scout.json");
    mcp::init_resumable(
        scout_request(),
        &state,
        &dir.0.join("pack.json"),
        &dir.0.join("receipt.json"),
        mcp::Transport::Native,
    )
    .unwrap();
    let mut backend = AmbiguousStart(0);
    let first = mcp::run_native(&state, &mut backend).unwrap();
    assert_eq!(first.status, "cleanup-pending");
    assert_eq!(backend.0, 1);
    let second = mcp::run_native(&state, &mut backend).unwrap();
    assert_eq!(second.status, "cleanup-pending");
    assert_eq!(backend.0, 1);
    assert!(VerifiedNativeScout::verify(&fs::read(state).unwrap()).is_err());
    assert!(!dir.0.join("pack.json").exists());
}

fn native_checkpoint(dir: &Temp, request: DiscoverRequest, rows: Vec<Value>) -> PathBuf {
    let scratch = dir.0.join("native-run");
    fs::create_dir(&scratch).unwrap();
    let checkpoint = scratch.join("state.json");
    mcp::init_resumable(
        request,
        &checkpoint,
        &scratch.join("pack.json"),
        &scratch.join("receipt.json"),
        mcp::Transport::Native,
    )
    .unwrap();
    let mut backend = CensusBackend {
        rows,
        ..Default::default()
    };
    let output = mcp::run_native(&checkpoint, &mut backend).unwrap();
    assert!(
        matches!(output.status, "complete" | "no-change"),
        "{:?}",
        output.diagnostics
    );
    checkpoint
}

#[test]
fn a_completed_native_census_is_adopted_offline_and_survives_scratch_removal() {
    let dir = Temp::new();
    let mut request = scout_request();
    request.scout_only = false;
    request.scout_repository = None;
    request.environment.view = "search-all".into();
    request.max_queries = 2;
    let environment = serde_json::to_value(&request.environment).unwrap();
    let checkpoint = native_checkpoint(&dir, request, census_rows(1));
    let original = fs::read(&checkpoint).unwrap();
    dir.action(
        json!({"kind":"confirm-target","environment":environment,"scope":"full-environment",
        "context":"Synthetic inventory","expected_sources":[]}),
    );
    let imported = dir.action(json!({"kind":"import-native-scout","proof_file":checkpoint}));
    assert_eq!(imported["action"]["executes_searches"], false);
    assert_eq!(imported["status"]["scouting"], "done");
    assert_eq!(imported["status"]["full_map_complete"], false);
    assert_ne!(imported["status"]["sources"][0]["measurements"], "done");
    assert_eq!(
        imported["status"]["scouting_evidence"][0]["native_provenance"]["mode"],
        "native"
    );
    assert_eq!(
        imported["status"]["scouting_evidence"][0]["native_provenance"]["cleanup"],
        "confirmed"
    );
    assert_eq!(imported["status"]["discovery_runs"], json!([]));
    assert_eq!(fs::read(&checkpoint).unwrap(), original);
    let again = dir.action(json!({"kind":"import-native-scout","proof_file":checkpoint}));
    assert_eq!(again["action"]["already_imported"], true);
    assert_eq!(
        again["status"]["scouting_evidence"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let reformatted = dir.0.join("equivalent-proof.json");
    let proof_value: Value = serde_json::from_slice(&original).unwrap();
    fs::write(&reformatted, serde_json::to_vec(&proof_value).unwrap()).unwrap();
    let equivalent = dir.action(json!({"kind":"import-native-scout","proof_file":reformatted}));
    assert_eq!(equivalent["action"]["already_imported"], true);
    assert_eq!(
        equivalent["status"]["scouting_evidence"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    fs::remove_dir_all(checkpoint.parent().unwrap()).unwrap();
    let status = dir.status();
    assert!(status.status.success(), "{status:?}");
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["scouting"], "done");
    let reconciled = dir.action(json!({"kind":"reconcile","reviewed_at":discovery::timestamp()}));
    assert_eq!(reconciled["status"]["full_map_complete"], false);
    assert_eq!(reconciled["status"]["reconciliation"], "done");
    dir.action(json!({"kind":"prune","dry_run":false,"keep_last":0,"include_failed":true}));
    assert!(dir.status().status.success());
    let saved: Value =
        serde_json::from_slice(&fs::read(dir.0.join("inventory/state.json")).unwrap()).unwrap();
    let retained = saved["scouting"][0]["native_proof"]["path"]
        .as_str()
        .unwrap();
    fs::write(retained, b"damaged proof").unwrap();
    let corrupt = dir.status();
    assert_eq!(corrupt.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&corrupt.stderr).contains("native scout snapshot digest"));
}

#[test]
fn batch_rejects_missing_retained_native_scout_proof_atomically() {
    assert_batch_rejects_invalid_native_scout_proof(true);
}

#[test]
fn batch_rejects_truncated_retained_native_scout_proof_atomically() {
    assert_batch_rejects_invalid_native_scout_proof(false);
}

fn assert_batch_rejects_invalid_native_scout_proof(missing: bool) {
    let dir = Temp::new();
    let request = scout_request();
    let environment = serde_json::to_value(&request.environment).unwrap();
    let checkpoint = native_checkpoint(&dir, request, census_rows(1));
    dir.action(json!({"kind":"confirm-target","environment":environment,
        "scope":"full-environment","context":"Synthetic inventory","expected_sources":[]}));
    let imported = dir.action(json!({"kind":"import-native-scout","proof_file":checkpoint}));
    let review = |purpose: &str| {
        json!({"kind":"review-source",
        "source_id":imported["status"]["sources"][0]["source_id"],
        "purpose":purpose,"data_model":"Synthetic records",
        "reviewed_at":"2026-01-03T00:00:00Z","evidence":"Synthetic review"})
    };
    let reconcile = json!({"kind":"reconcile","reviewed_at":"2026-01-03T00:00:00Z"});
    let control = dir.action(json!({"kind":"batch","actions":[review("Control"),reconcile]}));
    assert_eq!(control["action"]["commit"], "committed");
    assert_eq!(control["status"]["scouting"], "done");
    let state = dir.0.join("inventory/state.json");
    let before = fs::read(&state).unwrap();
    let saved: Value = serde_json::from_slice(&before).unwrap();
    let proof = saved["scouting"][0]["native_proof"]["path"]
        .as_str()
        .unwrap();
    if missing {
        fs::remove_file(proof).unwrap();
    } else {
        fs::write(proof, b"{").unwrap();
    }
    let single = dir.send(review("Updated"));
    let status = dir.status();
    assert_eq!(single.status.code(), Some(2), "{single:?}");
    assert_eq!(status.status.code(), Some(2), "{status:?}");
    let diagnostic: Value = serde_json::from_slice(&single.stderr).unwrap();
    let status_diagnostic: Value = serde_json::from_slice(&status.stderr).unwrap();
    assert_eq!(diagnostic, status_diagnostic);
    let output = dir.send(json!({"kind":"batch","actions":[review("Updated"),reconcile]}));
    assert_eq!(
        output.status.code(),
        Some(2),
        "batch must reject invalid retained proof"
    );
    assert!(output.stdout.is_empty(), "{output:?}");
    let batch_diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(batch_diagnostic, diagnostic);
    assert_eq!(fs::read(&state).unwrap(), before);
}

#[test]
fn retained_native_scout_matches_relay_and_preserves_a_different_pending_plan() {
    let dir = Temp::new();
    let mut request = scout_request();
    request.scout_only = false;
    request.scout_repository = None;
    request.environment.view = "search-all".into();
    request.max_queries = 2;
    let environment = request.environment.clone();
    let checkpoint = native_checkpoint(&dir, request, census_rows(1));
    let bytes = fs::read(&checkpoint).unwrap();
    let verified = VerifiedNativeScout::verify(&bytes).unwrap();
    let proof = verified.proof_reference(checkpoint.to_string_lossy().into_owned());
    let now = discovery::timestamp();
    let source = serde_json::from_value(json!({"repo":"source-0","type":"events"})).unwrap();
    let mut state = InventoryState::new(&now).unwrap();
    state
        .confirm(
            environment.clone(),
            TargetScope::SelectedSources,
            "Synthetic inventory".into(),
            vec![source],
            &now,
        )
        .unwrap();
    let pending = state
        .prepare_scout(
            environment.clone(),
            "2026-01-02T00:00:00Z".into(),
            "2026-01-03T00:00:00Z".into(),
        )
        .unwrap();
    assert!(state.adopt_native_scout(&verified, proof.clone()).unwrap());
    assert_eq!(state.scout_plan.as_ref(), Some(&pending));
    assert!(state.scout_awaiting_capture());
    assert!(!state.adopt_native_scout(&verified, proof.clone()).unwrap());
    assert_eq!(state.scout_plan.as_ref(), Some(&pending));
    assert!(state.scout_awaiting_capture());

    // A retained complete census answers the later full-environment target without a call.
    state
        .confirm(
            environment.clone(),
            TargetScope::FullEnvironment,
            "Synthetic inventory".into(),
            vec![],
            &now,
        )
        .unwrap();
    state
        .prepare_scout_with_budget(
            environment.clone(),
            "2026-01-01T00:00:00Z".into(),
            "2026-01-02T00:00:00Z".into(),
            Some(60),
        )
        .unwrap();
    assert!(!state.adopt_native_scout(&verified, proof).unwrap());
    assert!(!state.scout_awaiting_capture());
    let native_status = inventory::assess(&state, &[]).unwrap();
    assert!(!native_status.full_map_complete);
    assert_eq!(native_status.scouting, inventory::Progress::Done);
    assert_ne!(
        native_status.sources[0].measurements,
        inventory::Progress::Done
    );

    let scout = &state.scouting[0];
    let mut relay = InventoryState::new(&now).unwrap();
    relay
        .confirm(
            environment.clone(),
            TargetScope::FullEnvironment,
            "Synthetic inventory".into(),
            vec![],
            &now,
        )
        .unwrap();
    let plan = relay
        .prepare_scout(
            environment,
            scout.plan.arguments.start.clone(),
            scout.plan.arguments.end.clone(),
        )
        .unwrap();
    relay
        .import_scout(
            plan.arguments,
            &scout.snapshot.bytes().unwrap(),
            &scout.snapshot.retrieved_at,
        )
        .unwrap();
    let relay_status = inventory::assess(&relay, &[]).unwrap();
    assert_eq!(native_status.scouting, relay_status.scouting);
    assert_eq!(
        native_status.full_map_complete,
        relay_status.full_map_complete
    );
    assert_eq!(
        native_status.sources[0].selectors,
        relay_status.sources[0].selectors
    );
    assert_eq!(
        native_status.sources[0].scouted_events,
        relay_status.sources[0].scouted_events
    );
    assert_eq!(
        native_status.sources[0].measurements,
        relay_status.sources[0].measurements
    );
    assert!(relay.scouting[0].native_proof.is_none());

    let mut other = state.target.as_ref().unwrap().environment.clone();
    other.view = "another-view".into();
    let mut mismatched = InventoryState::new(&now).unwrap();
    mismatched
        .confirm(
            other,
            TargetScope::FullEnvironment,
            "Synthetic inventory".into(),
            vec![],
            &now,
        )
        .unwrap();
    let before = mismatched.evidence_digest().unwrap();
    assert!(
        mismatched
            .adopt_native_scout(
                &verified,
                verified.proof_reference(checkpoint.to_string_lossy().into_owned())
            )
            .is_err()
    );
    assert_eq!(mismatched.evidence_digest().unwrap(), before);
}

#[test]
fn named_view_native_scout_checkpoint_finishes_once_without_a_pack_and_is_adopted() {
    let dir = Temp::new();
    let request = scout_request();
    let environment = serde_json::to_value(&request.environment).unwrap();
    let checkpoint = native_checkpoint(&dir, request, census_rows(101));
    assert!(!checkpoint.parent().unwrap().join("pack.json").exists());
    let saved = fs::read(&checkpoint).unwrap();
    let mut backend = CensusBackend::default();
    let reopened = mcp::run_native(&checkpoint, &mut backend).unwrap();
    assert!(
        matches!(reopened.status, "complete" | "no-change"),
        "{:?}",
        reopened.diagnostics
    );
    assert_eq!((backend.started, backend.stopped), (0, 0));
    assert_eq!(fs::read(&checkpoint).unwrap(), saved);
    dir.action(
        json!({"kind":"confirm-target","environment":environment,"scope":"full-environment",
        "context":"Synthetic inventory","expected_sources":[]}),
    );
    let imported = dir.action(json!({"kind":"import-native-scout","proof_file":checkpoint}));
    assert_eq!(imported["status"]["environment"], environment);
    assert_eq!(
        imported["status"]["scouting_evidence"][0]["plan"]["arguments"]["repository"],
        "search-all"
    );
    assert_eq!(imported["status"]["sources"].as_array().unwrap().len(), 101);
    assert_eq!(imported["status"]["full_map_complete"], false);
    assert!(
        imported["status"]["sources"]
            .as_array()
            .unwrap()
            .iter()
            .all(|source| source["measurements"] != "done")
    );
    let retained = dir.action(
        json!({"kind":"prepare-native-scout","environment":environment,
        "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","max_seconds":60}),
    );
    assert_eq!(retained["action"]["retained"], true);
    assert_eq!(retained["action"]["authorization_required"], false);
    assert_eq!(retained["action"]["executes_searches"], false);
}

#[test]
fn a_bound_one_shot_native_scout_retains_api_provenance_and_rejects_delegated_cleanup() {
    let request = scout_request();
    let mut backend = CensusBackend {
        rows: census_rows(101),
        ..Default::default()
    };
    let (pack, mut report) = mcp::execute_native_one_shot(&request, &mut backend);
    assert!(pack.is_none());
    assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
    mcp::bind_native_one_shot(&mut report, None, None).unwrap();
    let bytes = serde_json::to_vec(&report).unwrap();
    let verified = VerifiedNativeScout::verify(&bytes).unwrap();
    let now = discovery::timestamp();
    let mut state = InventoryState::new(&now).unwrap();
    state
        .confirm(
            request.environment,
            TargetScope::FullEnvironment,
            "Synthetic inventory".into(),
            vec![],
            &now,
        )
        .unwrap();
    state
        .adopt_native_scout(
            &verified,
            verified.proof_reference("retained-proof.json".into()),
        )
        .unwrap();
    assert_eq!(state.sources.len(), 101);
    assert!(state.packs.is_empty());
    assert!(state.discovery_runs.is_empty());
    assert_eq!(state.scouting[0].rows, 101);
    assert_eq!((backend.started, backend.stopped), (1, 1));
    report.captures[0].receipt.cleanup = "delegated".into();
    assert!(VerifiedNativeScout::verify(&serde_json::to_vec(&report).unwrap()).is_err());
}
