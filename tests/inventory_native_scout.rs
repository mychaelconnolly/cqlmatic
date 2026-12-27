#[path = "support/cli.rs"]
mod cli_support;

#[path = "support/earlier_release.rs"]
mod earlier_release;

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
        cli_support::command_in(&self.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.0.join("inventory/state.json"))
            .arg("--request")
            .arg(request)
            .output()
            .unwrap()
    }

    fn status(&self) -> std::process::Output {
        cli_support::command_in(&self.0)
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

fn native_scout_action(environment: &Value) -> Value {
    json!({"kind":"prepare-native-scout","environment":environment,
        "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","max_seconds":60})
}

fn confirm_action(environment: &Value) -> Value {
    json!({"kind":"confirm-target","environment":environment,"scope":"full-environment",
        "context":"Synthetic inventory","expected_sources":[]})
}

fn refused(output: std::process::Output) -> String {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert!(
        matches!(
            diagnostic["code"].as_str(),
            Some("INVENTORY_INPUT" | "INVENTORY_EVIDENCE")
        ),
        "{diagnostic}"
    );
    diagnostic["message"].as_str().unwrap().into()
}

#[test]
fn a_native_scout_finds_the_sources_that_confirm_target_then_confirms() {
    let dir = Temp::new();
    let blank = dir.action(json!({"kind":"init"}));
    let next = |reply: &Value| reply["status"]["next_actions"][0].to_string();
    for name in [
        "prepare-scout",
        "import-scout",
        "prepare-native-scout",
        "import-native-scout",
        "before confirm-target",
    ] {
        assert!(next(&blank).contains(name), "{}", next(&blank));
    }
    dir.action(json!({"kind":"set-discovery-mode","mode":"full"}));

    let environment = serde_json::to_value(scout_request().environment).unwrap();
    let mut spelled = environment.clone();
    spelled["tenant"] = json!(format!("{}-AB", "0".repeat(32)));
    let prepared = dir.action(native_scout_action(&spelled));
    assert_eq!(prepared["action"]["request"]["environment"], environment);
    assert_eq!(prepared["status"]["target"], "pending");
    assert!(
        next(&prepared).contains("import-native-scout"),
        "{prepared}"
    );

    let request = serde_json::from_value(prepared["action"]["request"].clone()).unwrap();
    let checkpoint = native_checkpoint(&dir, request, census_rows(2));
    let import = json!({"kind":"import-native-scout","proof_file":checkpoint});
    let imported = dir.action(import.clone());
    assert_eq!(imported["status"]["scouting"], "done");
    assert_eq!(imported["status"]["target"], "pending");
    let sources = imported["status"]["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 2);
    assert!(sources.iter().all(|source| source["expected"] == false));
    assert!(next(&imported).contains("confirm-target"), "{imported}");
    assert_eq!(dir.action(import)["action"]["already_imported"], true);
    assert!(dir.status().status.success());

    let mut elsewhere = environment.clone();
    elsewhere["view"] = json!("another-view");
    let state = dir.0.join("inventory/state.json");
    let before = fs::read(&state).unwrap();
    refused(dir.send(confirm_action(&elsewhere)));
    refused(dir.send(native_scout_action(&elsewhere)));
    assert_eq!(fs::read(&state).unwrap(), before);

    let confirmed = dir.action(confirm_action(&spelled));
    assert_eq!(confirmed["status"]["target"], "done");
    assert_eq!(confirmed["status"]["environment"], environment);
    let sources = confirmed["status"]["sources"].as_array().unwrap();
    assert!(sources.iter().all(|source| source["expected"] == true));
}

#[test]
fn a_native_scout_of_another_environment_is_refused_before_and_after_confirmation() {
    let dir = Temp::new();
    let environment = serde_json::to_value(scout_request().environment).unwrap();
    let mut elsewhere = environment.clone();
    elsewhere["view"] = json!("another-view");
    let checkpoint = native_checkpoint(&dir, scout_request(), census_rows(1));
    let import = json!({"kind":"import-native-scout","proof_file":checkpoint});
    let state = dir.0.join("inventory/state.json");

    // The prepared scout already names the environment that confirm-target will accept.
    for kind in ["prepare-native-scout", "prepare-scout"] {
        let mut prepare = native_scout_action(&elsewhere);
        prepare["kind"] = json!(kind);
        dir.action(prepare);
        let before = fs::read(&state).unwrap();
        let message = refused(dir.send(import.clone()));
        assert!(message.contains("prepared scout"), "{message}");
        assert_eq!(fs::read(&state).unwrap(), before);
    }
    dir.action(native_scout_action(&environment));
    dir.action(import.clone());

    // A saved scout cannot be prepared again for another environment, so only a new state helps.
    let mut request = scout_request();
    request.environment.view = "another-view".into();
    let elsewhere_run = Temp::new();
    let checkpoint = native_checkpoint(&elsewhere_run, request, census_rows(1));
    let other = json!({"kind":"import-native-scout","proof_file":checkpoint});
    let before = fs::read(&state).unwrap();
    let message = refused(dir.send(other));
    assert!(message.contains("Start a new state"), "{message}");
    assert_eq!(fs::read(&state).unwrap(), before);
    dir.action(confirm_action(&environment));

    let confirmed = Temp::new();
    confirmed.action(confirm_action(&elsewhere));
    let state = confirmed.0.join("inventory/state.json");
    let before = fs::read(&state).unwrap();
    let message = refused(confirmed.send(import));
    assert!(message.contains("different confirmed cloud"), "{message}");
    refused(confirmed.send(native_scout_action(&environment)));
    assert_eq!(fs::read(&state).unwrap(), before);
    confirmed.action(native_scout_action(&elsewhere));
}

#[test]
fn a_native_scout_without_a_prepared_request_sets_the_environment_to_confirm() {
    let dir = Temp::new();
    dir.action(json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}));
    let environment = serde_json::to_value(scout_request().environment).unwrap();
    let message = refused(dir.send(native_scout_action(&environment)));
    assert!(message.contains("Full discovery mode"), "{message}");
    let checkpoint = native_checkpoint(&dir, scout_request(), census_rows(1));
    let imported = dir.action(json!({"kind":"import-native-scout","proof_file":checkpoint}));
    assert_eq!(imported["status"]["discovery_mode"], "quick");
    let mut elsewhere = environment.clone();
    elsewhere["cloud"] = json!("eu1");
    refused(dir.send(confirm_action(&elsewhere)));
    dir.action(
        json!({"kind":"confirm-target","environment":environment,"scope":"selected-sources",
        "context":"Synthetic inventory","expected_sources":[imported["status"]["sources"][0]["selectors"]]}),
    );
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
            self.last_census || query.contains("| stats([count(as=events), groupBy([#repo.cid]"),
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

#[test]
fn native_scout_cleanup_status_and_reopen_report_no_change_and_import_native_scout() {
    let dir = Temp::new();
    let request = scout_request();
    let environment = serde_json::to_value(&request.environment).unwrap();
    let checkpoint = native_checkpoint(&dir, request, census_rows(3));
    let pack_path = checkpoint.parent().unwrap().join("pack.json");
    assert!(!pack_path.exists());
    let saved_bytes = fs::read(&checkpoint).unwrap();
    let saved_json: Value = serde_json::from_slice(&saved_bytes).unwrap();
    assert_eq!(saved_json["status"], "activated");
    assert!(saved_json.get("no_change").is_some());
    assert!(saved_json.get("activation").is_none());
    assert!(saved_json.get("pack_sha256").is_none());

    let lib_status = mcp::native_cleanup_status(&checkpoint).unwrap();
    let cli_out = cli_support::command_in(&dir.0)
        .args(["env", "discover", "--execute", "--state"])
        .arg(&checkpoint)
        .arg("--cleanup-status")
        .output()
        .unwrap();
    assert_eq!(cli_out.status.code(), Some(0), "{cli_out:?}");
    assert!(cli_out.stderr.is_empty());
    let cli_status: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(cli_status["status"], "activated");
    assert_eq!(cli_status["completion_outcome"], "scout-only-no-change");
    assert_eq!(cli_status["active_pack_updated"], false);
    assert_eq!(cli_status["redacted"], true);
    assert_eq!(cli_status["cleanup_summary"]["pending_total"], 0);
    assert_eq!(cli_status["status"], lib_status["status"]);
    assert_eq!(
        cli_status["completion_outcome"],
        lib_status["completion_outcome"]
    );
    assert_eq!(
        cli_status["active_pack_updated"],
        lib_status["active_pack_updated"]
    );
    assert_eq!(cli_status["next_action"], lib_status["next_action"]);
    let next_action = cli_status["next_action"].as_str().unwrap();
    assert!(next_action.contains("import-native-scout"), "{next_action}");
    assert!(
        next_action.contains("no active pack change"),
        "{next_action}"
    );
    assert!(
        !next_action.contains("activated its output pack"),
        "{next_action}"
    );
    assert!(!next_action.contains("--resume"), "{next_action}");

    // Reopening the completed scout checkpoint via CLI without credentials reports no-change,
    // leaves bytes intact, and creates no pack.
    for extra in [&[][..], &["--resume"][..]] {
        let reopen_out = cli_support::command_in(&dir.0)
            .args(["env", "discover", "--execute", "--state"])
            .arg(&checkpoint)
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(
            reopen_out.status.code(),
            Some(0),
            "{extra:?}: {reopen_out:?}"
        );
        assert!(reopen_out.stderr.is_empty());
        let reopen_json: Value = serde_json::from_slice(&reopen_out.stdout).unwrap();
        assert_eq!(reopen_json["status"], "no-change");
        assert_eq!(reopen_json["active_pack_updated"], false);
        assert_eq!(reopen_json["probes"], json!([]));
        assert_eq!(reopen_json["diagnostics"], json!([]));
    }
    assert!(!pack_path.exists());
    assert_eq!(fs::read(&checkpoint).unwrap(), saved_bytes);

    // Proof binding remains intact for import-native-scout after inspections and reopens.
    dir.action(json!({
        "kind": "confirm-target",
        "environment": environment,
        "scope": "full-environment",
        "context": "Synthetic inventory",
        "expected_sources": []
    }));
    let imported = dir.action(json!({"kind": "import-native-scout", "proof_file": checkpoint}));
    assert_eq!(imported["status"]["scouting"], "done");
    assert_eq!(imported["status"]["sources"].as_array().unwrap().len(), 3);

    // Earlier-producer (0.1.19) scout-only checkpoint stays read-only, never claims pack
    // activation or recommends --resume, and preserves scout-only-no-change outcome.
    let mut old_scout: Value = serde_json::from_slice(&saved_bytes).unwrap();
    earlier_release::relabel(&mut old_scout, "0.1.19", "bounded-discovery-v6");
    let old_path = checkpoint.parent().unwrap().join("old-scout-state.json");
    fs::write(&old_path, serde_json::to_vec(&old_scout).unwrap()).unwrap();
    let old_status = mcp::native_cleanup_status(&old_path).unwrap();
    assert_eq!(old_status["resumable_by_this_build"], false);
    assert_eq!(old_status["status"], "activated");
    assert_eq!(old_status["completion_outcome"], "scout-only-no-change");
    assert_eq!(old_status["active_pack_updated"], false);
    let old_next = old_status["next_action"].as_str().unwrap();
    assert!(old_next.contains("0.1.19"), "{old_next}");
    assert!(old_next.contains("read-only"), "{old_next}");
    assert!(old_next.contains("import-native-scout"), "{old_next}");
    assert!(
        !old_next.contains("activated its output pack"),
        "{old_next}"
    );
    assert!(!old_next.contains("--resume"), "{old_next}");
}

#[test]
fn exhausted_scout_only_pause_never_recommends_unavailable_resume() {
    let dir = Temp::new();
    let state = dir.0.join("scout-exhausted.json");
    mcp::init_resumable(
        scout_request(),
        &state,
        &dir.0.join("pack.json"),
        &dir.0.join("receipt.json"),
        mcp::Transport::Native,
    )
    .unwrap();
    let mut backend = AmbiguousStart(0);
    assert_eq!(
        mcp::run_native(&state, &mut backend).unwrap().status,
        "cleanup-pending"
    );

    let pending_status = mcp::native_cleanup_status(&state).unwrap();
    assert_eq!(pending_status["completion_outcome"], Value::Null);
    assert_eq!(pending_status["active_pack_updated"], false);
    assert_eq!(
        pending_status["cleanup_summary"]["manual_settlement_required"],
        1
    );
    let pending_action = pending_status["next_action"].as_str().unwrap();
    assert!(
        pending_action.contains("--write-lookup"),
        "{pending_action}"
    );
    assert!(
        pending_action.contains("--settle-native"),
        "{pending_action}"
    );
    assert!(
        !pending_action.contains("run `--resume` separately"),
        "{pending_action}"
    );
    assert!(pending_action.contains("unavailable"), "{pending_action}");

    let lookup_path = dir.0.join("scout-lookup.json");
    let summary = mcp::write_native_lookup(&state, &lookup_path).unwrap();
    let guidance = summary.instructions.join(" ");
    assert!(
        !guidance
            .contains("run `cqlmatic env discover --execute --state STATE --resume` separately"),
        "{guidance}"
    );
    assert!(guidance.contains("unavailable"), "{guidance}");

    let lookup: mcp::NativeLookupRecord =
        serde_json::from_slice(&fs::read(&lookup_path).unwrap()).unwrap();
    let b = &lookup.settlement_binding;
    let evidence = mcp::NativeSettlementEvidence {
        schema_version: b.schema_version,
        request_sha256: b.request_sha256.clone(),
        attempt_index: b.attempt_index,
        probe_id: b.probe_id.clone(),
        repository: b.repository.clone(),
        query_sha256: b.query_sha256.clone(),
        start: b.start.clone(),
        end: b.end.clone(),
        dispatched_at: b.dispatched_at.clone(),
        settlement_kind: mcp::NativeSettlementKind::NotStarted,
        provider_correlation: mcp::ProviderCorrelation {
            kind: mcp::ProviderCorrelationKind::RequestTraceId,
            correlation_id: "trace-scout-429".into(),
            job_id: None,
            observed_at: b.dispatched_at.clone(),
            repository: b.repository.clone(),
            query_sha256: b.query_sha256.clone(),
            start: b.start.clone(),
            end: b.end.clone(),
        },
        terminal_record: mcp::NativeTerminalRecord {
            source: mcp::NativeTerminalSource::ProviderRejectionRecord,
            job_id: None,
            http_status: Some(429),
            terminal_state: "rejected".into(),
            recorded_at: discovery::timestamp(),
            provider_record_sha256: cqlmatic::sha256_hex(b"scout-gateway-429"),
            summary: "Provider rejected scout POST before job creation.".into(),
        },
    };
    let evidence_path = dir.0.join("scout-settlement.json");
    fs::write(&evidence_path, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assert_eq!(
        mcp::settle_native(&state, &evidence_path).unwrap().status,
        "paused"
    );

    let paused_status = mcp::native_cleanup_status(&state).unwrap();
    assert_eq!(paused_status["status"], "paused");
    assert_eq!(paused_status["completion_outcome"], Value::Null);
    assert_eq!(paused_status["active_pack_updated"], false);
    assert_eq!(paused_status["cleanup_summary"]["pending_total"], 0);
    let paused_action = paused_status["next_action"].as_str().unwrap();
    assert!(paused_action.contains("attempt budget"), "{paused_action}");
    assert!(paused_action.contains("unavailable"), "{paused_action}");
    assert!(!paused_action.contains("--resume"), "{paused_action}");
}

#[test]
fn native_scout_checks_event_owners_without_printing_member_cids() {
    let dir = Temp::new();
    let member = "eeeeeeeeeeeeeeeeeeeeeeeeeeee7531";
    let request = scout_request();
    dir.action(
        json!({"kind":"prepare-native-scout","environment":request.environment,
        "start":request.start,"end":request.end,"max_seconds":60}),
    );
    let checkpoint = native_checkpoint(
        &dir,
        request,
        vec![json!({"#repo":"example","#type":"pine","#repo.cid":member,"events":4})],
    );
    let receipt = fs::read_to_string(checkpoint.with_file_name("receipt.json")).unwrap();
    assert!(!receipt.contains(member));
    assert!(receipt.contains("DISCOVERY_ACCOUNT") && receipt.contains("7531"));
    let reply = dir.action(json!({"kind":"import-native-scout","proof_file":checkpoint}));
    assert!(!reply.to_string().contains(member));
    assert!(reply["action"].to_string().contains("7531"));
}
