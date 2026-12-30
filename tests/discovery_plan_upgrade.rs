#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/volume_queries.rs"]
mod volume_queries;

use cqlmatic::{
    discovery::DiscoverRequest,
    mcp::{self, Transport},
    network::SearchBackend,
    sha256_hex,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

const EARLIER_PLAN: &str = "bounded-discovery-v2";
/// The plan of 0.1.14, before automatic value samples.
const SAMPLELESS_PLAN: &str = "bounded-discovery-v3";
/// The only release that wrote the sampleless plan.
const SAMPLELESS_PRODUCER: &str = "0.1.14";
/// The plan of 0.1.15, before the volume search listed datasets.
const SEPARATE_VOLUME_PLAN: &str = "bounded-discovery-v4";
/// The only release that wrote the separate-volume plan.
const SEPARATE_VOLUME_PRODUCER: &str = "0.1.15";
/// The plan of 0.1.16, before bounded partial listings.
const PREVIOUS_PLAN: &str = "bounded-discovery-v5";
/// The only release that wrote the previous plan.
const PREVIOUS_PRODUCER: &str = "0.1.16";
/// The plan of 0.1.17 through 0.1.20, before listings of up to 20,000 names.
const SHORT_LISTING_PLAN: &str = "bounded-discovery-v6";
/// The last release that wrote the short-listing plan.
const SHORT_LISTING_PRODUCER: &str = "0.1.20";
/// The plan before the current one, in no release: every source was listed over the last 15 minutes
/// first.
const WIDE_LISTING_PLAN: &str = "bounded-discovery-v7";
const PLAN: &str = "bounded-discovery-v8";
const EARLIER_PLANS: [&str; 6] = [
    EARLIER_PLAN,
    SAMPLELESS_PLAN,
    SEPARATE_VOLUME_PLAN,
    PREVIOUS_PLAN,
    SHORT_LISTING_PLAN,
    WIDE_LISTING_PLAN,
];
const EARLIER_PLAN_REFUSAL: &str = "Discovery checkpoint was prepared under an earlier discovery plan; this build can inspect it but not continue it. Preserve the inventory and checkpoint files.";

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-plan-upgrade-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn environment() -> Value {
    json!({"cloud":"us1","tenant":"00000000000000000000000000000000","view":"search-all"})
}
fn state(dir: &Path) -> PathBuf {
    dir.join("workflow").join("state.json")
}
fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn write(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}
fn inventory(dir: &Path, action: Value) -> Output {
    let request = dir.join("request.json");
    write(&request, &json!({"schema_version":1,"action":action}));
    cli_support::command_in(dir)
        .args(["env", "inventory", "--json", "--state"])
        .arg(state(dir))
        .arg("--request")
        .arg(request)
        .output()
        .unwrap()
}
fn call(dir: &Path, action: Value) -> Value {
    let output = inventory(dir, action);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn status(dir: &Path) -> Value {
    let output = cli_support::command_in(dir)
        .args(["status", "--json", "--state"])
        .arg(state(dir))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn status_brief(dir: &Path) -> Value {
    let output = cli_support::command_in(dir)
        .args(["status", "--json", "--brief", "--state"])
        .arg(state(dir))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn fixture(dir: &Path, name: &str, value: Value) -> String {
    let path = dir.join(name);
    write(&path, &value);
    path.to_string_lossy().into_owned()
}
fn confirm(dir: &Path) {
    call(
        dir,
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}),
    );
    call(
        dir,
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources","context":"Synthetic discovery target","expected_sources":[{"type":"synthetic"}]}),
    );
}
fn prepare_request(max_queries: u32) -> Value {
    json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","max_queries":max_queries,"max_seconds":120})
}
fn checkpoint(dir: &Path, index: usize) -> PathBuf {
    PathBuf::from(
        read(&state(dir))["discovery_runs"][index]["state_path"]
            .as_str()
            .unwrap(),
    )
}
fn runs(dir: &Path) -> usize {
    read(&state(dir))["discovery_runs"]
        .as_array()
        .unwrap()
        .len()
}

/// The last release that wrote `plan`, where only earlier releases did.
fn producer(plan: &str) -> Option<&'static str> {
    match plan {
        SAMPLELESS_PLAN => Some(SAMPLELESS_PRODUCER),
        SEPARATE_VOLUME_PLAN => Some(SEPARATE_VOLUME_PRODUCER),
        PREVIOUS_PLAN => Some(PREVIOUS_PRODUCER),
        SHORT_LISTING_PLAN => Some(SHORT_LISTING_PRODUCER),
        WIDE_LISTING_PLAN => Some(env!("CARGO_PKG_VERSION")),
        _ => None,
    }
}

/// What a lifecycle step answers for a checkpoint under an earlier `plan`. A plan that another
/// release wrote names that release; one carrying this build's own version names the plan.
fn refusal(plan: &str) -> String {
    match producer(plan) {
        Some(producer) if producer != env!("CARGO_PKG_VERSION") => format!(
            "Discovery checkpoint was written by CQLmatic {producer}, but this build is {}.",
            env!("CARGO_PKG_VERSION")
        ),
        _ => EARLIER_PLAN_REFUSAL.into(),
    }
}

/// The session binding as a reader recomputes it for each plan.
fn binding(checkpoint: &Value) -> String {
    let session = &checkpoint["session"];
    let mut bytes = serde_json::to_vec(&(
        &checkpoint["request_sha256"],
        &checkpoint["created_at"],
        &checkpoint["pack"],
        &checkpoint["receipt"],
        &session["transport"],
        &session["predecessor_sha256"],
    ))
    .unwrap();
    if session["sparse_fieldset_fallback"] == true {
        bytes.extend_from_slice(b"\0sparse-fieldset-fallback-v1");
    }
    if let Some(owner) = session.get("inventory_owner") {
        bytes.extend_from_slice(b"\0inventory-owner-v1\0");
        bytes.extend_from_slice(&serde_json::to_vec(owner).unwrap());
    }
    if checkpoint["discovery_algorithm"] == PLAN {
        bytes.extend_from_slice(b"\0bounded-discovery-v8");
    }
    if checkpoint["discovery_algorithm"] == WIDE_LISTING_PLAN {
        bytes.extend_from_slice(b"\0bounded-discovery-v7");
    }
    if checkpoint["discovery_algorithm"] == SHORT_LISTING_PLAN {
        bytes.extend_from_slice(b"\0bounded-discovery-v6");
    }
    if checkpoint["discovery_algorithm"] == PREVIOUS_PLAN {
        bytes.extend_from_slice(b"\0bounded-discovery-v5");
    }
    if checkpoint["discovery_algorithm"] == SEPARATE_VOLUME_PLAN {
        bytes.extend_from_slice(b"\0bounded-discovery-v4");
    }
    if checkpoint["discovery_algorithm"] == SAMPLELESS_PLAN {
        bytes.extend_from_slice(b"\0bounded-discovery-v3");
    }
    sha256_hex(&bytes)
}

/// Restore the volume searches, label and binding of an earlier plan.
fn as_plan(path: &Path, owned: bool, plan: &str) {
    let mut saved = read(path);
    assert_eq!(saved["discovery_algorithm"], PLAN);
    assert_eq!(saved["session"]["binding_sha256"], json!(binding(&saved)));
    if plan != PLAN {
        volume_queries::restore(&mut saved);
    }
    if !owned {
        saved["session"]
            .as_object_mut()
            .unwrap()
            .remove("inventory_owner");
    }
    saved["discovery_algorithm"] = json!(plan);
    if let Some(producer) = producer(plan) {
        saved["producer_version"] = json!(producer);
    }
    saved["session"]["binding_sha256"] = json!(binding(&saved));
    write(path, &saved);
    mcp::inspect_state(path).unwrap();
}

/// Every file an inventory action could change.
fn snapshot(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let saved = read(&state(dir));
    let mut paths = vec![state(dir)];
    for run in saved["discovery_runs"].as_array().unwrap() {
        for name in ["state_path", "pack_path", "receipt_path"] {
            paths.push(PathBuf::from(run[name].as_str().unwrap()));
        }
    }
    paths
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).ok();
            (path, bytes)
        })
        .collect()
}
fn unchanged(before: &[(PathBuf, Option<Vec<u8>>)], label: &str) {
    for (path, bytes) in before {
        assert!(
            fs::read(path).ok() == *bytes,
            "{label}: changed {}",
            path.display()
        );
    }
}
fn refused(dir: &Path, action: Value) -> Value {
    let output = inventory(dir, action.clone());
    assert_eq!(output.status.code(), Some(2), "{action}: {output:?}");
    serde_json::from_slice(&output.stderr).unwrap()
}

/// Leave the only run of a fresh inventory in the named phase.
fn run_in_phase(dir: &Path, phase: &str) -> PathBuf {
    confirm(dir);
    let prepared = call(dir, prepare_request(4));
    let probe = prepared["action"]["relay"]["probes"][0]["probe_id"].clone();
    match phase {
        "idle" => {}
        "reserved" => {
            call(dir, json!({"kind":"dispatch-discovery","probe_id":probe}));
        }
        "paused" => {
            let reserved = call(dir, json!({"kind":"next-probe"}));
            let file = fixture(
                dir,
                "unusable.json",
                json!({"result":[{"field":"shape-mismatch"}]}),
            );
            let paused = call(
                dir,
                json!({"kind":"next-probe","answer":{"probe_id":reserved["action"]["probe"]["probe_id"],"result_file":file}}),
            );
            assert_eq!(paused["action"]["state"], "paused", "{paused}");
        }
        "activated" | "failed" => {
            let events = if phase == "failed" { 0 } else { 10 };
            call(dir, json!({"kind":"dispatch-discovery","probe_id":probe}));
            let file = fixture(dir, "volume.json", json!({"result":[{"events":events}]}));
            let result = call(
                dir,
                json!({"kind":"discovery-step","answers":[{"probe_id":probe,"result_file":file}]}),
            );
            assert_eq!(
                result["action"]["relay"]["status"],
                if phase == "failed" {
                    "failed"
                } else {
                    "complete"
                },
                "{result}"
            );
        }
        other => panic!("unknown phase {other}"),
    }
    checkpoint(dir, 0)
}

#[test]
fn new_checkpoints_name_the_new_plan_and_commit_it_to_the_binding() {
    let dir = Temp::new();
    let path = run_in_phase(&dir.0, "idle");
    let saved = read(&path);
    assert_eq!(saved["discovery_algorithm"], PLAN);
    assert_eq!(saved["session"]["binding_sha256"], json!(binding(&saved)));
}

#[test]
fn earlier_plan_checkpoints_stay_readable_but_cannot_continue() {
    for (plan, phase) in EARLIER_PLANS
        .into_iter()
        .flat_map(|plan| ["idle", "reserved", "paused"].map(|phase| (plan, phase)))
    {
        let dir = Temp::new();
        let path = run_in_phase(&dir.0, phase);
        as_plan(&path, true, plan);
        let before = snapshot(&dir.0);
        let inspected = mcp::inspect_state(&path).unwrap();
        assert!(
            mcp::require_current_producer(&inspected)
                .unwrap_err()
                .message
                .starts_with(&refusal(plan))
        );
        // Reading an earlier plan reports its own figures and lists no current search.
        let cost = mcp::cost(&inspected, 0).searches;
        if producer(plan).is_some() {
            assert!(cost.minimum_all_live.is_some(), "{plan} {phase}");
            assert_eq!(mcp::quiet_source_ids(&inspected).unwrap(), Some(vec![]));
        } else {
            assert!(cost.minimum_all_live.is_none(), "{plan} {phase}");
            assert_eq!(mcp::quiet_source_ids(&inspected).unwrap(), None);
        }
        status(&dir.0);
        unchanged(&before, phase);
        let file = fixture(&dir.0, "answer.json", json!({"result":[{"events":10}]}));
        let probe = read(&path)["session"]["attempts"]
            .as_array()
            .unwrap()
            .first()
            .map_or(json!("p-unreserved"), |attempt| {
                json!(cqlmatic::discovery::probe_id(
                    "search-all",
                    &serde_json::from_value(attempt["probe"].clone()).unwrap()
                ))
            });
        let before = snapshot(&dir.0);
        for action in [
            json!({"kind":"next-probe","run_index":0}),
            json!({"kind":"next-probe","run_index":0,"answer":{"probe_id":probe,"result_file":file}}),
            json!({"kind":"pause-discovery","run_index":0}),
            json!({"kind":"resume-discovery","run_index":0}),
            json!({"kind":"discovery-step","run_index":0}),
            json!({"kind":"discovery-step","run_index":0,"answers":[{"probe_id":probe,"result_file":file}]}),
            json!({"kind":"dispatch-discovery","run_index":0,"probe_id":probe}),
        ] {
            let diagnostic = refused(&dir.0, action.clone());
            assert_eq!(
                diagnostic["code"], "MCP_STATE_PRODUCER",
                "{plan} {phase} {action}"
            );
            assert!(
                diagnostic["message"]
                    .as_str()
                    .unwrap()
                    .contains(&refusal(plan)),
                "{plan} {phase} {action}: {diagnostic}"
            );
            unchanged(&before, &format!("{plan} {phase} {action}"));
        }
    }
}

#[test]
fn activated_earlier_plan_evidence_still_resolves_open_work() {
    for plan in EARLIER_PLANS {
        activated_plan_evidence_resolves_open_work(plan);
    }
}

fn activated_plan_evidence_resolves_open_work(plan: &str) {
    let dir = Temp::new();
    confirm(&dir.0);
    call(
        &dir.0,
        json!({"kind":"record-inventory-hints","environment":environment(),"hints":[{"source":{"type":"new_source"},"fields":[]}]}),
    );
    call(
        &dir.0,
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources","context":"Synthetic discovery target","expected_sources":[{"type":"new_source"}]}),
    );
    let path = {
        let prepared = call(&dir.0, prepare_request(4));
        let probe = prepared["action"]["relay"]["probes"][0]["probe_id"].clone();
        call(
            &dir.0,
            json!({"kind":"dispatch-discovery","probe_id":probe}),
        );
        let file = fixture(&dir.0, "volume.json", json!({"result":[{"events":10}]}));
        call(
            &dir.0,
            json!({"kind":"discovery-step","answers":[{"probe_id":probe,"result_file":file}]}),
        );
        checkpoint(&dir.0, 0)
    };
    let mut saved = read(&state(&dir.0));
    assert_eq!(
        saved["pending_inventory"][0]["resolution"]["kind"],
        "inventoried"
    );
    // Reopen the work so only the earlier-plan run can resolve it.
    saved["pending_inventory"][0]
        .as_object_mut()
        .unwrap()
        .remove("resolution");
    write(&state(&dir.0), &saved);
    as_plan(&path, true, plan);
    let checkpoint_bytes = fs::read(&path).unwrap();
    status(&dir.0);
    call(
        &dir.0,
        json!({"kind":"reconcile","reviewed_at":"2026-01-03T00:00:00Z"}),
    );
    assert_eq!(
        read(&state(&dir.0))["pending_inventory"][0]["resolution"]["kind"],
        "inventoried"
    );
    assert_eq!(fs::read(&path).unwrap(), checkpoint_bytes);
}

#[test]
fn relabelling_a_checkpoint_as_another_plan_fails_its_binding() {
    let plans = [
        EARLIER_PLAN,
        SAMPLELESS_PLAN,
        SEPARATE_VOLUME_PLAN,
        PREVIOUS_PLAN,
        SHORT_LISTING_PLAN,
        WIDE_LISTING_PLAN,
        PLAN,
    ];
    for (from, to) in plans
        .into_iter()
        .flat_map(|from| plans.map(|to| (from, to)))
        .filter(|(from, to)| from != to)
    {
        for owned in [true, false] {
            let dir = Temp::new();
            let path = run_in_phase(&dir.0, "paused");
            as_plan(&path, owned, from);
            let mut saved = read(&path);
            saved["discovery_algorithm"] = json!(to);
            // Name a release that wrote the new label, so only the binding is wrong.
            saved["producer_version"] = json!(producer(to).unwrap_or(env!("CARGO_PKG_VERSION")));
            write(&path, &saved);
            assert_eq!(
                mcp::inspect_state(&path).unwrap_err().code,
                "MCP_STATE_TAMPERED",
                "{from} -> {to}, owned {owned}"
            );
            saved["session"]["binding_sha256"] = json!(binding(&saved));
            write(&path, &saved);
            mcp::inspect_state(&path).unwrap();
        }
    }
    // An unknown plan is a restart, not tampering.
    let dir = Temp::new();
    let path = run_in_phase(&dir.0, "paused");
    let mut saved = read(&path);
    saved["discovery_algorithm"] = json!("bounded-discovery-v9");
    write(&path, &saved);
    assert_eq!(
        mcp::inspect_state(&path).unwrap_err().code,
        "MCP_STATE_RESTART"
    );
}

#[test]
fn an_earlier_producer_cannot_claim_the_new_plan() {
    let dir = Temp::new();
    let path = run_in_phase(&dir.0, "paused");
    let mut saved = read(&path);
    saved["producer_version"] = json!("0.1.12");
    write(&path, &saved);
    assert_eq!(
        mcp::inspect_state(&path).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );
    // Releases that wrote the earlier plan never wrote a later one, each later plan has its own
    // releases, and no other release than this build writes the current plan.
    for (producer, plan) in [
        ("0.1.12", SAMPLELESS_PLAN),
        ("0.1.13", SAMPLELESS_PLAN),
        ("0.1.13", SEPARATE_VOLUME_PLAN),
        ("0.1.13", PREVIOUS_PLAN),
        (SAMPLELESS_PRODUCER, SEPARATE_VOLUME_PLAN),
        (SAMPLELESS_PRODUCER, PREVIOUS_PLAN),
        (SAMPLELESS_PRODUCER, PLAN),
        (SEPARATE_VOLUME_PRODUCER, SAMPLELESS_PLAN),
        (SEPARATE_VOLUME_PRODUCER, PREVIOUS_PLAN),
        (SEPARATE_VOLUME_PRODUCER, PLAN),
        (PREVIOUS_PRODUCER, SAMPLELESS_PLAN),
        (PREVIOUS_PRODUCER, SEPARATE_VOLUME_PLAN),
        (PREVIOUS_PRODUCER, SHORT_LISTING_PLAN),
        (PREVIOUS_PRODUCER, PLAN),
        ("0.1.17", PREVIOUS_PLAN),
        ("0.1.17", WIDE_LISTING_PLAN),
        ("0.1.17", PLAN),
        ("0.1.19", EARLIER_PLAN),
        ("0.1.19", PREVIOUS_PLAN),
        ("0.1.19", WIDE_LISTING_PLAN),
        ("0.1.19", PLAN),
        ("0.1.20", EARLIER_PLAN),
        ("0.1.20", PREVIOUS_PLAN),
        ("0.1.20", WIDE_LISTING_PLAN),
        ("0.1.20", PLAN),
        (env!("CARGO_PKG_VERSION"), SAMPLELESS_PLAN),
        (env!("CARGO_PKG_VERSION"), SEPARATE_VOLUME_PLAN),
        (env!("CARGO_PKG_VERSION"), PREVIOUS_PLAN),
    ] {
        let mut claimed = saved.clone();
        claimed["producer_version"] = json!(producer);
        claimed["discovery_algorithm"] = json!(plan);
        claimed["session"]["binding_sha256"] = json!(binding(&claimed));
        write(&path, &claimed);
        assert_eq!(
            mcp::inspect_state(&path).unwrap_err().code,
            "MCP_STATE_TAMPERED",
            "{producer} {plan}"
        );
    }
    // The same history under the plan that release wrote stays readable.
    saved["discovery_algorithm"] = json!(EARLIER_PLAN);
    saved["session"]["binding_sha256"] = json!(binding(&saved));
    write(&path, &saved);
    assert_eq!(
        mcp::inspect_state(&path).unwrap().producer_version,
        "0.1.12"
    );
}

#[test]
fn preparing_beside_an_unowned_earlier_plan_run_leaves_it_untouched() {
    for (plan, phase) in EARLIER_PLANS
        .into_iter()
        .flat_map(|plan| ["activated", "failed"].map(|phase| (plan, phase)))
    {
        let dir = Temp::new();
        let path = run_in_phase(&dir.0, phase);
        as_plan(&path, false, plan);
        let retained = fs::read(&path).unwrap();
        status(&dir.0);
        call(&dir.0, prepare_request(5));
        assert_eq!(runs(&dir.0), 2, "{phase}");
        assert_eq!(fs::read(&path).unwrap(), retained, "{phase}");
        assert_eq!(read(&checkpoint(&dir.0, 1))["discovery_algorithm"], PLAN);
    }
}

#[test]
fn retained_run_guards_ignore_the_plan() {
    for plan in EARLIER_PLANS {
        retained_run_guards_ignore(plan);
    }
}

fn retained_run_guards_ignore(plan: &str) {
    let dir = Temp::new();
    let path = run_in_phase(&dir.0, "paused");
    as_plan(&path, true, plan);
    let before = snapshot(&dir.0);
    let diagnostic = refused(&dir.0, prepare_request(4));
    assert!(
        diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("An identical discovery request is safely paused"),
        "{diagnostic}"
    );
    unchanged(&before, "identical request");
    assert_eq!(runs(&dir.0), 1);
    let retained = fs::read(&path).unwrap();
    call(&dir.0, prepare_request(5));
    assert_eq!(runs(&dir.0), 2);
    assert_eq!(fs::read(&path).unwrap(), retained);

    for (phase, message) in [
        ("idle", "A retained discovery run is unfinished"),
        (
            "reserved",
            "A retained discovery search has unresolved termination",
        ),
    ] {
        let dir = Temp::new();
        let path = run_in_phase(&dir.0, phase);
        as_plan(&path, true, plan);
        let before = snapshot(&dir.0);
        let diagnostic = refused(&dir.0, prepare_request(5));
        assert!(
            diagnostic["message"].as_str().unwrap().contains(message),
            "{phase}: {diagnostic}"
        );
        unchanged(&before, phase);
    }
}

struct NoSearch;
impl SearchBackend for NoSearch {
    fn start(
        &mut self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<String, cqlmatic::contracts::Diagnostic> {
        panic!("An earlier-plan checkpoint must not start a search")
    }
    fn poll(
        &mut self,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<Value, cqlmatic::contracts::Diagnostic> {
        panic!("An earlier-plan checkpoint must not poll a search")
    }
    fn stop(
        &mut self,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<(), cqlmatic::contracts::Diagnostic> {
        panic!("An earlier-plan checkpoint must not stop a search")
    }
}

#[test]
fn standalone_earlier_plan_checkpoints_refuse_every_lifecycle_step() {
    for (plan, transport) in EARLIER_PLANS
        .into_iter()
        .flat_map(|plan| [Transport::Mcp, Transport::Native].map(|transport| (plan, transport)))
    {
        let dir = Temp::new();
        let request: DiscoverRequest = serde_json::from_value(json!({"schema_version":1,
            "environment":environment(),"start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z",
            "sources":[{"type":"synthetic"}],"depth":"sources-only","max_queries":4,"max_seconds":120}))
        .unwrap();
        let path = dir.0.join("checkpoint.json");
        let initial = mcp::init_resumable(
            request,
            &path,
            &dir.0.join("pack.json"),
            &dir.0.join("receipt.json"),
            transport,
        )
        .unwrap();
        let probe = initial.probes[0]["probe_id"].as_str().unwrap().to_string();
        as_plan(&path, true, plan);
        let retained = fs::read(&path).unwrap();
        let answer = PathBuf::from(fixture(
            &dir.0,
            "answer.json",
            json!({"result":[{"events":10}]}),
        ));
        let outcomes = [
            mcp::step_resumable(&path, &[]).map(|_| ()),
            mcp::step_resumable(&path, &[(probe.clone(), answer)]).map(|_| ()),
            mcp::dispatch(&path, &probe).map(|_| ()),
            mcp::pause(&path).map(|_| ()),
            mcp::resume(&path).map(|_| ()),
            mcp::run_native(&path, &mut NoSearch).map(|_| ()),
        ];
        for outcome in outcomes {
            let diagnostic = outcome.unwrap_err();
            assert_eq!(diagnostic.code, "MCP_STATE_PRODUCER", "{diagnostic:?}");
            assert!(diagnostic.message.starts_with(&refusal(plan)));
        }
        assert_eq!(fs::read(&path).unwrap(), retained);
    }
}

#[test]
fn earlier_plan_status_preserves_failure_and_row_limit_guidance() {
    for plan in EARLIER_PLANS {
        earlier_status_guidance(plan);
    }
}

fn earlier_status_guidance(plan: &str) {
    // 1. Failed zero-volume run retains failed_discovery.code in brief status.
    let dir = Temp::new();
    let path = run_in_phase(&dir.0, "failed");
    let current_brief = status_brief(&dir.0);
    assert_eq!(
        current_brief["failed_discovery"]["code"], "DISCOVERY_EVIDENCE",
        "{current_brief}"
    );
    as_plan(&path, true, plan);
    let retained = fs::read(&path).unwrap();
    let earlier_brief = status_brief(&dir.0);
    assert_eq!(
        earlier_brief["failed_discovery"], current_brief["failed_discovery"],
        "{earlier_brief}"
    );
    assert_eq!(fs::read(&path).unwrap(), retained);

    // 2. A run paused at the row limit of its field listing keeps discovery_row_limit. Earlier
    // plans listed fields without a limit of their own, so a new run over the same window can work.
    let dir = Temp::new();
    call(
        &dir.0,
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-and-fields"}),
    );
    call(
        &dir.0,
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources","context":"Synthetic discovery target","expected_sources":[{"type":"synthetic"}]}),
    );
    call(&dir.0, prepare_request(10));
    let p1 = call(&dir.0, json!({"kind":"next-probe"}))["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_string();
    let f1 = fixture(&dir.0, "vol.json", json!({"result":[{"total":10}]}));
    let p2 = call(
        &dir.0,
        json!({"kind":"next-probe","answer":{"probe_id":p1,"result_file":f1}}),
    )["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_string();
    let rows: Vec<Value> = (0..20_001)
        .map(|i| json!({"field":format!("f{i}")}))
        .collect();
    let f2 = fixture(&dir.0, "fieldset.json", json!({"result":rows}));
    let paused = call(
        &dir.0,
        json!({"kind":"next-probe","answer":{"probe_id":p2,"result_file":f2}}),
    );
    assert_eq!(paused["action"]["state"], "paused", "{paused}");

    let current_brief = status_brief(&dir.0);
    let current_full = status(&dir.0);
    assert_eq!(
        current_brief["discovery_row_limit"]["code"], "SEARCH_ROW_LIMIT",
        "{current_brief}"
    );
    let advice = |full: &Value| {
        full["next_actions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .find(|line| line.contains("10,000-row ceiling"))
            .unwrap()
            .to_owned()
    };
    assert!(advice(&current_full).contains("over a narrower window"));

    let path = checkpoint(&dir.0, 0);
    let mut saved = read(&path);
    let listing = &mut saved["session"]["attempts"][1]["probe"]["query"];
    *listing = json!(
        listing
            .as_str()
            .unwrap()
            .strip_suffix(" | head(20000)")
            .unwrap()
    );
    write(&path, &saved);
    as_plan(&path, true, plan);
    let retained = fs::read(&path).unwrap();
    let earlier_brief = status_brief(&dir.0);
    let earlier_full = status(&dir.0);
    assert_eq!(
        earlier_brief["discovery_row_limit"]["code"],
        "SEARCH_ROW_LIMIT"
    );
    for advice in [
        advice(&earlier_full),
        earlier_brief["discovery_row_limit"]["next_action"]
            .as_str()
            .unwrap()
            .to_owned(),
    ] {
        assert!(advice.contains("Prepare a new discovery run"), "{advice}");
        assert!(advice.contains("The same window can work now"), "{advice}");
        assert!(!advice.contains("narrower"), "{advice}");
    }
    assert_eq!(fs::read(&path).unwrap(), retained);
}

#[test]
fn unrelated_prepare_beside_exhausted_earlier_plan_does_not_replay_it() {
    for plan in EARLIER_PLANS {
        unrelated_prepare_beside_exhausted(plan);
    }
}

fn unrelated_prepare_beside_exhausted(plan: &str) {
    let dir = Temp::new();
    confirm(&dir.0);
    call(&dir.0, prepare_request(1));
    let reserved = call(&dir.0, json!({"kind":"next-probe"}));
    let probe = reserved["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_string();
    let file = fixture(
        &dir.0,
        "unusable.json",
        json!({"result":[{"field":"shape-mismatch"}]}),
    );
    let paused = call(
        &dir.0,
        json!({"kind":"next-probe","answer":{"probe_id":probe,"result_file":file}}),
    );
    assert_eq!(paused["action"]["state"], "paused", "{paused}");
    let path = checkpoint(&dir.0, 0);
    as_plan(&path, true, plan);
    let inspected = mcp::inspect_state(&path).unwrap();
    assert!(!mcp::has_discovery_work_after_resume(&inspected));
    let retained = fs::read(&path).unwrap();
    call(&dir.0, prepare_request(2));
    assert_eq!(runs(&dir.0), 2);
    assert_eq!(fs::read(&path).unwrap(), retained);
}
