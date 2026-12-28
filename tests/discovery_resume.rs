#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::Diagnostic,
    discovery::{self, DiscoverRequest},
    mcp::{self, Transport},
    network::{self, SearchBackend},
    sha256_hex, storage,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

static SIGNAL: Mutex<()> = Mutex::new(());
struct Run {
    directory: PathBuf,
    state: PathBuf,
    pack: PathBuf,
    receipt: PathBuf,
}
impl Run {
    fn new(transport: Transport, max_queries: u32) -> Self {
        let request:DiscoverRequest=serde_json::from_value(json!({"schema_version":1,"environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"synthetic_view"},"start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z","sources":[{"repo":"one"},{"type":"two"}],"depth":"sources-only","max_queries":max_queries,"max_seconds":120})).unwrap();
        Self::with_request(transport, request)
    }
    fn with_request(transport: Transport, request: DiscoverRequest) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "cqlmatic-resume-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let run = Self {
            state: directory.join("state.json"),
            pack: directory.join("pack.json"),
            receipt: directory.join("receipt.json"),
            directory,
        };
        mcp::init_resumable(request, &run.state, &run.pack, &run.receipt, transport).unwrap();
        run
    }
    fn saved(&self) -> Value {
        serde_json::from_slice(&fs::read(&self.state).unwrap()).unwrap()
    }
    fn save(&self, value: &Value) {
        storage::Writer::acquire(&self.state)
            .unwrap()
            .commit_bytes(&serde_json::to_vec(value).unwrap(), 64 * 1024 * 1024)
            .unwrap();
    }
    fn probe(&self) -> String {
        mcp::step_resumable(&self.state, &[]).unwrap().probes[0]["probe_id"]
            .as_str()
            .unwrap()
            .into()
    }
    fn answer(&self, id: &str) -> mcp::StepOutput {
        let path = self.directory.join(format!("{id}.json"));
        fs::write(&path, br#"{"result":[{"events":"10"}]}"#).unwrap();
        mcp::step_resumable(&self.state, &[(id.into(), path)]).unwrap()
    }
}
impl Drop for Run {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[derive(Default)]
struct Fake {
    state: PathBuf,
    starts: Vec<String>,
    polls: usize,
    stops: usize,
    stopped_jobs: Vec<String>,
    fail_stop_job: Option<String>,
    interrupt_stop: Option<String>,
    block_checkpoint: bool,
    restore_checkpoint_on_stop: Option<String>,
    cancel_after: Option<usize>,
    cancel_poll: bool,
    fail_cleanup: bool,
    ambiguous: bool,
    start_diagnostic: Option<&'static str>,
    interrupt_poll: bool,
    reuse_job_id: bool,
    current_retrieval_time: bool,
    answers: std::collections::BTreeMap<String, Vec<Value>>,
}
impl Fake {
    fn for_run(run: &Run) -> Self {
        Self {
            state: run.state.clone(),
            ..Self::default()
        }
    }
}
impl SearchBackend for Fake {
    fn wait_for_cleanup_until(&mut self, _: Instant) -> Result<(), Diagnostic> {
        Err(Diagnostic::error("CANCELLED", "Synthetic interruption"))
    }

    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        let saved: Value = serde_json::from_slice(&fs::read(&self.state).unwrap()).unwrap();
        let attempt = saved["session"]["attempts"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        assert_eq!(attempt["outcome"], "dispatched");
        assert_eq!(attempt["probe"]["query"], query);
        self.starts
            .push(discovery::probe_id_for(view, query, start, end));
        if let Some(code) = self.start_diagnostic {
            return Err(Diagnostic::error(
                code,
                "Synthetic definite preflight rejection",
            ));
        }
        if self.ambiguous {
            return Err(Diagnostic::error(
                "HTTP_START_AMBIGUOUS",
                "Synthetic ambiguous start",
            ));
        }
        Ok(format!(
            "native-job-{}",
            if self.reuse_job_id {
                1
            } else {
                self.starts.len()
            }
        ))
    }
    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        self.polls += 1;
        let saved: Value = serde_json::from_slice(&fs::read(&self.state).unwrap()).unwrap();
        let attempt = saved["session"]["attempts"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        assert_eq!(attempt["job_id"], job);
        assert_eq!(attempt["outcome"], "started");
        if self.interrupt_poll {
            self.interrupt_poll = false;
            panic!("Synthetic interrupted owner after durable job ID");
        }
        if self.cancel_poll {
            self.cancel_poll = false;
            network::CANCELLED.store(true, Ordering::Relaxed);
            return Ok(json!({"done":false,"cancelled":false,"events":[]}));
        }
        let rows = self
            .starts
            .last()
            .and_then(|id| self.answers.get(id))
            .cloned()
            .unwrap_or_else(|| vec![json!({"events":"10"})]);
        Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":rows}))
    }
    fn stop(&mut self, _: &str, job: &str, deadline: Instant) -> Result<(), Diagnostic> {
        assert!(deadline > Instant::now());
        self.stops += 1;
        self.stopped_jobs.push(job.into());
        if self.interrupt_stop.as_deref() == Some(job) {
            self.interrupt_stop = None;
            panic!("Synthetic interrupted cleanup");
        }
        if self.block_checkpoint {
            self.block_checkpoint = false;
            fs::rename(&self.state, self.state.with_extension("saved")).unwrap();
            fs::create_dir(&self.state).unwrap();
        }
        if self.restore_checkpoint_on_stop.as_deref() == Some(job) {
            self.restore_checkpoint_on_stop = None;
            fs::remove_dir(&self.state).unwrap();
            fs::rename(self.state.with_extension("saved"), &self.state).unwrap();
        }
        if self.fail_cleanup || self.fail_stop_job.as_deref() == Some(job) {
            return Err(Diagnostic::error(
                "STOP_DENIED",
                "Synthetic deletion refusal",
            ));
        }
        if self.cancel_after == Some(self.stops) {
            network::CANCELLED.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
    fn observed_at(&self, job: &str) -> Option<String> {
        if self.current_retrieval_time {
            return Some(discovery::timestamp());
        }
        let offset: i64 = job.strip_prefix("native-job-")?.parse().ok()?;
        let base = time::OffsetDateTime::parse(
            "2026-01-01T01:01:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .ok()?;
        (base + time::Duration::seconds(offset))
            .format(&time::format_description::well_known::Rfc3339)
            .ok()
    }
}

fn binding(saved: &Value) -> String {
    let mut bytes = serde_json::to_vec(&(
        &saved["request_sha256"],
        &saved["created_at"],
        &saved["pack"],
        &saved["receipt"],
        &saved["session"]["transport"],
        &saved["session"]["predecessor_sha256"],
    ))
    .unwrap();
    if saved["session"]["sparse_fieldset_fallback"] == true {
        bytes.extend_from_slice(b"\0sparse-fieldset-fallback-v1");
    }
    if let Some(owner) = saved["session"].get("inventory_owner") {
        bytes.extend_from_slice(b"\0inventory-owner-v1\0");
        bytes.extend_from_slice(&serde_json::to_vec(owner).unwrap());
    }
    if saved["discovery_algorithm"] == "bounded-discovery-v8" {
        bytes.extend_from_slice(b"\0bounded-discovery-v8");
    }
    if saved["discovery_algorithm"] == "bounded-discovery-v6" {
        bytes.extend_from_slice(b"\0bounded-discovery-v6");
    }
    if saved["discovery_algorithm"] == "bounded-discovery-v5" {
        bytes.extend_from_slice(b"\0bounded-discovery-v5");
    }
    if saved["discovery_algorithm"] == "bounded-discovery-v4" {
        bytes.extend_from_slice(b"\0bounded-discovery-v4");
    }
    if saved["discovery_algorithm"] == "bounded-discovery-v3" {
        bytes.extend_from_slice(b"\0bounded-discovery-v3");
    }
    sha256_hex(&bytes)
}

/// Released producers wrote the earlier plan, so simulated release history carries it.
fn released(saved: &mut Value, producer: &str) {
    saved["producer_version"] = json!(producer);
    saved["discovery_algorithm"] = json!("bounded-discovery-v2");
    if saved.get("session").is_some() {
        saved["session"]["binding_sha256"] = json!(binding(saved));
    }
}

#[test]
fn native_resume_preserves_origin_and_accepted_captures_without_remote_replay() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let interrupted = Run::new(Transport::Native, 4);
    let mut backend = Fake::for_run(&interrupted);
    backend.cancel_after = Some(1);
    assert_eq!(
        mcp::run_native(&interrupted.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(
        interrupted.saved()["session"]["captures"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
    assert!(!interrupted.pack.exists());
    network::CANCELLED.store(false, Ordering::Relaxed);
    mcp::resume(&interrupted.state).unwrap();
    assert_eq!(
        mcp::run_native(&interrupted.state, &mut backend)
            .unwrap()
            .status,
        "complete"
    );
    assert_eq!(backend.starts.len(), 2);
    assert_eq!(backend.stops, 2);
    assert_ne!(backend.starts[0], backend.starts[1]);
    let uninterrupted = Run::new(Transport::Native, 4);
    let mut other = Fake::for_run(&uninterrupted);
    let output = mcp::run_native(&uninterrupted.state, &mut other).unwrap();
    assert_eq!(output.status, "complete");
    // A native run fetches its own answers, so none are handed back.
    assert!(output.cost.searches.used > 0);
    assert_eq!(output.cost.answer_bytes, None);
    let a: Value = serde_json::from_slice(&fs::read(&interrupted.pack).unwrap()).unwrap();
    let b: Value = serde_json::from_slice(&fs::read(&uninterrupted.pack).unwrap()).unwrap();
    assert_eq!(a["data"], b["data"]);
    let receipt: Value = serde_json::from_slice(&fs::read(&interrupted.receipt).unwrap()).unwrap();
    assert_eq!(receipt["mode"], "native");
    for capture in receipt["captures"].as_array().unwrap() {
        assert_eq!(capture["receipt"]["cleanup"], "confirmed");
        assert!(
            capture["receipt"]["job_id"]
                .as_str()
                .unwrap()
                .starts_with("native-job-")
        );
    }
    assert!(a.to_string().contains("ngsiem-api"));
    assert!(!a.to_string().contains("mcp-observation"));
    assert_eq!(
        mcp::run_native(&interrupted.state, &mut backend)
            .unwrap()
            .status,
        "complete"
    );
    assert_eq!(backend.starts.len(), 2);
}

#[cfg(any(unix, windows))]
#[test]
fn relay_cli_retries_the_saved_answer_after_a_write_failure() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let run = Run::new(Transport::Mcp, 4);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    let answer = run.directory.join("answer.json");
    fs::write(&answer, br#"{"result":[{"events":10}]}"#).unwrap();
    let profile = run.directory.join("profile");
    fs::create_dir(&profile).unwrap();
    let submit = || {
        cli_support::command_in(&profile)
            .args(["env", "discover", "--mcp", "--state"])
            .arg(&run.state)
            .arg("--answer")
            .arg(format!("{id}={}", answer.display()))
            .output()
            .unwrap()
    };
    let before = fs::read(&run.state).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&run.directory, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::write(run.directory.join("probe.tmp"), []).is_ok() {
            fs::set_permissions(&run.directory, fs::Permissions::from_mode(0o700)).unwrap();
            eprintln!("skipped: this account can write a directory without write permission");
            return;
        }
    }
    #[cfg(windows)]
    let held = {
        use std::os::windows::fs::OpenOptionsExt;

        fs::OpenOptions::new()
            .read(true)
            .share_mode(1 | 2)
            .open(&run.state)
            .unwrap()
    };
    let blocked = submit();
    #[cfg(unix)]
    fs::set_permissions(&run.directory, fs::Permissions::from_mode(0o700)).unwrap();
    #[cfg(windows)]
    drop(held);
    let error: Value = serde_json::from_slice(&blocked.stderr).unwrap();
    assert_eq!(blocked.status.code(), Some(2), "{error}");
    assert_eq!(error["code"], "LOCAL_IO");
    assert_eq!(fs::read(&run.state).unwrap(), before);
    let retried = submit();
    assert_eq!(retried.status.code(), Some(3));
    let output: Value = serde_json::from_slice(&retried.stdout).unwrap();
    assert_eq!(output["answered"], 1);
    assert_eq!(output["cost"]["searches"]["used"], 1);
}

#[test]
fn full_native_measurement_graph_resumes_without_reissuing_accepted_probes() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let (run, mut backend) = full_native_fixture(false);
    backend.cancel_after = Some(4);
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "paused"
    );
    assert_eq!(backend.starts.len(), 4);
    network::CANCELLED.store(false, Ordering::Relaxed);
    mcp::resume(&run.state).unwrap();
    let complete = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(complete.status, "complete", "{:?}", complete.diagnostics);
    assert_eq!(backend.starts.len(), backend.answers.len());
    assert_eq!(
        backend
            .starts
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        backend.starts.len()
    );
    let pack: Value = serde_json::from_slice(&fs::read(&run.pack).unwrap()).unwrap();
    assert!(!pack["data"]["fields"].as_array().unwrap().is_empty());
    assert!(pack.to_string().contains("ngsiem-api"));
    assert!(!pack.to_string().contains("mcp-observation"));
}

#[test]
fn native_cancel_before_and_during_probe_charges_only_real_attempts() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let run = Run::new(Transport::Native, 3);
    let mut backend = Fake::for_run(&run);
    network::CANCELLED.store(true, Ordering::Relaxed);
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "paused"
    );
    assert!(backend.starts.is_empty());
    network::CANCELLED.store(false, Ordering::Relaxed);
    mcp::resume(&run.state).unwrap();
    backend.cancel_poll = true;
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "paused"
    );
    assert_eq!(backend.stops, 1);
    assert_eq!(
        run.saved()["session"]["attempts"][0]["outcome"],
        "cancelled"
    );
    assert!(
        run.saved()["session"]["captures"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    network::CANCELLED.store(false, Ordering::Relaxed);
    mcp::resume(&run.state).unwrap();
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "complete"
    );
    assert_eq!(backend.starts.len(), 3);
    assert_eq!(backend.starts[0], backend.starts[1]);
}

#[test]
fn uncertain_start_and_unconfirmed_cleanup_block_automatic_retry() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = Fake::for_run(&run);
    backend.ambiguous = true;
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    assert!(mcp::resume(&run.state).is_err());
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "cleanup-pending"
    );
    assert_eq!(backend.starts.len(), 1);
    assert_eq!(backend.stops, 0);
    let run = Run::new(Transport::Native, 4);
    let mut backend = Fake::for_run(&run);
    backend.cancel_poll = true;
    backend.fail_cleanup = true;
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    assert!(mcp::resume(&run.state).is_err());
    network::CANCELLED.store(false, Ordering::Relaxed);
    backend.fail_cleanup = false;
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(backend.starts.len(), 1);
    assert_eq!(backend.stops, 2);
}

#[test]
fn interrupted_native_owner_requires_exact_known_job_cleanup_before_retry() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 3);
    let mut backend = Fake::for_run(&run);
    backend.interrupt_poll = true;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| mcp::run_native(
            &run.state,
            &mut backend
        )))
        .is_err()
    );
    assert_eq!(
        run.saved()["session"]["attempts"][0]["job_id"],
        "native-job-1"
    );
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    assert_eq!(backend.starts.len(), 1);
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(backend.stops, 1);
    mcp::resume(&run.state).unwrap();
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "complete"
    );
    assert_eq!(backend.starts.len(), 3);
}

#[test]
fn mcp_pause_waits_for_exact_dispatched_result_and_never_activates_partial_pack() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 2);
    let id = run.probe();
    assert!(
        mcp::step_resumable(&run.state, &[(id.clone(), run.directory.join("absent"))]).is_err()
    );
    mcp::dispatch(&run.state, &id).unwrap();
    assert!(mcp::dispatch(&run.state, &id).is_err());
    assert_eq!(mcp::pause(&run.state).unwrap().status, "cancel-requested");
    assert!(mcp::resume(&run.state).is_err());
    assert_eq!(run.answer(&id).status, "paused");
    assert!(!run.pack.exists());
    let saved = run.saved()["answers"][&id].clone();
    let next = mcp::resume(&run.state).unwrap();
    let other = next.probes[0]["probe_id"].as_str().unwrap();
    assert_ne!(other, id);
    mcp::dispatch(&run.state, other).unwrap();
    assert_eq!(run.answer(other).status, "complete");
    assert_eq!(run.saved()["answers"][&id], saved);
}

#[test]
fn delegated_cancel_proof_is_attempt_bound_and_retries_consume_budget() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 2);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    mcp::pause(&run.state).unwrap();
    let state = run.saved();
    let a = &state["session"]["attempts"][0];
    let proof = run.directory.join("cancel.json");
    let mut evidence = json!({"schema_version":1,"request_sha256":state["request_sha256"],"probe_id":id,"repository":"synthetic_view","query_sha256":sha256_hex(a["probe"]["query"].as_str().unwrap().as_bytes()),"start":a["probe"]["start"],"end":a["probe"]["end"],"dispatched_at":a["dispatched_at"],"outcome":"cancelled","cleanup":"confirmed","caller_assertion":"exact-host-attempt-terminal-cleanup"});
    evidence["repository"] = json!("foreign");
    fs::write(&proof, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assert!(mcp::settle_cancelled(&run.state, &id, &proof).is_err());
    evidence["repository"] = json!("synthetic_view");
    // Some tools print a digest in capital letters.
    for key in ["request_sha256", "query_sha256"] {
        evidence[key] = json!(evidence[key].as_str().unwrap().to_ascii_uppercase());
    }
    fs::write(&proof, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assert_eq!(
        mcp::settle_cancelled(&run.state, &id, &proof)
            .unwrap()
            .status,
        "paused"
    );
    mcp::resume(&run.state).unwrap();
    mcp::dispatch(&run.state, &id).unwrap();
    let output = run.answer(&id);
    assert_eq!(output.status, "failed");
    assert_eq!(mcp::resumable_info(&run.state).unwrap()["attempts"], 2);
    assert!(!run.pack.exists());
}

#[test]
fn inventory_association_preserves_legacy_captures_and_requires_the_held_owner() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 4);
    let first = run.probe();
    mcp::dispatch(&run.state, &first).unwrap();
    mcp::pause(&run.state).unwrap();
    assert_eq!(run.answer(&first).status, "paused");
    let before = run.saved();
    assert!(before["session"].get("inventory_owner").is_none());

    let owner = storage::Writer::acquire(&run.directory.join("inventory.json")).unwrap();
    let other = storage::Writer::acquire(&run.directory.join("other-inventory.json")).unwrap();
    let relay = storage::Writer::acquire(&run.state).unwrap();
    assert!(
        !mcp::inspect_inventory_owner(&mcp::inspect_state(&run.state).unwrap(), &owner).unwrap()
    );
    assert_eq!(run.saved(), before);
    mcp::bind_inventory_owner(&relay, &owner).unwrap();
    let associated = run.saved();
    assert_eq!(
        associated["session"]["inventory_owner"],
        json!(owner.identity().unwrap())
    );
    let mut preserved = associated.clone();
    preserved["session"]
        .as_object_mut()
        .unwrap()
        .remove("inventory_owner");
    preserved["session"]["binding_sha256"] = before["session"]["binding_sha256"].clone();
    assert_eq!(preserved, before);
    let bytes = fs::read(&run.state).unwrap();
    assert!(
        mcp::inspect_inventory_owner(&mcp::inspect_state(&run.state).unwrap(), &owner).unwrap()
    );
    assert_eq!(
        mcp::inspect_inventory_owner(&mcp::inspect_state(&run.state).unwrap(), &other)
            .unwrap_err()
            .code,
        "DISCOVERY_INVENTORY_OWNER"
    );
    mcp::bind_inventory_owner(&relay, &owner).unwrap();
    assert_eq!(fs::read(&run.state).unwrap(), bytes);
    for error in [
        mcp::bind_inventory_owner(&relay, &other).unwrap_err(),
        mcp::resume_inventory(&relay, &other, None).unwrap_err(),
        mcp::dispatch_inventory(&relay, &other, &first).unwrap_err(),
    ] {
        assert_eq!(error.code, "DISCOVERY_INVENTORY_OWNER");
    }
    assert_eq!(fs::read(&run.state).unwrap(), bytes);
    assert_eq!(mcp::resume(&run.state).unwrap_err().code, "PACK_BUSY");
    drop(relay);
    for error in [
        mcp::resume(&run.state).unwrap_err(),
        mcp::dispatch(&run.state, &first).unwrap_err(),
    ] {
        assert_eq!(error.code, "DISCOVERY_INVENTORY_OWNER");
    }
    assert_eq!(fs::read(&run.state).unwrap(), bytes);

    let relay = storage::Writer::acquire(&run.state).unwrap();
    let resumed = mcp::resume_inventory(&relay, &owner, None).unwrap();
    let second = resumed.probes[0]["probe_id"].as_str().unwrap();
    assert_ne!(second, first);
    mcp::dispatch_inventory(&relay, &owner, second).unwrap();
    drop(relay);
    assert_eq!(mcp::pause(&run.state).unwrap().status, "cancel-requested");
    let proof = cancellation_proof(&run, second);
    assert_eq!(
        mcp::settle_cancelled(&run.state, second, &proof)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(run.saved()["answers"][&first], before["answers"][&first]);
    assert_eq!(
        run.saved()["session"]["attempts"].as_array().unwrap().len(),
        2
    );
}

#[test]
fn native_checkpoints_cannot_be_associated_with_inventory() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 2);
    let owner = storage::Writer::acquire(&run.directory.join("inventory.json")).unwrap();
    let relay = storage::Writer::acquire(&run.state).unwrap();
    let before = fs::read(&run.state).unwrap();
    assert_eq!(
        mcp::inspect_inventory_owner(&mcp::inspect_state(&run.state).unwrap(), &owner)
            .unwrap_err()
            .code,
        "DISCOVERY_TRANSPORT"
    );
    assert_eq!(
        mcp::bind_inventory_owner(&relay, &owner).unwrap_err().code,
        "DISCOVERY_TRANSPORT"
    );
    assert_eq!(fs::read(&run.state).unwrap(), before);
}

#[test]
fn nonresumable_inventory_actions_require_original_recovery_workflow() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 2);
    let request = mcp::resumable_request(&run.state).unwrap();
    let legacy = run.directory.join("legacy-state.json");
    mcp::init(
        request,
        &legacy,
        &run.directory.join("legacy-pack.json"),
        &run.directory.join("legacy-receipt.json"),
    )
    .unwrap();
    let owner = storage::Writer::acquire(&run.directory.join("inventory.json")).unwrap();
    let relay = storage::Writer::acquire(&legacy).unwrap();
    let before = fs::read(&legacy).unwrap();
    assert!(!mcp::inspect_inventory_owner(&mcp::inspect_state(&legacy).unwrap(), &owner).unwrap());
    for diagnostic in [
        mcp::resume_inventory(&relay, &owner, None).unwrap_err(),
        mcp::dispatch_inventory(&relay, &owner, "unused").unwrap_err(),
    ] {
        assert_eq!(diagnostic.code, "MCP_STATE_RESTART");
    }
    assert_eq!(fs::read(&legacy).unwrap(), before);
}

#[test]
fn request_mutations_fail_closed() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 3);
    mcp::pause(&run.state).unwrap();
    let mut foreign = run.saved();
    foreign["request"]["environment"]["view"] = json!("foreign");
    run.save(&foreign);
    assert!(mcp::resume(&run.state).is_err());
}

fn request_with_contracts(parsers: &[(&str, &str)]) -> DiscoverRequest {
    let contracts: Vec<_> = parsers
        .iter()
        .map(|(source, parser)| {
            json!({"source":{"repo":source},"contract":{"source":"Synthetic export","parser":parser,
                "retrieved_at":"2025-12-31T00:00:00Z","declared_fields":[parser],"fields_to_tag":[]}})
        })
        .collect();
    serde_json::from_value(json!({"schema_version":1,
        "environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"synthetic_view"},
        "start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z",
        "sources":[{"repo":"one"},{"repo":"two"}],"contracts":contracts,
        "max_queries":50,"max_seconds":300}))
    .unwrap()
}

#[test]
fn two_parser_contracts_for_one_source_are_refused_before_any_search() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::with_request(
        Transport::Mcp,
        request_with_contracts(&[("one", "example-alpha"), ("two", "example-beta")]),
    );
    let profile = run.directory.join("profile");
    fs::create_dir(&profile).unwrap();
    for (first, second) in [
        ("example-alpha", "example-beta"),
        ("example-beta", "example-alpha"),
    ] {
        let request =
            request_with_contracts(&[("one", first), ("two", "example-gamma"), ("one", second)]);
        let named = |message: &str| {
            for name in [first, second, "#repo=", "one"] {
                assert!(message.contains(name), "{name}: {message}");
            }
            assert!(!message.contains("example-gamma"), "{message}");
        };
        for transport in [Transport::Mcp, Transport::Native] {
            let state = run.directory.join("refused.json");
            let refused = mcp::init_resumable(
                request.clone(),
                &state,
                &run.directory.join("refused-pack.json"),
                &run.directory.join("refused-receipt.json"),
                transport,
            )
            .err()
            .unwrap();
            named(&refused.message);
            assert!(!state.exists());
        }
        // The plan of a run without a state file says the same.
        let file = run.directory.join("request.json");
        fs::write(&file, serde_json::to_vec(&request).unwrap()).unwrap();
        let output = cli_support::command_in(&profile)
            .args(["env", "discover", "--request"])
            .arg(&file)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        named(&String::from_utf8_lossy(&output.stderr).replace('\\', ""));
    }
}

#[test]
fn a_saved_run_with_two_contracts_for_one_source_still_continues() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::with_request(
        Transport::Mcp,
        request_with_contracts(&[("one", "example-alpha")]),
    );
    let request = request_with_contracts(&[("one", "example-alpha"), ("one", "example-beta")]);
    let mut saved = run.saved();
    saved["request"] = serde_json::to_value(&request).unwrap();
    saved["request_sha256"] = json!(sha256_hex(&serde_json::to_vec(&request).unwrap()));
    saved["session"]["binding_sha256"] = json!(binding(&saved));
    run.save(&saved);
    mcp::inspect_state(&run.state).unwrap();
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    let answer = run.directory.join("answer.json");
    fs::write(&answer, br#"{"result":[{"total":"10"}]}"#).unwrap();
    let step = mcp::step_resumable(&run.state, &[(id, answer)]).unwrap();
    assert_eq!(step.status, "needs-probes", "{:?}", step.diagnostics);
}

#[test]
fn independent_cancel_does_not_signal_or_modify_an_owned_checkpoint() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 3);
    let before = fs::read(&run.state).unwrap();
    let _owner = storage::Writer::acquire(&run.state).unwrap();
    let diagnostic = mcp::pause(&run.state).unwrap_err();
    assert_eq!(diagnostic.code, "PACK_BUSY");
    assert!(diagnostic.message.contains("Ctrl-C"));
    assert_eq!(fs::read(&run.state).unwrap(), before);
}

#[test]
fn native_job_ids_are_not_used_as_probe_cache_keys() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 2);
    let mut backend = Fake::for_run(&run);
    backend.reuse_job_id = true;
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "complete"
    );
    assert_eq!(backend.starts.len(), 2);
    assert_eq!(backend.stops, 2);
}

fn replace_starting_pack(run: &Run) {
    let request = mcp::resumable_request(&run.state).unwrap();
    let pack = cqlmatic::environment::Pack::new(
        request.environment,
        discovery::timestamp(),
        Default::default(),
    )
    .unwrap();
    storage::Writer::acquire(&run.pack)
        .unwrap()
        .commit(&pack)
        .unwrap();
}

#[test]
fn changed_pack_does_not_prevent_known_job_cleanup_or_allow_resume() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 3);
    let mut backend = Fake::for_run(&run);
    backend.interrupt_poll = true;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| mcp::run_native(
            &run.state,
            &mut backend
        )))
        .is_err()
    );
    replace_starting_pack(&run);
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(backend.stops, 1);
    assert!(mcp::resume(&run.state).is_err());
    assert_eq!(backend.starts.len(), 1);
}

#[test]
fn changed_pack_keeps_the_host_capture_but_blocks_further_searches() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 3);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    replace_starting_pack(&run);
    let file = run.directory.join("result.json");
    fs::write(&file, br#"{"result":[{"events":"10"}]}"#).unwrap();
    assert_eq!(
        mcp::step_resumable(&run.state, &[(id.clone(), file)])
            .unwrap_err()
            .code,
        "MCP_ACTIVATION_CONFLICT"
    );
    assert_eq!(run.saved()["answers"][&id]["outcome"], "complete");
    assert_eq!(mcp::resumable_info(&run.state).unwrap()["in_flight"], false);
    assert!(mcp::resume(&run.state).is_err());
}

fn cancellation_proof(run: &Run, id: &str) -> PathBuf {
    let saved = run.saved();
    let attempt = saved["session"]["attempts"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    let proof = run.directory.join("cleanup.json");
    fs::write(&proof,serde_json::to_vec(&json!({"schema_version":1,"request_sha256":saved["request_sha256"],"probe_id":id,"repository":"synthetic_view","query_sha256":sha256_hex(attempt["probe"]["query"].as_str().unwrap().as_bytes()),"start":attempt["probe"]["start"],"end":attempt["probe"]["end"],"dispatched_at":attempt["dispatched_at"],"outcome":"cancelled","cleanup":"confirmed","caller_assertion":"exact-host-attempt-terminal-cleanup"})).unwrap()).unwrap();
    proof
}

#[test]
fn cancelled_mcp_attempt_requires_its_exact_saved_terminal_proof() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 3);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    let reserved = run.saved();
    let mut edited = reserved.clone();
    edited["session"]["attempts"][0]["outcome"] = json!("cancelled");
    edited["status"] = json!("failed");
    edited["failure"] = serde_json::to_value(Diagnostic::error("MCP_DEADLINE", "Expired")).unwrap();
    run.save(&edited);
    let bytes = fs::read(&run.state).unwrap();
    assert_eq!(
        mcp::inspect_state(&run.state).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );
    assert!(mcp::dispatch(&run.state, &id).is_err());
    assert!(mcp::resume(&run.state).is_err());
    assert_eq!(fs::read(&run.state).unwrap(), bytes);

    run.save(&reserved);
    let proof = cancellation_proof(&run, &id);
    let output = mcp::settle_cancelled(&run.state, &id, &proof).unwrap();
    // The attempt stays charged, and its cleanup report is not an answer.
    assert_eq!(output.cost.searches.used, 1);
    assert_eq!(output.cost.answer_bytes, Some(0));
    let settled = run.saved();
    fs::remove_file(&proof).unwrap();
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
    for field in [
        "schema_version",
        "request_sha256",
        "probe_id",
        "repository",
        "query_sha256",
        "start",
        "end",
        "dispatched_at",
        "outcome",
        "cleanup",
        "caller_assertion",
    ] {
        let mut altered = settled.clone();
        let terminal = &mut altered["session"]["attempts"][0]["terminal"];
        let raw = terminal["raw_hex"]
            .as_str()
            .unwrap()
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        let mut report: Value = serde_json::from_slice(&raw).unwrap();
        report[field] = json!("foreign");
        let raw = serde_json::to_vec(&report).unwrap();
        terminal["raw_hex"] = json!(
            raw.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        terminal["raw_sha256"] = json!(sha256_hex(&raw));
        run.save(&altered);
        assert_eq!(
            mcp::inspect_state(&run.state).unwrap_err().code,
            "MCP_STATE_TAMPERED",
            "{field}"
        );
    }
}

#[test]
fn hosted_attempt_outcomes_match_their_transport_lifecycle() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 3);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    let reserved = run.saved();
    for outcome in ["failed", "ambiguous"] {
        let mut edited = reserved.clone();
        edited["session"]["attempts"][0]["outcome"] = json!(outcome);
        if outcome == "failed" {
            edited["status"] = json!("failed");
            edited["failure"] =
                serde_json::to_value(Diagnostic::error("MCP_TOOL_ERROR", "Unknown result"))
                    .unwrap();
        }
        run.save(&edited);
        assert!(
            matches!(mcp::inspect_state(&run.state), Err(diagnostic) if diagnostic.code == "MCP_STATE_TAMPERED"),
            "{outcome} must not become a hosted-attempt lifecycle state"
        );
    }
}

#[test]
fn earlier_mcp_cancellation_cannot_lose_its_terminal_proof() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 4);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    let timeout = run.directory.join("timeout.json");
    fs::write(&timeout, br#"{"result":[],"error":"client timeout"}"#).unwrap();
    mcp::step_resumable(&run.state, &[(id.clone(), timeout)]).unwrap();
    let proof = cancellation_proof(&run, &id);
    mcp::settle_cancelled(&run.state, &id, &proof).unwrap();
    mcp::resume(&run.state).unwrap();
    mcp::dispatch(&run.state, &id).unwrap();
    let proof = cancellation_proof(&run, &id);
    mcp::settle_cancelled(&run.state, &id, &proof).unwrap();
    let mut old = run.saved();
    let first = &mut old["session"]["attempts"][0];
    first["terminal"] = Value::Null;
    run.save(&old);
    let before = fs::read(&run.state).unwrap();
    assert_eq!(
        mcp::inspect_state(&run.state).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );
    assert!(mcp::resume(&run.state).is_err());
    assert!(mcp::dispatch(&run.state, &id).is_err());
    assert_eq!(
        run.saved()["session"]["attempts"].as_array().unwrap().len(),
        2
    );
    assert!(fs::read(&run.state).unwrap() == before);
}

fn completed_mcp_retry(cancellations: usize) -> Run {
    let run = Run::new(Transport::Mcp, 6);
    let id = run.probe();
    for _ in 0..cancellations {
        mcp::dispatch(&run.state, &id).unwrap();
        let proof = cancellation_proof(&run, &id);
        mcp::settle_cancelled(&run.state, &id, &proof).unwrap();
        mcp::resume(&run.state).unwrap();
    }
    mcp::dispatch(&run.state, &id).unwrap();
    run.answer(&id);
    assert_eq!(run.saved()["answers"].as_object().unwrap().len(), 1);
    assert_eq!(
        mcp::resumable_info(&run.state).unwrap()["attempts"],
        cancellations + 1
    );
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
    run
}

fn reject_duplicate_success(run: &Run, edited: &Value) {
    run.save(edited);
    let before = fs::read(&run.state).unwrap();
    assert_eq!(
        mcp::inspect_state(&run.state).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );
    assert_eq!(
        mcp::resume(&run.state).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );
    assert_eq!(fs::read(&run.state).unwrap(), before);
}

#[test]
fn earlier_mcp_attempt_cannot_borrow_a_retry_answer() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = completed_mcp_retry(1);
    let mut edited = run.saved();
    edited["session"]["attempts"][0]["outcome"] = json!("complete");
    edited["session"]["attempts"][0]["terminal"] = Value::Null;
    reject_duplicate_success(&run, &edited);
}

#[test]
fn later_mcp_attempt_cannot_borrow_an_accepted_answer() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = completed_mcp_retry(0);
    let mut edited = run.saved();
    let duplicate = edited["session"]["attempts"][0].clone();
    edited["session"]["attempts"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    reject_duplicate_success(&run, &edited);
}

#[test]
fn three_mcp_attempts_keep_their_own_termination_proofs() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = completed_mcp_retry(2);
    let accepted = run.saved();
    for index in [0, 1] {
        let mut edited = accepted.clone();
        edited["session"]["attempts"][index]["outcome"] = json!("complete");
        edited["session"]["attempts"][index]["terminal"] = Value::Null;
        reject_duplicate_success(&run, &edited);
    }
    run.save(&accepted);
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
}

#[test]
fn native_attempts_cannot_share_an_accepted_capture() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for cancellations in [1, 2] {
        let run = Run::new(Transport::Native, 6);
        let mut backend = Fake::for_run(&run);
        for _ in 0..cancellations {
            backend.cancel_poll = true;
            assert_eq!(
                mcp::run_native(&run.state, &mut backend).unwrap().status,
                "paused"
            );
            network::CANCELLED.store(false, Ordering::Relaxed);
            mcp::resume(&run.state).unwrap();
        }
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "complete"
        );
        let accepted = run.saved();
        assert_eq!(
            accepted["session"]["attempts"].as_array().unwrap().len(),
            cancellations + 2
        );
        for index in 0..cancellations {
            let mut edited = accepted.clone();
            edited["session"]["attempts"][index]["outcome"] = json!("complete");
            reject_duplicate_success(&run, &edited);
        }
        let mut edited = accepted.clone();
        let duplicate = edited["session"]["attempts"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        edited["session"]["attempts"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        reject_duplicate_success(&run, &edited);
        run.save(&accepted);
        let starts = backend.starts.len();
        let bytes = fs::read(&run.state).unwrap();
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "complete"
        );
        assert_eq!(backend.starts.len(), starts);
        assert_eq!(fs::read(&run.state).unwrap(), bytes);
    }
}

#[test]
fn earlier_native_cancellation_without_receipt_remains_uncertain() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = Fake::for_run(&run);
    for _ in 0..2 {
        backend.cancel_poll = true;
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "paused"
        );
        network::CANCELLED.store(false, Ordering::Relaxed);
        mcp::resume(&run.state).unwrap();
    }
    mcp::pause(&run.state).unwrap();
    let mut old = run.saved();
    assert_eq!(old["session"]["attempts"].as_array().unwrap().len(), 2);
    old["session"]["attempts"][0]["receipt"] = Value::Null;
    run.save(&old);
    assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
    assert!(mcp::resume(&run.state).is_err());
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    assert_eq!(backend.starts.len(), 2);
    let last = run.saved()["session"]["attempts"][1].clone();
    backend.fail_cleanup = true;
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "cleanup-pending"
    );
    assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
    backend.fail_cleanup = false;
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
    let saved = run.saved();
    assert_eq!(
        saved["session"]["attempts"][0]["receipt"]["job_id"],
        "native-job-1"
    );
    assert_eq!(saved["session"]["attempts"][1], last);
}

#[test]
fn recovering_an_earlier_attempt_closes_the_clock_between_cleanup_calls() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let (run, mut backend, saved) = native_cleanup_history(2);
    backend.fail_stop_job = Some("native-job-1".into());
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "cleanup-pending"
    );
    assert_eq!(backend.stopped_jobs, ["native-job-1", "native-job-2"]);
    let mut remaining = run.saved();
    let periods = remaining["session"]["periods"].as_array().unwrap();
    assert_eq!(
        periods.len(),
        saved["session"]["periods"].as_array().unwrap().len()
    );
    assert!(periods.iter().all(|period| period["end"].is_string()));
    let failure = remaining["session"]["attempts"][0]
        .as_object_mut()
        .unwrap()
        .remove("cleanup")
        .unwrap();
    assert_eq!(failure["tries"], 1);
    assert_eq!(failure["last_failure"]["code"], "STOP_DENIED");
    assert_eq!(
        remaining["session"]["attempts"][0],
        saved["session"]["attempts"][0]
    );
    assert_eq!(
        remaining["session"]["attempts"][1]["receipt"]["cleanup"],
        "confirmed"
    );
    backend.fail_stop_job = None;
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(
        backend.stopped_jobs,
        ["native-job-1", "native-job-2", "native-job-1"]
    );
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
    let settled = run.saved();
    assert_eq!(settled["session"]["attempts"].as_array().unwrap().len(), 2);
    assert_eq!(
        settled["session"]["periods"].as_array().unwrap().len(),
        saved["session"]["periods"].as_array().unwrap().len()
    );
    assert!(
        settled["session"]["periods"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["end"]
            .is_string()
    );
    assert_eq!(settled["request"], saved["request"]);
    assert_eq!(backend.starts.len(), 2);
    let before = fs::read(&run.state).unwrap();
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap_err()
            .code,
        "DISCOVERY_PHASE"
    );
    assert_eq!(fs::read(&run.state).unwrap(), before);
}

fn native_cleanup_history(attempts: usize) -> (Run, Fake, Value) {
    let run = Run::new(Transport::Native, 6);
    let mut backend = Fake::for_run(&run);
    for index in 0..attempts {
        backend.cancel_poll = true;
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "paused"
        );
        network::CANCELLED.store(false, Ordering::Relaxed);
        if index + 1 != attempts {
            mcp::resume(&run.state).unwrap();
        }
    }
    let mut saved = run.saved();
    for attempt in saved["session"]["attempts"].as_array_mut().unwrap() {
        attempt["receipt"] = Value::Null;
    }
    saved["session"]["attempts"][attempts - 1]["outcome"] = json!("started");
    saved["session"]["periods"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap()["end"] = Value::Null;
    saved["status"] = json!("cleanup-pending");
    run.save(&saved);
    assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
    backend.stopped_jobs.clear();
    (run, backend, saved)
}

#[test]
fn native_cleanup_reaches_known_jobs_after_jobless_uncertainty() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for attempts in [2, 3] {
        let (run, mut backend, mut saved) = native_cleanup_history(attempts);
        saved["session"]["attempts"][0]["outcome"] = json!("failed");
        saved["session"]["attempts"][0]["job_id"] = Value::Null;
        run.save(&saved);
        let before = mcp::resumable_info(&run.state).unwrap();
        assert_eq!(
            mcp::recover_native_cleanup(&run.state, &mut backend)
                .unwrap()
                .status,
            "cleanup-pending"
        );
        assert_eq!(
            backend.stopped_jobs,
            (2..=attempts)
                .map(|index| format!("native-job-{index}"))
                .collect::<Vec<_>>()
        );
        let cleaned = run.saved();
        assert_eq!(
            cleaned["session"]["attempts"][0],
            saved["session"]["attempts"][0]
        );
        let mut periods = saved["session"]["periods"].as_array().unwrap().clone();
        periods.last_mut().unwrap()["end"] =
            saved["session"]["attempts"][attempts - 1]["dispatched_at"].clone();
        assert_eq!(cleaned["session"]["periods"], json!(periods));
        assert_eq!(cleaned["request"], saved["request"]);
        for attempt in cleaned["session"]["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .skip(1)
        {
            assert_eq!(attempt["outcome"], "cancelled");
            assert_eq!(attempt["receipt"]["cleanup"], "confirmed");
        }
        let after = mcp::resumable_info(&run.state).unwrap();
        assert_eq!(after["attempts"], before["attempts"]);
        assert_eq!(after["active_milliseconds"], before["active_milliseconds"]);
        assert_eq!(after["in_flight"], true);
        assert!(mcp::resume(&run.state).is_err());
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "cleanup-pending"
        );
        let bytes = fs::read(&run.state).unwrap();
        let stops = backend.stops;
        assert_eq!(
            mcp::recover_native_cleanup(&run.state, &mut backend)
                .unwrap_err()
                .code,
            "DISCOVERY_CLEANUP_PENDING"
        );
        assert_eq!(fs::read(&run.state).unwrap(), bytes);
        assert_eq!(backend.stops, stops);
        assert_eq!(backend.starts.len(), attempts);
    }
}

#[test]
fn native_cleanup_persists_each_job_before_later_interruption() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let (run, mut backend, saved) = native_cleanup_history(2);
    backend.interrupt_stop = Some("native-job-2".into());
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || mcp::recover_native_cleanup(&run.state, &mut backend)
        ))
        .is_err()
    );
    let interrupted = run.saved();
    mcp::inspect_state(&run.state).unwrap();
    assert_eq!(
        interrupted["session"]["attempts"][0]["receipt"]["cleanup"],
        "confirmed"
    );
    assert_eq!(
        interrupted["session"]["attempts"][1],
        saved["session"]["attempts"][1]
    );
    let periods = interrupted["session"]["periods"].as_array().unwrap();
    assert_eq!(
        periods.len(),
        saved["session"]["periods"].as_array().unwrap().len()
    );
    assert!(periods.iter().all(|period| period["end"].is_string()));
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(
        backend.stopped_jobs,
        ["native-job-1", "native-job-2", "native-job-2"]
    );
    let settled = run.saved();
    assert_eq!(settled["session"]["attempts"].as_array().unwrap().len(), 2);
    assert_eq!(settled["request"], saved["request"]);
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
}

#[test]
fn native_cleanup_reaches_later_jobs_when_checkpoint_storage_fails() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let (run, mut backend, saved) = native_cleanup_history(2);
    let bytes = fs::read(&run.state).unwrap();
    backend.block_checkpoint = true;
    let result = mcp::recover_native_cleanup(&run.state, &mut backend);
    fs::remove_dir(&run.state).unwrap();
    fs::rename(run.state.with_extension("saved"), &run.state).unwrap();
    assert_eq!(result.unwrap_err().code, "LOCAL_IO");
    assert_eq!(fs::read(&run.state).unwrap(), bytes);
    assert_eq!(backend.stopped_jobs, ["native-job-1", "native-job-2"]);
    assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
    assert!(mcp::resume(&run.state).is_err());
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    let settled = run.saved();
    assert_eq!(settled["session"]["attempts"].as_array().unwrap().len(), 2);
    assert_eq!(
        settled["session"]["periods"].as_array().unwrap().len(),
        saved["session"]["periods"].as_array().unwrap().len()
    );
    assert_eq!(settled["request"], saved["request"]);
    assert_eq!(backend.starts.len(), 2);
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
}

#[test]
fn native_cleanup_returns_first_storage_error_after_later_save_succeeds() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let (run, mut backend, saved) = native_cleanup_history(2);
    backend.block_checkpoint = true;
    backend.restore_checkpoint_on_stop = Some("native-job-2".into());
    let result = mcp::recover_native_cleanup(&run.state, &mut backend);
    if run.state.is_dir() {
        fs::remove_dir(&run.state).unwrap();
        fs::rename(run.state.with_extension("saved"), &run.state).unwrap();
    }
    assert_eq!(result.unwrap_err().code, "LOCAL_IO");
    assert_eq!(backend.stopped_jobs, ["native-job-1", "native-job-2"]);
    let settled = run.saved();
    assert_eq!(settled["status"], "paused");
    assert_eq!(settled["session"]["attempts"].as_array().unwrap().len(), 2);
    for (index, attempt) in settled["session"]["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        assert_eq!(attempt["receipt"]["cleanup"], "confirmed");
        assert_eq!(
            attempt["receipt"]["job_id"],
            saved["session"]["attempts"][index]["job_id"]
        );
    }
    assert_eq!(
        settled["session"]["periods"].as_array().unwrap().len(),
        saved["session"]["periods"].as_array().unwrap().len()
    );
    assert!(
        settled["session"]["periods"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["end"]
            .is_string()
    );
    assert_eq!(settled["request"], saved["request"]);
    assert_eq!(backend.starts.len(), 2);
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
}

#[test]
fn native_cleanup_preserves_terminal_failure_and_refuses_activation_history() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = Fake::for_run(&run);
    backend.cancel_poll = true;
    mcp::run_native(&run.state, &mut backend).unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    mcp::resume(&run.state).unwrap();
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "complete"
    );
    let mut completed = run.saved();
    completed["session"]["attempts"][0]["receipt"] = Value::Null;
    for status in ["activated", "activating"] {
        let mut saved = completed.clone();
        saved["status"] = json!(status);
        if status == "activating" {
            saved["pack_sha256"] = Value::Null;
        }
        run.save(&saved);
        assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
        let before = fs::read(&run.state).unwrap();
        let stops = backend.stops;
        assert_eq!(
            mcp::recover_native_cleanup(&run.state, &mut backend)
                .unwrap_err()
                .code,
            "DISCOVERY_PHASE"
        );
        assert_eq!(fs::read(&run.state).unwrap(), before);
        assert_eq!(backend.stops, stops);
        mcp::inspect_state(&run.state).unwrap();
    }
    completed["status"] = json!("failed");
    completed["failure"] =
        serde_json::to_value(Diagnostic::error("MCP_DEADLINE", "Expired")).unwrap();
    completed["activation"] = Value::Null;
    completed["pack_sha256"] = Value::Null;
    run.save(&completed);
    assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
    for fail_cleanup in [true, false] {
        backend.fail_cleanup = fail_cleanup;
        let output = mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
        if fail_cleanup {
            assert_eq!(output.status, "cleanup-pending");
            assert_eq!(output.exit_code(), 3);
            assert!(output.diagnostics[0].message.contains("STOP_DENIED"));
        } else {
            assert_eq!(output.status, "failed");
            assert_eq!(output.diagnostics[0].code, "MCP_DEADLINE");
        }
        let state = mcp::inspect_state(&run.state).unwrap();
        assert_eq!(state.status, "failed");
        assert_eq!(mcp::has_in_flight(&state), fail_cleanup);
        assert_eq!(run.saved()["failure"], completed["failure"]);
    }
    assert_eq!(backend.starts.len(), 3);
}

#[test]
fn rejected_mcp_results_remain_in_flight_until_exact_cleanup_and_charged_retry() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for (raw, code) in [
        (
            br#"{"isError":true,"content":[{"type":"text","text":"request timed out"}]}"#
                .as_slice(),
            "MCP_DEADLINE",
        ),
        (br#"{"unexpected":"synthetic"}"#.as_slice(), "MCP_SHAPE"),
        (
            br#"{"result":[],"error":"synthetic tool error"}"#.as_slice(),
            "MCP_TOOL_ERROR",
        ),
    ] {
        let run = Run::new(Transport::Mcp, 4);
        let id = run.probe();
        mcp::dispatch(&run.state, &id).unwrap();
        let result = run.directory.join("rejected.json");
        fs::write(&result, raw).unwrap();
        let output = mcp::step_resumable(&run.state, &[(id.clone(), result)]).unwrap();
        assert_eq!(output.status, "cleanup-pending");
        assert_eq!(output.exit_code(), 3);
        assert_eq!(output.answered, 0);
        assert!(output.diagnostics.iter().any(|d| d.code == code));
        assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
        assert!(mcp::dispatch(&run.state, &id).is_err());
        assert!(mcp::resume(&run.state).is_err());
        assert_eq!(
            run.saved()["session"]["attempts"][0]["rejected_results"][0]["evidence"]["raw_sha256"],
            sha256_hex(raw)
        );
        let proof = cancellation_proof(&run, &id);
        assert_eq!(
            mcp::settle_cancelled(&run.state, &id, &proof)
                .unwrap()
                .status,
            "paused"
        );
        assert_eq!(mcp::resumable_info(&run.state).unwrap()["attempts"], 1);
        mcp::resume(&run.state).unwrap();
        mcp::dispatch(&run.state, &id).unwrap();
        let next = run.answer(&id);
        assert_eq!(next.status, "needs-probes");
        assert_eq!(mcp::resumable_info(&run.state).unwrap()["attempts"], 2);
        let other = next.probes[0]["probe_id"].as_str().unwrap();
        mcp::dispatch(&run.state, other).unwrap();
        assert_eq!(run.answer(other).status, "complete");
        assert_eq!(mcp::resumable_info(&run.state).unwrap()["attempts"], 3);
        assert_eq!(
            run.saved()["session"]["attempts"][0]["rejected_results"][0]["evidence"]["raw_sha256"],
            sha256_hex(raw)
        );
    }
}

#[test]
fn acceptable_original_result_can_settle_a_previously_uncertain_host_call() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 3);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    let file = run.directory.join("timeout.json");
    let raw = br#"{"result":[],"error":"client timeout"}"#;
    fs::write(&file, raw).unwrap();
    assert_eq!(
        mcp::step_resumable(&run.state, &[(id.clone(), file)])
            .unwrap()
            .status,
        "cleanup-pending"
    );
    assert_eq!(run.answer(&id).status, "paused");
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
    assert_eq!(mcp::resumable_info(&run.state).unwrap()["attempts"], 1);
    assert_eq!(
        run.saved()["session"]["attempts"][0]["rejected_results"][0]["evidence"]["raw_sha256"],
        sha256_hex(raw)
    );
    assert!(
        !mcp::resume(&run.state)
            .unwrap()
            .probes
            .iter()
            .any(|probe| probe["probe_id"] == id)
    );
}

#[test]
fn unsupported_hosted_failure_cannot_be_relabelled_as_terminal() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 3);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    let file = run.directory.join("timeout.json");
    fs::write(&file, br#"{"result":[],"error":"client timeout"}"#).unwrap();
    let output = mcp::step_resumable(&run.state, &[(id.clone(), file)]).unwrap();
    let mut old = run.saved();
    old["status"] = json!("failed");
    old["failure"] = serde_json::to_value(&output.diagnostics[0]).unwrap();
    old["session"]["attempts"][0]["outcome"] = json!("failed");
    old["session"]["attempts"][0]["terminal"] =
        old["session"]["attempts"][0]["rejected_results"][0]["evidence"].clone();
    old["session"]["attempts"][0]
        .as_object_mut()
        .unwrap()
        .remove("rejected_results");
    run.save(&old);
    let before = fs::read(&run.state).unwrap();
    assert_eq!(
        mcp::inspect_state(&run.state).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );
    assert_eq!(
        mcp::resume(&run.state).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );
    assert!(mcp::dispatch(&run.state, &id).is_err());
    assert!(fs::read(&run.state).unwrap() == before);
}

#[test]
fn definite_preflight_rejection_and_older_unclassified_native_failure_stay_distinct() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 3);
    let mut backend = Fake::for_run(&run);
    backend.start_diagnostic = Some("HTTP_RESPONSE");
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "failed"
    );
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
    let mut old = run.saved();
    old["session"]["attempts"][0]
        .as_object_mut()
        .unwrap()
        .remove("no_start_confirmed");
    run.save(&old);
    assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
    assert_eq!(mcp::resume(&run.state).unwrap().status, "failed");
    assert_eq!(backend.starts.len(), 1);
}

#[test]
fn native_failure_needs_confirmed_cleanup_or_a_definite_nonstart() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 3);
    let mut backend = Fake::for_run(&run);
    backend.start_diagnostic = Some("HTTP_START_REJECTED");
    mcp::run_native(&run.state, &mut backend).unwrap();
    let original = run.saved();
    for (code, definite, uncertain) in [
        ("HTTP_START_REJECTED", false, false),
        ("HTTP_RESPONSE", false, true),
        ("HTTP_RESPONSE", true, false),
        ("HTTP_START_AMBIGUOUS", true, true),
        ("HTTP_TRANSPORT", true, true),
        ("HTTP_STATUS", true, true),
        ("UNCLASSIFIED", false, true),
    ] {
        let mut old = original.clone();
        let attempt = &mut old["session"]["attempts"][0];
        attempt["receipt"]["diagnostic"]["code"] = json!(code);
        attempt["no_start_confirmed"] = json!(definite);
        run.save(&old);
        assert_eq!(
            mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()),
            uncertain,
            "{code}"
        );
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "failed"
        );
        assert_eq!(backend.starts.len(), 1);
    }
    let run = Run::new(Transport::Native, 3);
    let mut backend = Fake::for_run(&run);
    backend.cancel_poll = true;
    mcp::run_native(&run.state, &mut backend).unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    let mut old = run.saved();
    old["session"]["attempts"][0]["outcome"] = json!("failed");
    old["session"]["attempts"][0]["receipt"]["cleanup"] = json!("unconfirmed");
    run.save(&old);
    assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
    assert!(mcp::resume(&run.state).is_err());
    mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
    assert_eq!(backend.starts.len(), 1);
}

#[test]
fn cancelled_native_preflight_keeps_its_definite_nonstart_outcome() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 3);
    let mut backend = Fake::for_run(&run);
    backend.start_diagnostic = Some("CANCELLED");
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "failed"
    );
    let state = mcp::inspect_state(&run.state).unwrap();
    assert!(!mcp::has_in_flight(&state));
    let attempt = &run.saved()["session"]["attempts"][0];
    assert_eq!(attempt["outcome"], "failed");
    assert_eq!(attempt["no_start_confirmed"], true);
    assert_eq!(attempt["receipt"]["cleanup"], "not-started");
    assert_eq!(backend.starts.len(), 1);
    assert_eq!(backend.stops, 0);
}

#[test]
fn old_generic_start_status_is_uncertain_even_with_previous_nonstart_boolean() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 3);
    let mut backend = Fake::for_run(&run);
    backend.start_diagnostic = Some("HTTP_START_REJECTED");
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "failed"
    );
    assert!(!mcp::has_in_flight(
        &mcp::inspect_state(&run.state).unwrap()
    ));
    let mut old = run.saved();
    assert_eq!(old["session"]["attempts"][0]["no_start_confirmed"], true);
    let diagnostic = &mut old["session"]["attempts"][0]["receipt"]["diagnostic"];
    diagnostic["code"] = json!("HTTP_STATUS");
    diagnostic["message"] = json!("API returned HTTP 504. Gateway timeout");
    old["failure"] = diagnostic.clone();
    run.save(&old);
    assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
    assert_eq!(mcp::resume(&run.state).unwrap().status, "failed");
    assert!(mcp::recover_native_cleanup(&run.state, &mut backend).is_err());
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "failed"
    );
    assert_eq!(backend.starts.len(), 1);
    assert!(!run.pack.exists());
}

#[test]
fn interrupted_legacy_failed_start_without_receipt_cannot_issue_another_start() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for legacy_boolean in [None, Some(true)] {
        let run = Run::new(Transport::Native, 3);
        let mut backend = Fake::for_run(&run);
        backend.start_diagnostic = Some("HTTP_START_REJECTED");
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "failed"
        );
        assert!(!mcp::has_in_flight(
            &mcp::inspect_state(&run.state).unwrap()
        ));
        let mut interrupted = run.saved();
        interrupted["status"] = json!("needs-probes");
        interrupted["failure"] = Value::Null;
        let attempt = interrupted["session"]["attempts"][0]
            .as_object_mut()
            .unwrap();
        attempt.insert("receipt".into(), Value::Null);
        if let Some(value) = legacy_boolean {
            attempt.insert("no_start_confirmed".into(), json!(value));
        } else {
            attempt.remove("no_start_confirmed");
        }
        run.save(&interrupted);
        let saved = mcp::inspect_state(&run.state).unwrap();
        assert_eq!(saved.status, "needs-probes");
        assert!(mcp::has_in_flight(&saved));
        assert_eq!(mcp::resumable_info(&run.state).unwrap()["in_flight"], true);
        assert!(mcp::resume(&run.state).is_err());
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "cleanup-pending"
        );
        assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
        assert!(mcp::recover_native_cleanup(&run.state, &mut backend).is_err());
        assert_eq!(backend.starts.len(), 1);
        assert_eq!(backend.stops, 0);
        assert_eq!(mcp::resumable_info(&run.state).unwrap()["attempts"], 1);
        assert!(!run.pack.exists());
        assert!(!run.receipt.exists());
    }
}

fn age_checkpoint(run: &Run, closed_seconds: Option<i64>) {
    let mut saved = run.saved();
    let base = cqlmatic::environment::parse_time("2026-01-02T00:00:00Z").unwrap();
    let at = |seconds| {
        (base + time::Duration::seconds(seconds))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    saved["created_at"] = json!(at(0));
    saved["session"]["periods"] = json!([{"start":at(0),"end":closed_seconds.map(at)}]);
    for (index, attempt) in saved["session"]["attempts"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        attempt["dispatched_at"] = json!(at(index as i64 + 1));
        if attempt["cleanup"].is_object() {
            attempt["cleanup"]["last_failure"]["failed_at"] = json!(at(index as i64 + 2));
        }
        if attempt["answer_received_at"].is_string() {
            attempt["answer_received_at"] = json!(at(index as i64 + 2));
        }
    }
    saved["session"]["binding_sha256"] = json!(binding(&saved));
    run.save(&saved);
    mcp::inspect_state(&run.state).unwrap();
}

#[test]
fn native_resume_charges_recorded_work_instead_of_time_away() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let mut outcomes = Vec::new();
    let cases = [
        ("pending deletion", "complete", 2),
        ("pause save lost", "complete", 2),
        ("process stopped during a poll", "complete", 3),
        ("used active allowance", "MCP_DEADLINE", 1),
    ];
    for (case, _, _) in cases {
        let run = Run::new(Transport::Native, 4);
        let mut backend = Fake::for_run(&run);
        let needs_cleanup = match case {
            "pending deletion" => {
                backend.fail_stop_job = Some("native-job-1".into());
                assert_eq!(
                    mcp::run_native(&run.state, &mut backend).unwrap().status,
                    "cleanup-pending"
                );
                backend.fail_stop_job = None;
                true
            }
            "process stopped during a poll" => {
                backend.interrupt_poll = true;
                assert!(
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| mcp::run_native(
                        &run.state,
                        &mut backend
                    )))
                    .is_err()
                );
                true
            }
            _ => {
                backend.cancel_after = Some(1);
                assert_eq!(
                    mcp::run_native(&run.state, &mut backend).unwrap().status,
                    "paused"
                );
                network::CANCELLED.store(false, Ordering::Relaxed);
                let mut saved = run.saved();
                saved["status"] = json!("needs-probes");
                run.save(&saved);
                false
            }
        };
        age_checkpoint(&run, None);
        if case == "used active allowance" {
            let mut saved = run.saved();
            saved["created_at"] = json!("2026-01-01T23:00:00Z");
            saved["session"]["periods"][0]["start"] = saved["created_at"].clone();
            saved["session"]["binding_sha256"] = json!(binding(&saved));
            run.save(&saved);
        }
        if needs_cleanup {
            assert_eq!(
                mcp::recover_native_cleanup(&run.state, &mut backend)
                    .unwrap()
                    .status,
                "paused"
            );
        }
        let outcome = mcp::resume(&run.state)
            .and_then(|_| mcp::run_native(&run.state, &mut backend))
            .map(|result| result.status.to_owned())
            .unwrap_or_else(|diagnostic| diagnostic.code);
        outcomes.push((case, outcome, backend.starts.len()));
    }
    assert_eq!(
        outcomes,
        cases.map(|(case, status, starts)| (case, status.to_owned(), starts))
    );
}

#[test]
fn a_late_original_is_kept_and_pauses_the_run() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for phase in ["dispatched", "cancel-requested", "cleanup-pending"] {
        let run = Run::new(Transport::Mcp, 3);
        let id = run.probe();
        mcp::dispatch(&run.state, &id).unwrap();
        if phase == "cancel-requested" {
            mcp::pause(&run.state).unwrap();
        } else if phase == "cleanup-pending" {
            let timeout = run.directory.join("timeout.json");
            fs::write(&timeout, br#"{"result":[],"error":"client timeout"}"#).unwrap();
            assert_eq!(
                mcp::step_resumable(&run.state, &[(id.clone(), timeout)])
                    .unwrap()
                    .status,
                "cleanup-pending"
            );
        }
        age_checkpoint(&run, None);
        let original = run.directory.join("original.json");
        let raw = br#"{"result":[{"events":"10"}]}"#;
        fs::write(&original, raw).unwrap();
        let before = fs::read(&run.state).unwrap();
        assert_eq!(
            mcp::step_resumable(&run.state, &[("p-foreign".into(), original.clone())])
                .unwrap_err()
                .code,
            "MCP_UNKNOWN_PROBE"
        );
        assert_eq!(fs::read(&run.state).unwrap(), before);
        let output = mcp::step_resumable(&run.state, &[(id.clone(), original.clone())]).unwrap();
        assert_eq!(output.status, "paused", "{phase}");
        assert!(!output.terminal_failure);
        assert_eq!(output.diagnostics[0].code, "MCP_DEADLINE");
        assert_eq!(output.answered, 1);
        fs::remove_file(&original).unwrap();
        let saved = run.saved();
        assert_eq!(saved["session"]["attempts"][0]["outcome"], "complete");
        assert_eq!(saved["answers"][&id]["raw_sha256"], sha256_hex(raw));
        assert!(saved["session"]["periods"][0]["end"].is_string());
        assert_eq!(saved["session"]["attempts"].as_array().unwrap().len(), 1);

        // Without more time, nothing starts and nothing changes.
        assert_eq!(mcp::resume(&run.state).unwrap_err().code, "MCP_DEADLINE");
        assert!(mcp::dispatch(&run.state, &id).is_err());
        assert!(!run.pack.exists() && !run.receipt.exists());
        assert_eq!(run.saved(), saved);

        // The search itself must have been handed out within the time limit.
        let mut altered = saved.clone();
        altered["session"]["attempts"][0]["dispatched_at"] = json!("2026-01-02T00:02:00Z");
        run.save(&altered);
        assert_eq!(
            mcp::inspect_state(&run.state).unwrap_err().code,
            "MCP_STATE_TAMPERED"
        );
        run.save(&saved);
        let resumed = mcp::resume_with(&run.state, Some(60)).unwrap();
        assert_eq!((resumed.status, resumed.probes.len()), ("needs-probes", 1));
        // Only a resume gives more time, and only within its bounds.
        let resumed = run.saved();
        for (period, seconds) in [(0, 60), (1, 0), (1, 3601)] {
            let mut altered = resumed.clone();
            altered["session"]["periods"][period]["max_seconds"] = json!(seconds);
            run.save(&altered);
            assert_eq!(
                mcp::inspect_state(&run.state).unwrap_err().code,
                "MCP_STATE_TAMPERED",
                "{period} {seconds}"
            );
        }
        run.save(&resumed);
        let last = run.probe();
        mcp::dispatch(&run.state, &last).unwrap();
        assert_eq!(run.answer(&last).status, "complete", "{phase}");
    }
}

#[test]
fn only_a_relayed_run_gets_more_time() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for (transport, seconds, code) in [
        (Transport::Native, 60, "DISCOVERY_TRANSPORT"),
        (Transport::Mcp, 0, "DISCOVERY_EVIDENCE"),
        (Transport::Mcp, 3601, "DISCOVERY_EVIDENCE"),
    ] {
        let run = Run::new(transport, 2);
        let before = fs::read(&run.state).unwrap();
        let error = mcp::resume_with(&run.state, Some(seconds)).unwrap_err();
        assert_eq!(error.code, code, "{seconds}");
        assert_eq!(fs::read(&run.state).unwrap(), before);
    }
}

/// Saves the run as earlier releases did when the answer `raw` came after the time limit.
fn end_too_late(run: &Run, raw: &[u8]) -> Value {
    age_checkpoint(run, Some(400));
    let raw_hex: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut ended = run.saved();
    ended["status"] = json!("failed");
    ended["failure"] = json!({"code":"MCP_DEADLINE","severity":"error",
        "message":"Discovery active-time budget expired; pause and resume do not renew it."});
    let attempt = &mut ended["session"]["attempts"][0];
    attempt["outcome"] = json!("completed");
    attempt["terminal"] = json!({"file":run.directory.join("late.json"),"raw_hex":raw_hex,
        "raw_sha256":sha256_hex(raw),"exact_result_framing":true});
    run.save(&ended);
    ended
}

#[test]
fn a_run_that_an_earlier_release_ended_at_its_time_limit_stays_failed() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 3);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    let mut ended = end_too_late(&run, br#"{"result":[{"events":"10"}]}"#);
    for reply in [
        mcp::resume(&run.state).unwrap(),
        mcp::resume_with(&run.state, Some(60)).unwrap(),
        mcp::step_resumable(&run.state, &[]).unwrap(),
    ] {
        assert_eq!((reply.status, reply.answered), ("failed", 0));
        assert!(reply.diagnostics[0].message.contains("budget expired"));
    }
    assert_eq!(run.saved(), ended);
    for change in ["bytes", "status", "in time"] {
        let mut altered = ended.clone();
        match change {
            "bytes" => {
                altered["session"]["attempts"][0]["terminal"]["raw_sha256"] = json!("0".repeat(64))
            }
            "status" => {
                altered["status"] = json!("needs-probes");
                altered.as_object_mut().unwrap().remove("failure");
            }
            _ => altered["session"]["periods"][0]["end"] = json!("2026-01-02T00:01:00Z"),
        }
        run.save(&altered);
        assert_eq!(
            mcp::inspect_state(&run.state).unwrap_err().code,
            "MCP_STATE_TAMPERED",
            "{change}"
        );
    }
    released(&mut ended, "0.1.13");
    run.save(&ended);
    assert_eq!(mcp::inspect_state(&run.state).unwrap().status, "failed");
}

#[test]
fn late_rejected_originals_still_need_exact_cleanup() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let capped = serde_json::to_vec(&json!({"result":vec![json!({"events":"10"});10000]})).unwrap();
    for raw in [
        br#"{"result":[],"error":"client timeout"}"#.as_slice(),
        br#"{"result":[],"error":"synthetic tool error"}"#.as_slice(),
        br#"{"unexpected":"synthetic"}"#.as_slice(),
        br#"{"result":[{"events":"10"}],"partial":true}"#.as_slice(),
        br#"{"result":[]}"#.as_slice(),
        capped.as_slice(),
    ] {
        let run = Run::new(Transport::Mcp, 3);
        let id = run.probe();
        mcp::dispatch(&run.state, &id).unwrap();
        age_checkpoint(&run, None);
        let file = run.directory.join("rejected.json");
        fs::write(&file, raw).unwrap();
        let output = mcp::step_resumable(&run.state, &[(id.clone(), file)]).unwrap();
        let ended = mcp::normalize(raw).is_ok();
        assert_eq!(
            output.status,
            if ended { "paused" } else { "cleanup-pending" }
        );
        assert!(!output.terminal_failure);
        if ended {
            assert!(!mcp::has_in_flight(
                &mcp::inspect_state(&run.state).unwrap()
            ));
            assert!(output.diagnostics.iter().any(|d| d.code == "MCP_DEADLINE"));
            continue;
        }
        assert_eq!(output.answered, 0);
        assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
        assert!(mcp::resume(&run.state).is_err());
        assert!(mcp::dispatch(&run.state, &id).is_err());
        assert_eq!(
            run.saved()["session"]["attempts"][0]["outcome"],
            "cleanup-pending"
        );
        assert!(!run.pack.exists() && !run.receipt.exists());
    }
}

#[test]
fn complete_native_capture_graph_can_activate_after_budget_without_remote_calls() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for status in ["activation-blocked", "needs-probes"] {
        for seconds in [119, 120, 121] {
            let run = Run::new(Transport::Native, 2);
            let mut backend = Fake::for_run(&run);
            let held = storage::Writer::acquire(&run.pack).unwrap();
            assert_eq!(
                mcp::run_native(&run.state, &mut backend).unwrap().status,
                "activation-blocked"
            );
            drop(held);
            let mut saved = run.saved();
            saved["status"] = json!(status);
            run.save(&saved);
            age_checkpoint(&run, Some(seconds));
            let captures = run.saved()["session"]["captures"].clone();
            let attempts = run.saved()["session"]["attempts"].clone();
            let calls = (backend.starts.len(), backend.polls, backend.stops);
            let output = mcp::run_native(&run.state, &mut backend).unwrap();
            assert_eq!(output.status, "complete", "{status} {seconds}");
            assert_eq!(output.answered, 2);
            assert_eq!((backend.starts.len(), backend.polls, backend.stops), calls);
            assert_eq!(run.saved()["session"]["captures"], captures);
            assert_eq!(run.saved()["session"]["attempts"], attempts);
            let receipt: Value = serde_json::from_slice(&fs::read(&run.receipt).unwrap()).unwrap();
            for capture in receipt["captures"].as_array().unwrap() {
                let id = discovery::probe_id_for(
                    "synthetic_view",
                    capture["probe"]["query"].as_str().unwrap(),
                    capture["probe"]["start"].as_str().unwrap(),
                    capture["probe"]["end"].as_str().unwrap(),
                );
                assert_eq!(*capture, captures[&id]);
            }
            let pack: Value = serde_json::from_slice(&fs::read(&run.pack).unwrap()).unwrap();
            assert!(pack.to_string().contains("ngsiem-api"));
            assert!(!pack.to_string().contains("mcp-observation"));
        }
    }
}

#[test]
fn incomplete_native_graph_never_starts_or_reserves_on_activation_retry() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    for (status, seconds) in [
        ("needs-probes", 120),
        ("activation-blocked", 119),
        ("activation-blocked", 120),
    ] {
        network::CANCELLED.store(false, Ordering::Relaxed);
        let run = Run::new(Transport::Native, 3);
        let mut backend = Fake::for_run(&run);
        backend.cancel_after = Some(1);
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "paused"
        );
        network::CANCELLED.store(false, Ordering::Relaxed);
        let mut saved = run.saved();
        saved["status"] = json!(status);
        run.save(&saved);
        age_checkpoint(&run, Some(seconds));
        let before = fs::read(&run.state).unwrap();
        let calls = (backend.starts.len(), backend.polls, backend.stops);
        let output = mcp::run_native(&run.state, &mut backend);
        if status == "needs-probes" {
            assert_eq!(output.unwrap_err().code, "MCP_DEADLINE");
        } else {
            let output = output.unwrap();
            assert_eq!(output.status, "activation-blocked");
            assert_eq!(output.diagnostics[0].code, "DISCOVERY_CAPTURE_REQUIRED");
        }
        assert_eq!(fs::read(&run.state).unwrap(), before);
        assert_eq!((backend.starts.len(), backend.polls, backend.stops), calls);
        assert!(!run.pack.exists() && !run.receipt.exists());
    }
}

#[test]
fn explicit_native_resume_can_activate_complete_paused_graph_after_budget() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    for completed in [1, 2] {
        network::CANCELLED.store(false, Ordering::Relaxed);
        let run = Run::new(Transport::Native, 3);
        let mut backend = Fake::for_run(&run);
        backend.cancel_after = Some(completed);
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "paused"
        );
        network::CANCELLED.store(false, Ordering::Relaxed);
        age_checkpoint(&run, Some(120));
        let saved = run.saved();
        let calls = (backend.starts.len(), backend.polls, backend.stops);
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "paused"
        );
        assert_eq!(run.saved(), saved);
        let output = mcp::resume(&run.state);
        if completed == 2 {
            assert_eq!(output.unwrap().status, "complete");
            assert_eq!(
                run.saved()["session"]["periods"],
                saved["session"]["periods"]
            );
            assert_eq!(
                run.saved()["session"]["captures"],
                saved["session"]["captures"]
            );
            assert_eq!(
                run.saved()["session"]["attempts"],
                saved["session"]["attempts"]
            );
            assert!(run.pack.exists() && run.receipt.exists());
        } else {
            assert_eq!(output.unwrap_err().code, "MCP_DEADLINE");
            assert_eq!(run.saved(), saved);
            assert!(!run.pack.exists() && !run.receipt.exists());
        }
        assert_eq!((backend.starts.len(), backend.polls, backend.stops), calls);
    }
}

#[test]
fn cached_native_activation_keeps_predecessor_binding() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for status in ["activation-blocked", "needs-probes", "paused"] {
        let run = Run::new(Transport::Native, 2);
        let mut backend = Fake::for_run(&run);
        let held = storage::Writer::acquire(&run.pack).unwrap();
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "activation-blocked"
        );
        drop(held);
        let mut saved = run.saved();
        saved["status"] = json!(status);
        run.save(&saved);
        age_checkpoint(&run, Some(120));
        replace_starting_pack(&run);
        let pack = fs::read(&run.pack).unwrap();
        let state = fs::read(&run.state).unwrap();
        let calls = (backend.starts.len(), backend.polls, backend.stops);
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap_err().code,
            "MCP_ACTIVATION_CONFLICT"
        );
        assert_eq!(
            mcp::resume(&run.state).unwrap_err().code,
            "MCP_ACTIVATION_CONFLICT"
        );
        assert_eq!(fs::read(&run.pack).unwrap(), pack);
        assert_eq!(fs::read(&run.state).unwrap(), state);
        assert_eq!((backend.starts.len(), backend.polls, backend.stops), calls);
        assert!(!run.receipt.exists());
    }
}

fn hosted_error_checkpoint(resumable: bool, raw: &[u8]) -> Run {
    let mut run = Run::new(Transport::Mcp, 3);
    if !resumable {
        let request = serde_json::from_value(run.saved()["request"].clone()).unwrap();
        run.state = run.directory.join("legacy.json");
        mcp::init(request, &run.state, &run.pack, &run.receipt).unwrap();
    }
    let id = if resumable {
        run.probe()
    } else {
        mcp::step(&run.state, &[]).unwrap().probes[0]["probe_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    if resumable {
        mcp::dispatch(&run.state, &id).unwrap();
    }
    let file = run.directory.join("hosted-error.json");
    fs::write(&file, raw).unwrap();
    mcp::step(&run.state, &[(id, file)]).unwrap();
    if resumable {
        let mut saved = run.saved();
        let evidence = saved["session"]["attempts"][0]["terminal"].take();
        saved["session"]["attempts"][0]["outcome"] = json!("cleanup-pending");
        saved["session"]["attempts"][0]["rejected_results"] = json!([{
            "evidence":evidence,"diagnostic":mcp::normalize(raw).unwrap_err()
        }]);
        saved["status"] = json!("cleanup-pending");
        saved["session"]["periods"][0]["end"] = Value::Null;
        run.save(&saved);
    }
    run
}

fn diagnostic_pointer(saved: &Value) -> String {
    if saved["schema_version"] == 3 {
        "/session/attempts/0/rejected_results/0/diagnostic".into()
    } else {
        format!(
            "/answers/{}/diagnostic",
            saved["answers"].as_object().unwrap().keys().next().unwrap()
        )
    }
}

#[test]
fn earlier_hosted_error_checkpoints_preserve_the_original_shape_diagnostic() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for resumable in [false, true] {
        for raw in [
            include_bytes!("fixtures/mcp/hosted-timeout.json").as_slice(),
            include_bytes!("fixtures/mcp/hosted-rejected.json").as_slice(),
            include_bytes!("fixtures/mcp/hosted-poll-failed.json").as_slice(),
        ] {
            let run = hosted_error_checkpoint(resumable, raw);
            let mut saved = run.saved();
            released(&mut saved, "0.1.6");
            let pointer = diagnostic_pointer(&saved);
            *saved.pointer_mut(&pointer).unwrap() = serde_json::to_value(Diagnostic::error(
                "MCP_SHAPE",
                "MCP search result must have a result array",
            ))
            .unwrap();
            if !resumable {
                saved["failure"] = saved.pointer(&pointer).unwrap().clone();
            }
            run.save(&saved);
            assert!(mcp::inspect_state(&run.state).is_ok());
            assert_eq!(run.saved(), saved);
            if resumable {
                assert!(mcp::has_in_flight(&mcp::inspect_state(&run.state).unwrap()));
                assert_eq!(
                    mcp::resume(&run.state).unwrap_err().code,
                    "MCP_STATE_PRODUCER"
                );
                assert_eq!(
                    mcp::pause(&run.state).unwrap_err().code,
                    "MCP_STATE_PRODUCER"
                );
                assert_eq!(run.saved(), saved);
            }
        }
    }
}

#[test]
fn earlier_error_envelope_checkpoints_preserve_their_original_diagnostic() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for (raw, code, message) in [
        (
            include_bytes!("fixtures/mcp/hosted-timeout-error-envelope.json").as_slice(),
            "MCP_DEADLINE",
            "MCP search tool reported a timeout",
        ),
        (
            include_bytes!("fixtures/mcp/hosted-timeout-success-envelope.json").as_slice(),
            "MCP_SHAPE",
            "MCP search result must have a result array",
        ),
    ] {
        let run = hosted_error_checkpoint(false, raw);
        let mut saved = run.saved();
        released(&mut saved, "0.1.6");
        let pointer = diagnostic_pointer(&saved);
        *saved.pointer_mut(&pointer).unwrap() =
            serde_json::to_value(Diagnostic::error(code, message)).unwrap();
        saved["failure"] = saved.pointer(&pointer).unwrap().clone();
        run.save(&saved);
        assert!(mcp::inspect_state(&run.state).is_ok(), "{code}");
        assert_eq!(run.saved(), saved);
    }
}

#[test]
fn earlier_hosted_error_checkpoints_reject_edited_diagnostics_and_bytes() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for resumable in [false, true] {
        let run = hosted_error_checkpoint(
            resumable,
            include_bytes!("fixtures/mcp/hosted-timeout.json"),
        );
        let mut saved = run.saved();
        released(&mut saved, "0.1.6");
        let pointer = diagnostic_pointer(&saved);
        *saved.pointer_mut(&pointer).unwrap() = serde_json::to_value(Diagnostic::error(
            "MCP_SHAPE",
            "MCP search result must have a result array",
        ))
        .unwrap();
        if !resumable {
            saved["failure"] = saved.pointer(&pointer).unwrap().clone();
        }
        for change in ["message", "code", "bytes", "current-producer"] {
            // Resumable checkpoints bind rejected answers by their bytes.
            if resumable && change != "bytes" {
                continue;
            }
            let mut edited = saved.clone();
            if change == "bytes" {
                let hex = if resumable {
                    "/session/attempts/0/rejected_results/0/evidence/raw_hex".to_owned()
                } else {
                    pointer.replace("diagnostic", "raw_hex")
                };
                *edited.pointer_mut(&hex).unwrap() = json!("00");
            } else if change == "current-producer" {
                edited["producer_version"] = json!(env!("CARGO_PKG_VERSION"));
            } else {
                edited.pointer_mut(&pointer).unwrap()[change] = json!("edited");
            }
            run.save(&edited);
            assert_eq!(
                mcp::inspect_state(&run.state).unwrap_err().code,
                "MCP_STATE_TAMPERED",
                "{resumable} {change}"
            );
        }
    }
}

#[test]
fn current_hosted_error_checkpoints_store_the_new_diagnostic() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for resumable in [false, true] {
        for (raw, code) in [
            (
                include_bytes!("fixtures/mcp/hosted-timeout.json").as_slice(),
                "MCP_DEADLINE",
            ),
            (
                include_bytes!("fixtures/mcp/hosted-rejected.json").as_slice(),
                "MCP_TOOL_ERROR",
            ),
            (
                include_bytes!("fixtures/mcp/hosted-poll-failed.json").as_slice(),
                "MCP_TOOL_ERROR",
            ),
        ] {
            let run = if resumable {
                let run = Run::new(Transport::Mcp, 3);
                let id = run.probe();
                mcp::dispatch(&run.state, &id).unwrap();
                let file = run.directory.join("answer.json");
                fs::write(&file, raw).unwrap();
                let output = mcp::step_resumable(&run.state, &[(id, file)]).unwrap();
                assert_eq!(output.status, "paused");
                assert_eq!(output.diagnostics[0].code, code);
                assert!(mcp::inspect_state(&run.state).is_ok());
                continue;
            } else {
                hosted_error_checkpoint(false, raw)
            };
            let saved = run.saved();
            assert_eq!(
                saved.pointer(&diagnostic_pointer(&saved)).unwrap()["code"],
                code
            );
            assert!(mcp::inspect_state(&run.state).is_ok());
        }
    }
}

fn ending_answers() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "timed-out",
            include_bytes!("fixtures/mcp/hosted-timeout.json").to_vec(),
        ),
        (
            "not-started",
            include_bytes!("fixtures/mcp/hosted-rejected.json").to_vec(),
        ),
        (
            "failed-after-start",
            include_bytes!("fixtures/mcp/hosted-poll-failed.json").to_vec(),
        ),
        (
            "completed-unusable",
            br#"{"result":[],"trace_id":"empty-answer"}"#.to_vec(),
        ),
        (
            "completed-unusable",
            serde_json::to_vec(
                &json!({"result":vec![json!({"events":"1"});10000],"trace_id":"capped-answer"}),
            )
            .unwrap(),
        ),
    ]
}

/// A search without an answer is paid for as well. What is left has to be enough for the rest.
#[test]
fn a_relayed_run_stops_when_lost_searches_leave_too_few_for_its_census() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for (max_queries, status) in [(3, "failed"), (4, "needs-probes")] {
        let request = mcp::resumable_request(&Run::new(Transport::Mcp, 1).state).unwrap();
        let mut request = json!(request);
        request["census"] = json!(true);
        request["sources"] = json!([]);
        request["max_queries"] = json!(max_queries);
        let run = Run::with_request(Transport::Mcp, serde_json::from_value(request).unwrap());
        let id = run.probe();
        let file = run.directory.join("census.json");
        let answer = |raw: &[u8]| {
            mcp::dispatch(&run.state, &id).unwrap();
            fs::write(&file, raw).unwrap();
            mcp::step_resumable(&run.state, &[(id.clone(), file.clone())]).unwrap()
        };
        let (_, timed_out) = &ending_answers()[0];
        assert_eq!(answer(timed_out).status, "paused");
        mcp::resume(&run.state).unwrap();
        let step = answer(
            br##"{"result":[{"#repo":"one","events":"9"},{"#repo":"two","events":"9"}],"trace_id":"census"}"##,
        );
        let report = json!(step).to_string();
        assert_eq!((step.status, step.answered), (status, 1), "{report}");
        let says = report.contains("1 search gave no answer");
        assert_eq!(says, status == "failed", "{report}");
        assert!(!mcp::has_in_flight(
            &mcp::inspect_state(&run.state).unwrap()
        ));
    }
}

#[test]
fn final_answers_pause_charged_attempts_and_resume_the_same_probe() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for (label, raw) in ending_answers() {
        for phase in ["needs-probes", "cancel-requested", "cleanup-pending"] {
            let run = Run::new(Transport::Mcp, 4);
            let id = run.probe();
            mcp::dispatch(&run.state, &id).unwrap();
            let file = run.directory.join("final.json");
            if phase == "cancel-requested" {
                mcp::pause(&run.state).unwrap();
            }
            if phase == "cleanup-pending" {
                fs::write(&file, br#"{"unexpected":1}"#).unwrap();
                mcp::step_resumable(&run.state, &[(id.clone(), file.clone())]).unwrap();
            }
            fs::write(&file, &raw).unwrap();
            let output = mcp::step_resumable(&run.state, &[(id.clone(), file.clone())]).unwrap();
            assert_eq!(output.status, "paused");
            assert_eq!(output.exit_code(), 3);
            assert_eq!(output.answered, 0);
            assert_eq!(output.diagnostics[1].code, "DISCOVERY_ATTEMPT_ENDED");
            let saved = run.saved();
            let attempt = &saved["session"]["attempts"][0];
            assert_eq!(attempt["outcome"], label);
            assert_eq!(attempt["terminal"]["raw_sha256"], sha256_hex(&raw));
            assert_eq!(
                attempt["rejected_results"].as_array().map_or(0, Vec::len),
                usize::from(phase == "cleanup-pending")
            );
            assert!(saved["session"]["periods"][0]["end"].is_string());
            assert_eq!(mcp::resumable_info(&run.state).unwrap()["attempts"], 1);
            assert!(!mcp::has_in_flight(
                &mcp::inspect_state(&run.state).unwrap()
            ));
            assert!(mcp::dispatch(&run.state, &id).is_err());
            assert!(mcp::step_resumable(&run.state, &[(id.clone(), file.clone())]).is_err());
            assert!(
                mcp::settle_cancelled(&run.state, &id, &cancellation_proof(&run, &id)).is_err()
            );
            let resumed = mcp::resume(&run.state).unwrap();
            assert_eq!(resumed.probes[0]["probe_id"], id);
            mcp::dispatch(&run.state, &id).unwrap();
            let before = fs::read(&run.state).unwrap();
            assert_eq!(
                mcp::step_resumable(&run.state, &[(id.clone(), file.clone())])
                    .unwrap_err()
                    .code,
                "MCP_RESULT_REUSED"
            );
            assert_eq!(fs::read(&run.state).unwrap(), before);
            let next = run.answer(&id);
            let other = next.probes[0]["probe_id"].as_str().unwrap();
            mcp::dispatch(&run.state, other).unwrap();
            assert_eq!(run.answer(other).status, "complete");
            assert_eq!(run.saved()["session"]["attempts"][0], *attempt);
        }
    }
}

/// One row that carries a count, but not the row of `count(as=events)`.
fn answers_of_other_searches() -> [Value; 3] {
    [
        json!([{"#repo":"synthetic_repo","#type":"example-parser","events":"1"}]),
        json!([{"events":"10","_count":"10"}]),
        json!([{"_count":"10"}]),
    ]
}

#[test]
fn the_answer_of_another_search_is_no_volume() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for rows in answers_of_other_searches() {
        let run = Run::new(Transport::Mcp, 4);
        let id = run.probe();
        mcp::dispatch(&run.state, &id).unwrap();
        let file = run.directory.join("other.json");
        fs::write(&file, json!({"result":rows}).to_string()).unwrap();
        let output = mcp::step_resumable(&run.state, &[(id.clone(), file)]).unwrap();
        assert_eq!((output.status, output.answered), ("paused", 0), "{rows}");
        let message = &output.diagnostics[0].message;
        assert!(message.contains("another search"), "{message}");
        assert_eq!(
            run.saved()["session"]["attempts"][0]["outcome"],
            "completed-unusable"
        );
        // The right answer to the same search is still accepted.
        assert_eq!(mcp::resume(&run.state).unwrap().probes[0]["probe_id"], id);
        mcp::dispatch(&run.state, &id).unwrap();
        assert_eq!(run.answer(&id).answered, 1);

        let run = Run::new(Transport::Native, 4);
        let mut backend = Fake::for_run(&run);
        backend.answers.insert(id, rows.as_array().unwrap().clone());
        let output = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!((output.status, output.answered), ("failed", 0), "{rows}");
        assert!(!run.pack.exists());
    }
}

#[test]
fn a_saved_run_that_accepted_such_an_answer_still_loads_and_finishes() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for rows in answers_of_other_searches() {
        let run = Run::new(Transport::Mcp, 4);
        let id = run.probe();
        mcp::dispatch(&run.state, &id).unwrap();
        let other = run.answer(&id).probes[0]["probe_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let raw = json!({"result":rows}).to_string();
        let mut saved = run.saved();
        saved["answers"][&id]["raw_hex"] =
            json!(raw.bytes().map(|b| format!("{b:02x}")).collect::<String>());
        saved["answers"][&id]["raw_sha256"] = json!(sha256_hex(raw.as_bytes()));
        run.save(&saved);
        mcp::dispatch(&run.state, &other).unwrap();
        assert_eq!(run.answer(&other).status, "complete", "{rows}");
        mcp::inspect_state(&run.state).unwrap();
        assert!(run.pack.exists());
    }
}

#[test]
fn a_saved_run_that_took_such_an_answer_too_late_still_loads() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for rows in answers_of_other_searches() {
        let run = Run::new(Transport::Mcp, 4);
        let id = run.probe();
        mcp::dispatch(&run.state, &id).unwrap();
        end_too_late(&run, json!({"result":rows}).to_string().as_bytes());
        assert_eq!(mcp::inspect_state(&run.state).unwrap().status, "failed");
    }
}

#[test]
fn final_answer_proofs_reject_tampering_and_enforce_budgets() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for (label, raw) in ending_answers() {
        let run = Run::new(Transport::Mcp, 1);
        let id = run.probe();
        mcp::dispatch(&run.state, &id).unwrap();
        let file = run.directory.join("final.json");
        fs::write(&file, &raw).unwrap();
        mcp::step_resumable(&run.state, &[(id.clone(), file.clone())]).unwrap();
        let saved = run.saved();
        for change in [
            "label",
            "terminal",
            "bytes",
            "hash",
            "producer",
            "native",
            "unrecognized",
        ] {
            let mut edited = saved.clone();
            match change {
                "label" => {
                    edited["session"]["attempts"][0]["outcome"] = json!(if label == "timed-out" {
                        "not-started"
                    } else {
                        "timed-out"
                    })
                }
                "terminal" => edited["session"]["attempts"][0]["terminal"] = Value::Null,
                "bytes" => edited["session"]["attempts"][0]["terminal"]["raw_hex"] = json!("00"),
                "hash" => edited["session"]["attempts"][0]["terminal"]["raw_sha256"] = json!("bad"),
                "producer" => released(&mut edited, "0.1.6"),
                "native" => edited["session"]["transport"] = json!("native"),
                _ => {
                    edited["session"]["attempts"][0]["terminal"]["raw_hex"] = json!("7b7d");
                    edited["session"]["attempts"][0]["terminal"]["raw_sha256"] =
                        json!(sha256_hex(b"{}"));
                }
            }
            run.save(&edited);
            assert_eq!(
                mcp::inspect_state(&run.state).unwrap_err().code,
                "MCP_STATE_TAMPERED",
                "{change}"
            );
        }
        run.save(&saved);
        assert_eq!(mcp::resume(&run.state).unwrap().status, "failed");
        let late = Run::new(Transport::Mcp, 2);
        let id = late.probe();
        mcp::dispatch(&late.state, &id).unwrap();
        age_checkpoint(&late, None);
        let file = late.directory.join("late.json");
        fs::write(&file, &raw).unwrap();
        let output = mcp::step_resumable(&late.state, &[(id, file)]).unwrap();
        assert_eq!(output.status, "paused");
        assert_eq!(output.exit_code(), 3);
        assert!(output.diagnostics.iter().any(|d| d.code == "MCP_DEADLINE"));
        assert!(mcp::inspect_state(&late.state).is_ok());
    }
}

#[test]
fn zero_population_total_ends_without_accepting_the_measurement() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let seed = Run::new(Transport::Mcp, 20);
    let mut request = seed.saved()["request"].clone();
    request["depth"] = json!("full");
    let run = Run::with_request(Transport::Mcp, serde_json::from_value(request).unwrap());
    loop {
        let output = mcp::step_resumable(&run.state, &[]).unwrap();
        let probe = &output.probes[0];
        let id = probe["probe_id"].as_str().unwrap();
        mcp::dispatch(&run.state, id).unwrap();
        let kind = probe["kind"].as_str().unwrap();
        let rows = match kind {
            "volume" => json!([{"events":10}]),
            "fieldset" => json!([{"field":"user"}]),
            "volume-dataset" => json!([{"total":10}]),
            "tag-batch" => {
                let mut row = json!({"total":10});
                for index in 0..probe["fields"].as_array().unwrap().len() {
                    row[format!("c{index}")] = json!(0);
                }
                json!([row])
            }
            "population" => json!([{"total":0,"c0":0}]),
            other => panic!("Unexpected {other}"),
        };
        let file = run.directory.join("population.json");
        fs::write(&file, serde_json::to_vec(&json!({"result":rows})).unwrap()).unwrap();
        let output = mcp::step_resumable(&run.state, &[(id.into(), file)]).unwrap();
        if kind == "population" {
            assert_eq!(output.status, "paused");
            assert_eq!(
                run.saved()["session"]["attempts"]
                    .as_array()
                    .unwrap()
                    .last()
                    .unwrap()["outcome"],
                "completed-unusable"
            );
            assert!(mcp::inspect_state(&run.state).is_ok());
            break;
        }
    }
}

#[test]
fn copied_final_proof_cannot_settle_a_later_attempt_on_load() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 4);
    let id = run.probe();
    let file = run.directory.join("final.json");
    mcp::dispatch(&run.state, &id).unwrap();
    fs::write(&file, include_bytes!("fixtures/mcp/hosted-timeout.json")).unwrap();
    mcp::step_resumable(&run.state, &[(id.clone(), file.clone())]).unwrap();
    mcp::resume(&run.state).unwrap();
    mcp::dispatch(&run.state, &id).unwrap();
    fs::write(&file, include_bytes!("fixtures/mcp/hosted-rejected.json")).unwrap();
    mcp::step_resumable(&run.state, &[(id, file)]).unwrap();
    let mut saved = run.saved();
    saved["session"]["attempts"][1]["terminal"] =
        saved["session"]["attempts"][0]["terminal"].clone();
    saved["session"]["attempts"][1]["outcome"] = json!("timed-out");
    run.save(&saved);
    assert_eq!(
        mcp::inspect_state(&run.state).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );
}

#[test]
fn identical_identifier_free_answers_end_separate_attempts() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for traces in [
        [None, None],
        [Some(""), Some("")],
        [Some("first"), Some("first")],
        [Some("first"), Some("second")],
    ] {
        let run = Run::new(Transport::Mcp, 4);
        let id = run.probe();
        let file = run.directory.join("empty.json");
        for (index, trace) in traces.iter().enumerate() {
            if index > 0 {
                mcp::resume(&run.state).unwrap();
            }
            mcp::dispatch(&run.state, &id).unwrap();
            let mut answer = json!({"result":[]});
            if let Some(trace) = trace {
                answer["trace_id"] = json!(trace);
            }
            fs::write(&file, serde_json::to_vec(&answer).unwrap()).unwrap();
            let before = fs::read(&run.state).unwrap();
            let result = mcp::step_resumable(&run.state, &[(id.clone(), file.clone())]);
            if index == 1 && traces[0].is_some_and(|id| !id.is_empty()) && traces[0] == traces[1] {
                assert_eq!(result.unwrap_err().code, "MCP_RESULT_REUSED");
                assert_eq!(before, fs::read(&run.state).unwrap());
            } else {
                assert_eq!(result.unwrap().status, "paused");
                assert_eq!(
                    run.saved()["session"]["attempts"][index]["outcome"],
                    "completed-unusable"
                );
                mcp::inspect_state(&run.state).unwrap();
            }
        }
    }
}

#[test]
fn cutoff_job_identifier_prevents_reusing_an_untraced_answer() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 4);
    let id = run.probe();
    let file = run.directory.join("cutoff.json");
    let mut body: Value =
        serde_json::from_slice(include_bytes!("fixtures/mcp/hosted-timeout.json")).unwrap();
    body.as_object_mut().unwrap().remove("trace_id");
    fs::write(&file, serde_json::to_vec(&body).unwrap()).unwrap();
    mcp::dispatch(&run.state, &id).unwrap();
    mcp::step_resumable(&run.state, &[(id.clone(), file.clone())]).unwrap();
    mcp::resume(&run.state).unwrap();
    mcp::dispatch(&run.state, &id).unwrap();
    let before = fs::read(&run.state).unwrap();
    assert_eq!(
        mcp::step_resumable(&run.state, &[(id, file)])
            .unwrap_err()
            .code,
        "MCP_RESULT_REUSED"
    );
    assert_eq!(before, fs::read(&run.state).unwrap());
    mcp::inspect_state(&run.state).unwrap();
}

#[test]
fn a_repeated_refused_file_is_kept_once_and_leaves_room_for_other_results() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 4);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();

    let mut after_first = Vec::new();
    let mut after_second = Vec::new();
    for delivery in 1..=20 {
        let file = run.directory.join(format!("repeat-{delivery}.json"));
        fs::write(&file, br#"{"unexpected":"synthetic"}"#).unwrap();
        let output = mcp::step_resumable(&run.state, &[(id.clone(), file)]).unwrap();
        assert_eq!(output.status, "cleanup-pending");
        assert_eq!(output.exit_code(), 3);
        assert_eq!(output.diagnostics[0].code, "MCP_SHAPE");
        assert_eq!(
            run.saved()["session"]["attempts"][0]["rejected_results"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        if delivery == 1 {
            after_first = fs::read(&run.state).unwrap();
        } else if delivery == 2 {
            after_second = fs::read(&run.state).unwrap();
            assert_eq!(after_second, after_first);
        }
    }
    assert_eq!(fs::read(&run.state).unwrap(), after_second);

    for n in 1..=15 {
        let file = run.directory.join(format!("distinct-{n}.json"));
        fs::write(&file, format!(r#"{{"unexpected":{n}}}"#)).unwrap();
        let output = mcp::step_resumable(&run.state, &[(id.clone(), file)]).unwrap();
        assert_eq!(output.status, "cleanup-pending");
        assert_eq!(output.exit_code(), 3);
        assert_eq!(output.diagnostics[0].code, "MCP_SHAPE");
    }
    assert_eq!(
        run.saved()["session"]["attempts"][0]["rejected_results"]
            .as_array()
            .unwrap()
            .len(),
        16
    );

    let full_checkpoint = fs::read(&run.state).unwrap();
    let seventeenth = run.directory.join("distinct-16.json");
    fs::write(&seventeenth, br#"{"unexpected":16}"#).unwrap();
    assert_eq!(
        mcp::step_resumable(&run.state, &[(id.clone(), seventeenth)])
            .unwrap_err()
            .code,
        "MCP_REJECTION_LIMIT"
    );
    assert_eq!(fs::read(&run.state).unwrap(), full_checkpoint);

    let third_again = run.directory.join("distinct-3-again.json");
    fs::write(&third_again, br#"{"unexpected":3}"#).unwrap();
    let repeated = mcp::step_resumable(&run.state, &[(id.clone(), third_again)]).unwrap();
    assert_eq!(repeated.status, "cleanup-pending");
    assert_eq!(repeated.exit_code(), 3);
    assert_eq!(repeated.diagnostics[0].code, "MCP_SHAPE");
    assert_eq!(fs::read(&run.state).unwrap(), full_checkpoint);

    let settled = run.answer(&id);
    assert_eq!(settled.status, "paused");
    assert_eq!(settled.answered, 1);
    mcp::inspect_state(&run.state).unwrap();
}

#[test]
fn repeated_refused_file_during_cancel_requested_preserves_status_and_bytes() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 4);
    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();

    let first = run.directory.join("bad-1.json");
    fs::write(&first, br#"{"unexpected":"paused"}"#).unwrap();
    let refused = mcp::step_resumable(&run.state, &[(id.clone(), first)]).unwrap();
    assert_eq!(refused.status, "cleanup-pending");

    let cancelling = mcp::pause(&run.state).unwrap();
    assert_eq!(cancelling.status, "cancel-requested");
    let before = fs::read(&run.state).unwrap();

    let second = run.directory.join("bad-2.json");
    fs::write(&second, br#"{"unexpected":"paused"}"#).unwrap();
    let again = mcp::step_resumable(&run.state, &[(id, second)]).unwrap();
    assert_eq!(again.status, "cancel-requested");
    assert_eq!(again.exit_code(), 3);
    assert_eq!(again.diagnostics[0].code, "MCP_SHAPE");
    assert_eq!(fs::read(&run.state).unwrap(), before);
    assert_eq!(
        run.saved()["session"]["attempts"][0]["rejected_results"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn cancellation_report_fields_exposes_held_fields_without_host_attestation() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Mcp, 4);
    assert!(mcp::cancellation_report_fields(&mcp::inspect_state(&run.state).unwrap()).is_none());

    let id = run.probe();
    mcp::dispatch(&run.state, &id).unwrap();
    let mut fields = mcp::cancellation_report_fields(&mcp::inspect_state(&run.state).unwrap())
        .expect("dispatched attempt exposes held fields");
    let saved = run.saved();
    let attempt = &saved["session"]["attempts"][0];
    assert_eq!(fields["schema_version"], 1);
    assert_eq!(fields["request_sha256"], saved["request_sha256"]);
    assert_eq!(fields["probe_id"], id);
    assert_eq!(fields["repository"], "synthetic_view");
    assert_eq!(
        fields["query_sha256"],
        sha256_hex(attempt["probe"]["query"].as_str().unwrap().as_bytes())
    );
    assert_eq!(fields["start"], attempt["probe"]["start"]);
    assert_eq!(fields["end"], attempt["probe"]["end"]);
    assert_eq!(fields["dispatched_at"], attempt["dispatched_at"]);
    for host_field in ["outcome", "cleanup", "caller_assertion"] {
        assert!(fields.get(host_field).is_none(), "{host_field}");
    }

    let bad = run.directory.join("bad.json");
    fs::write(&bad, br#"{"unexpected":true}"#).unwrap();
    mcp::step_resumable(&run.state, &[(id.clone(), bad)]).unwrap();
    assert_eq!(
        mcp::cancellation_report_fields(&mcp::inspect_state(&run.state).unwrap()),
        Some(fields.clone())
    );

    let incomplete = run.directory.join("incomplete-cancel.json");
    fs::write(&incomplete, serde_json::to_vec(&fields).unwrap()).unwrap();
    let err = mcp::settle_cancelled(&run.state, &id, &incomplete).unwrap_err();
    assert_eq!(err.code, "MCP_CLEANUP_EVIDENCE");
    assert!(err.message.contains("cqlmatic --schema inventory"));

    let object = fields.as_object_mut().unwrap();
    object.insert("outcome".into(), json!("cancelled"));
    object.insert("cleanup".into(), json!("confirmed"));
    object.insert(
        "caller_assertion".into(),
        json!("exact-host-attempt-terminal-cleanup"),
    );
    let complete = run.directory.join("complete-cancel.json");
    fs::write(&complete, serde_json::to_vec(&fields).unwrap()).unwrap();
    let settled = mcp::settle_cancelled(&run.state, &id, &complete).unwrap();
    assert_eq!(settled.status, "paused");
    assert!(mcp::cancellation_report_fields(&mcp::inspect_state(&run.state).unwrap()).is_none());

    let native = Run::new(Transport::Native, 2);
    assert!(mcp::cancellation_report_fields(&mcp::inspect_state(&native.state).unwrap()).is_none());
}

fn full_native_fixture(select_fields: bool) -> (Run, Fake) {
    let mut request: DiscoverRequest =
        serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
    if select_fields {
        request.population_fields.push(discovery::FieldSelection {
            source: request.sources[0].clone(),
            fields: vec!["#type".into(), "user".into()],
        });
    }
    let mut answers = std::collections::BTreeMap::new();
    loop {
        let probes = discovery::frontier(&request, &answers).unwrap();
        if probes.is_empty() {
            break;
        }
        for probe in probes {
            let raw = match (probe.kind.as_str(), probe.field.as_deref()) {
                ("volume-dataset", _) => include_str!("../examples/mcp/volume-dataset.json"),
                ("tag-batch", _) => include_str!("../examples/mcp/tags.json"),
                ("fieldset", _) => include_str!("../examples/mcp/fieldset.json"),
                ("population", _) => include_str!("../examples/mcp/population.json"),
                ("value-facet", _) => include_str!("../examples/mcp/value.json"),
                ("value-sample", _) => include_str!("../examples/mcp/value-sample.json"),
                ("record-kind-facet", Some("#type")) => include_str!("../examples/mcp/kind.json"),
                ("record-kind-facet", Some("#event_simpleName")) => {
                    include_str!("../examples/mcp/simple-name.json")
                }
                _ => panic!("Unexpected synthetic probe {probe:?}"),
            };
            answers.insert(
                discovery::probe_id(&request.environment.view, &probe),
                mcp::normalize(raw.as_bytes())
                    .unwrap()
                    .rows
                    .into_iter()
                    .map(Value::Object)
                    .collect(),
            );
        }
    }
    let run = Run::with_request(Transport::Native, request);
    let mut backend = Fake::for_run(&run);
    backend.answers = answers;
    backend.current_retrieval_time = true;
    (run, backend)
}

#[test]
fn a_failed_native_run_reports_its_error_and_not_an_earlier_warning() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let targeted = |name: &str| json!({"source":{"repo":name},"fields":["host"]});
    let request: DiscoverRequest = serde_json::from_value(json!({
        "schema_version":1,
        "environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"synthetic_view"},
        "start":"2026-01-01T00:00:00Z","end":"2026-01-01T00:10:00Z",
        "sources":[{"repo":"one"},{"repo":"two"}],"max_queries":40,"max_seconds":120,
        "partial_listing":true,"population_fields":[targeted("one"),targeted("two")]
    }))
    .unwrap();
    // The first source completes with a warning. The second one's count has another shape.
    let mut answers = std::collections::BTreeMap::new();
    while let Some(probe) = discovery::frontier(&request, &answers)
        .unwrap()
        .into_iter()
        .find(|p| p.kind == "volume-dataset" || p.source.repo.as_deref() == Some("one"))
    {
        let mut row = json!({"total":"10"});
        for (index, field) in probe.fields.iter().enumerate() {
            row[format!("c{index}")] = json!(if field == "host" { "10" } else { "0" });
        }
        answers.insert(
            discovery::probe_id(&request.environment.view, &probe),
            if probe.kind == "value-sample" {
                vec![]
            } else {
                vec![row]
            },
        );
    }
    let run = Run::with_request(Transport::Native, request);
    let mut backend = Fake::for_run(&run);
    backend.answers = answers;
    backend.current_retrieval_time = true;
    let output = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(output.status, "failed");
    assert_eq!(output.diagnostics[0].code, "DISCOVERY_EVIDENCE");
}

#[test]
fn native_inventory_adoption_is_offline_idempotent_and_survives_moved_outputs() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let (run, mut backend) = full_native_fixture(true);
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "complete"
    );
    let state = run.directory.join("inventory").join("state.json");
    let action = |action, ok| inventory_action(&run, &state, action, ok);
    let request = &run.saved()["request"];
    action(
        json!({"kind":"confirm-target","environment":request["environment"],"scope":"selected-sources",
        "expected_sources":request["sources"],"context":"Synthetic native workflow"}),
        true,
    );
    let mut import = json!({"kind":"import-pack","pack_file":run.pack,"mode":"update"});
    let initial = action(import.clone(), true);
    assert_eq!(initial["status"]["sources"][0]["measurements"], "unknown");
    import["native_proof_file"] = json!(run.receipt);
    let old = fs::read(&state).unwrap();
    action(import.clone(), false);
    assert_eq!(fs::read(&state).unwrap(), old);
    import["native_proof_file"] = json!(run.state);
    let adopted = action(import.clone(), true);
    assert_eq!(
        adopted["status"]["sources"][0]["native_measurement"]["listing_complete"],
        true
    );
    assert_eq!(
        adopted["status"]["sources"][0]["measurements"], "done",
        "{adopted}"
    );
    let saved = fs::read(&state).unwrap();
    action(import, true);
    assert_eq!(fs::read(&state).unwrap(), saved);
    let snapshot: Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(snapshot["native_runs"].as_array().unwrap().len(), 1);
    for path in [&run.state, &run.pack, &run.receipt] {
        fs::remove_file(path).unwrap();
    }
    let status = || {
        cli_support::isolated_command()
            .args(["status", "--json", "--state"])
            .arg(&state)
            .output()
            .unwrap()
    };
    let result = status();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["sources"][0]["measurements"],
        "done"
    );
    let proof = snapshot["native_runs"][0]["path"].as_str().unwrap();
    fs::write(proof, b"{}").unwrap();
    assert!(!status().status.success());
    assert_eq!(fs::read(&state).unwrap(), saved);
}

fn inventory_action(run: &Run, state: &std::path::Path, action: Value, ok: bool) -> Value {
    let path = run.directory.join("action.json");
    fs::write(
        &path,
        serde_json::to_vec(&json!({"schema_version":1,"action":action})).unwrap(),
    )
    .unwrap();
    let output = cli_support::command_in(&run.directory)
        .args(["env", "inventory", "--json", "--state"])
        .arg(state)
        .arg("--request")
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(output.status.success(), ok, "{output:?}");
    if !ok {
        return Value::Null;
    }
    serde_json::from_slice::<Value>(&output.stdout).unwrap()
}

#[test]
fn native_capped_inventory_converges_across_independent_population_batches() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let mut request: DiscoverRequest = serde_json::from_value(json!({
        "schema_version":1, "environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"search-all"},
        "start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z",
        "sources":[{"repo":"wide"}],"max_population_fields_per_source":100,
        "max_queries":200,"max_seconds":900,"partial_listing":true
    })).unwrap();
    let home = Run::new(Transport::Native, 2);
    let state = home.directory.join("inventory/state.json");
    let act = |action| inventory_action(&home, &state, action, true);
    act(
        json!({"kind":"confirm-target","environment":request.environment,"scope":"selected-sources",
        "expected_sources":request.sources, "context":"Measure one synthetic source"}),
    );
    for (batch, remaining) in [901, 501, 101, 0].into_iter().enumerate() {
        let run = Run::with_request(Transport::Native, request.clone());
        let mut backend = Fake::for_run(&run);
        backend.current_retrieval_time = true;
        loop {
            let probes = discovery::frontier(&request, &backend.answers).unwrap();
            if probes.is_empty() {
                break;
            }
            for probe in probes {
                let rows = match probe.kind.as_str() {
                    "volume-dataset" => vec![json!({"total":100})],
                    "fieldset" => {
                        assert_eq!(batch, 0);
                        (0..1001)
                            .map(|i| json!({"field":format!("metric{i:04}")}))
                            .collect()
                    }
                    "tag-batch" | "population" => {
                        let mut row = json!({"total":100});
                        for idx in 0..probe.fields.len() {
                            row[format!("c{idx}")] =
                                json!(if probe.kind == "population" { 10 } else { 0 });
                        }
                        vec![row]
                    }
                    "value-sample" => vec![],
                    _ => panic!("unexpected probe {}", probe.kind),
                };
                backend
                    .answers
                    .insert(discovery::probe_id(request.repository(), &probe), rows);
            }
        }
        let result = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!(result.status, "complete", "{:?}", result.diagnostics);
        let import = json!({"kind":"import-pack","mode":"update","pack_file":run.pack,"native_proof_file":run.state});
        let after = act(import.clone());
        let source = &after["status"]["sources"][0];
        assert_eq!(
            source["field_coverage"]["listing"], "complete",
            "batch {batch}"
        );
        assert_eq!(
            source["field_coverage"]["counts"]["unmeasured"], remaining,
            "{:?}",
            source["field_coverage"]
        );
        assert_eq!(
            source["measurements"],
            if remaining == 0 { "done" } else { "pending" },
            "{:?}",
            source["next_actions"]
        );
        let stored = fs::read(&state).unwrap();
        act(import);
        assert_eq!(fs::read(&state).unwrap(), stored);
        let next = act(
            json!({"kind":"prepare-native-residual","source_id":discovery::source_id(&request.sources[0]),
            "start":format!("2026-01-0{}T00:00:00Z",batch+2),"end":format!("2026-01-0{}T01:00:00Z",batch+2),
            "max_fields":400,"max_queries":200,"max_seconds":900}),
        );
        assert_eq!(fs::read(&state).unwrap(), stored);
        if remaining == 0 {
            assert!(next["action"]["request"].is_null());
            break;
        }
        request = serde_json::from_value(next["action"]["request"].clone()).unwrap();
        assert_eq!(
            request.population_fields[0].fields.len(),
            remaining.min(400)
        );
    }
}
