#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/earlier_release.rs"]
mod earlier_release;

use cqlmatic::{
    contracts::Diagnostic,
    discovery::{self, DiscoverRequest},
    environment::Pack,
    mcp::{
        self, NativeLookupRecord, NativeSettlementEvidence, NativeSettlementKind,
        NativeTerminalRecord, NativeTerminalSource, ProviderCorrelation, ProviderCorrelationKind,
        Transport,
    },
    network::{self, DispatchPhase, SearchBackend},
    sha256_hex, storage,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

type Mutation<T> = (&'static str, Box<dyn Fn(&mut T)>);
type Reply = Result<Value, &'static str>;

static SIGNAL: Mutex<()> = Mutex::new(());
const SHORT_SEARCH_SECONDS: u64 = 5;

struct Run {
    directory: PathBuf,
    state: PathBuf,
    pack: PathBuf,
    receipt: PathBuf,
}

impl Run {
    fn new(transport: Transport, max_queries: u32) -> Self {
        let request: DiscoverRequest = serde_json::from_value(json!({
            "schema_version": 1,
            "environment": {
                "cloud": "us1",
                "tenant": "00000000000000000000000000000000",
                "view": "synthetic_view"
            },
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T01:00:00Z",
            "sources": [{"repo": "one"}, {"type": "two"}],
            "depth": "sources-only",
            "max_queries": max_queries,
            "max_seconds": 120
        }))
        .unwrap();
        Self::with_request(transport, request)
    }

    fn with_request(transport: Transport, request: DiscoverRequest) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "cqlmatic-native-recovery-{}-{}",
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

    fn write_evidence(&self, name: &str, evidence: &impl serde::Serialize) -> PathBuf {
        let path = self.directory.join(name);
        fs::write(&path, serde_json::to_vec(evidence).unwrap()).unwrap();
        path
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn cleanup_status_cli(run: &Run) -> Value {
    let output = cli_support::command_in(&run.directory)
        .args(["env", "discover", "--execute", "--state"])
        .arg(&run.state)
        .arg("--cleanup-status")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

/// Where the program dies while it stops a job.
#[derive(Clone, Copy, Debug, PartialEq)]
enum StopCrash {
    FirstTry,
    Waiting,
    Confirmed,
}

fn saved_native_command(dir: &Path) -> Command {
    let mut command = cli_support::command_in(dir);
    command
        .current_dir(dir)
        .args(["env", "discover", "--execute", "--state", "state.json"]);
    command
}

fn native_failure_report(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout.split_inclusive(|&b| b == b'\n').count(), 1);
    assert_eq!(output.stderr.split_inclusive(|&b| b == b'\n').count(), 1);
    assert!(output.stdout.ends_with(b"\n"), "{output:?}");
    assert!(output.stderr.ends_with(b"\n"), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(report["mode"], "native");
    assert_eq!(report["diagnostics"], json!([diagnostic]));
    // A run that ended keeps its usual report. A refused command has an error report.
    let ended = report["status"] == "failed";
    assert!(ended || report["status"] == "error", "{report}");
    assert_eq!(report.get("cost").is_some(), ended, "{report}");
    report
}

#[test]
fn new_native_run_without_credentials_reports_its_checkpoint() {
    let profile = cli_support::IsolatedProfile::new("native-auth");
    let dir = profile.path();
    fs::write(
        dir.join("request.json"),
        include_str!("../examples/mcp/discover.request.json"),
    )
    .unwrap();
    let output = saved_native_command(dir)
        .args([
            "--request",
            "request.json",
            "--pack",
            "pack.json",
            "--receipt",
            "receipt.json",
        ])
        .output()
        .unwrap();
    let report = native_failure_report(&output);
    assert_eq!(report["status"], "error");
    assert_eq!(report["diagnostics"][0]["code"], "AUTH_MISSING");
    let saved = fs::read(dir.join("state.json")).unwrap();
    let checkpoint: Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(report["answered"], 0);
    assert_eq!(report["max_queries"], checkpoint["request"]["max_queries"]);
    assert_eq!(report["active_pack_updated"], false);
    assert_eq!(report["checkpoint"]["status"], "needs-probes");
    assert_eq!(report["checkpoint"]["in_flight"], false);
    assert!(
        report["checkpoint"]["next_action"]
            .as_str()
            .unwrap()
            .contains("valid credentials")
    );
    assert!(!dir.join("pack.json").exists());
    assert!(!dir.join("receipt.json").exists());
}

#[test]
fn unreadable_or_refused_native_run_preserves_the_first_diagnostic() {
    let run = Run::new(Transport::Native, 4);
    let mut older = run.saved();
    earlier_release::relabel(&mut older, "0.1.19", "bounded-discovery-v6");
    run.save(&older);
    let output = saved_native_command(&run.directory)
        .arg("--resume")
        .output()
        .unwrap();
    let report = native_failure_report(&output);
    assert_eq!(report["diagnostics"][0]["code"], "MCP_STATE_PRODUCER");
    assert_eq!(report["checkpoint"]["status"], "needs-probes");
    let next_action = report["checkpoint"]["next_action"].as_str().unwrap();
    assert!(next_action.contains("0.1.19"), "{next_action}");
    assert!(!next_action.contains("--resume"), "{next_action}");
    assert_eq!(run.saved(), older);

    fs::write(&run.state, b"{ broken").unwrap();
    let output = saved_native_command(&run.directory)
        .arg("--resume")
        .output()
        .unwrap();
    let report = native_failure_report(&output);
    assert_eq!(report["diagnostics"][0]["code"], "MCP_STATE_TAMPERED");
    assert!(report.get("checkpoint").is_none());
    assert!(report.get("active_pack_updated").is_none());
    assert_eq!(fs::read(&run.state).unwrap(), b"{ broken");

    let profile = cli_support::IsolatedProfile::new("native-refusal");
    let dir = profile.path();
    let mut request: Value =
        serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
    request["sources"] = json!([{"type": "alpha, beta"}]);
    fs::write(dir.join("request.json"), request.to_string()).unwrap();
    let output = saved_native_command(dir)
        .args([
            "--request",
            "request.json",
            "--pack",
            "pack.json",
            "--receipt",
            "receipt.json",
        ])
        .output()
        .unwrap();
    let report = native_failure_report(&output);
    assert_eq!(report["diagnostics"][0]["code"], "PACK_SELECTOR_REVIEW");
    assert!(report.get("checkpoint").is_none());
    assert!(report.get("active_pack_updated").is_none());
    assert!(!dir.join("state.json").exists());
}

#[test]
fn saved_native_failure_can_inspect_a_locked_checkpoint() {
    let run = Run::new(Transport::Native, 4);
    let before = fs::read(&run.state).unwrap();
    let _writer = storage::Writer::acquire(&run.state).unwrap();
    let output = saved_native_command(&run.directory)
        .arg("--cancel")
        .output()
        .unwrap();
    let report = native_failure_report(&output);
    assert_eq!(report["diagnostics"][0]["code"], "PACK_BUSY");
    assert_eq!(report["checkpoint"]["status"], "needs-probes");
    let next_action = report["checkpoint"]["next_action"].as_str().unwrap();
    assert!(next_action.contains("Wait until it ends"), "{next_action}");
    assert!(!next_action.contains("--resume"), "{next_action}");
    assert_eq!(fs::read(&run.state).unwrap(), before);
}

#[test]
fn saved_native_failure_preserves_stderr_when_stdout_is_closed() {
    let profile = cli_support::IsolatedProfile::new("native-closed-pipe");
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = saved_native_command(profile.path())
        .args(["--resume", "--request", "unused.json"])
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(
        output.stderr,
        b"{\"code\":\"CLI_INPUT\",\"severity\":\"error\",\"message\":\"Use one discovery control with an existing --state, without initialization or answers.\"}\n"
    );
}

#[test]
fn discovery_report_keeps_other_streams_byte_identical() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: Some(1),
        ..Default::default()
    };
    let pending = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(pending.status, "cleanup-pending");
    let output = saved_native_command(&run.directory).output().unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        format!("{}\n", serde_json::to_string(&pending).unwrap()).as_bytes()
    );

    let complete = Run::new(Transport::Native, 4);
    let step = mcp::run_native(&complete.state, &mut MockBackend::default()).unwrap();
    assert_eq!(step.status, "complete");
    let output = saved_native_command(&complete.directory)
        .arg("--resume")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        format!("{}\n", serde_json::to_string(&step).unwrap()).as_bytes()
    );

    let hosted = Run::new(Transport::Mcp, 4);
    let expected = mcp::step(&hosted.state, &[]).unwrap().for_relay();
    let output = cli_support::command_in(&hosted.directory)
        .current_dir(&hosted.directory)
        .args(["env", "discover", "--mcp", "--state", "state.json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        format!("{}\n", serde_json::to_string(&expected).unwrap()).as_bytes()
    );

    for native in [&["--execute"][..], &["--credentials-file", "unused.json"]] {
        let output = cli_support::command_in(&hosted.directory)
            .current_dir(&hosted.directory)
            .args(["env", "discover", "--mcp", "--state", "state.json"])
            .args(native)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            b"{\"code\":\"CLI_INPUT\",\"severity\":\"error\",\"message\":\"--mcp cannot use --execute or --credentials-file.\"}\n"
        );
    }

    let request_file = run.write_evidence("request.json", &run.saved()["request"]);
    let output = cli_support::command_in(&run.directory)
        .current_dir(&run.directory)
        .args(["env", "discover", "--execute", "--request"])
        .arg(request_file)
        .args([
            "--pack",
            "one-shot-pack.json",
            "--receipt",
            "one-shot-receipt.json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"{\"code\":\"AUTH_MISSING\",\"severity\":\"error\",\"message\":\"Set FALCON_CLIENT_ID/FALCON_CLIENT_SECRET or use a protected credential file.\"}\n"
    );

    let output = saved_native_command(&run.directory)
        .arg("--wrong-flag")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
    let usage = format!(
        "error: unexpected argument '--wrong-flag' found\n\nUsage: cqlmatic{} env discover --execute --state <STATE>\n\nFor more information, try '--help'.\n",
        std::env::consts::EXE_SUFFIX
    );
    assert_eq!(output.stderr, usage.as_bytes());
}

#[test]
fn saved_native_failure_reports_a_previously_activated_pack() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let step = mcp::run_native(&run.state, &mut MockBackend::default()).unwrap();
    assert_eq!(step.status, "complete");
    let output = saved_native_command(&run.directory)
        .arg("--cancel")
        .output()
        .unwrap();
    let report = native_failure_report(&output);
    assert_eq!(report["diagnostics"][0]["code"], "DISCOVERY_PHASE");
    assert_eq!(report["active_pack_updated"], true);
    assert_eq!(report["checkpoint"]["status"], "activated");
}

#[test]
fn saved_native_failure_reports_an_interrupted_activation_only_when_the_pack_is_visible() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let step = mcp::run_native(&run.state, &mut MockBackend::default()).unwrap();
    assert_eq!(step.status, "complete");
    let mut activating = run.saved();
    activating["status"] = json!("activating");
    activating.as_object_mut().unwrap().remove("pack_sha256");
    run.save(&activating);
    let cancel = || {
        let output = saved_native_command(&run.directory)
            .arg("--cancel")
            .output()
            .unwrap();
        let report = native_failure_report(&output);
        assert_eq!(report["diagnostics"][0]["code"], "DISCOVERY_PHASE");
        assert_eq!(report["checkpoint"]["status"], "activating");
        report
    };
    assert_eq!(cancel()["active_pack_updated"], true);

    // A missing target does not prove that the interrupted update changed nothing.
    fs::remove_file(&run.pack).unwrap();
    assert!(cancel().get("active_pack_updated").is_none());
}

#[test]
fn ended_native_run_keeps_its_report_and_adds_the_checkpoint() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: Some(1),
        start_error_code: Some("HTTP_START_REJECTED"),
        reported_phase: Some(DispatchPhase::StartRejected),
        ..Default::default()
    };
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(step.exit_code(), 2);
    let before = fs::read(&run.state).unwrap();
    let output = saved_native_command(&run.directory)
        .arg("--resume")
        .output()
        .unwrap();
    let report = native_failure_report(&output);
    assert_eq!(report["diagnostics"][0]["code"], "HTTP_START_REJECTED");
    assert_eq!(report["checkpoint"]["status"], "failed");
    assert_eq!(report["checkpoint"]["in_flight"], false);
    let next_action = report["checkpoint"]["next_action"].as_str().unwrap();
    assert!(
        next_action.contains("new state and receipt paths"),
        "{next_action}"
    );
    let mut expected = json!(step);
    expected["checkpoint"] = report["checkpoint"].clone();
    assert_eq!(report, expected);

    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = saved_native_command(&run.directory)
        .arg("--resume")
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic, report["diagnostics"][0]);
    assert_eq!(fs::read(&run.state).unwrap(), before);
}

#[derive(Default)]
struct MockBackend {
    starts: Vec<String>,
    /// When each search started, and the deadline it got.
    deadlines: Vec<(Instant, Instant)>,
    audit_keys: Option<Vec<String>>,
    stops: Vec<String>,
    fail_on_start_call: Option<usize>,
    /// What the sign-ins before the next searches meet, one after the other. `Some` is an outage
    /// with the least time until another try, and `None` a refusal.
    sign_ins: std::vec::IntoIter<Option<Duration>>,
    sign_in_checkpoint: Option<PathBuf>,
    sign_in_fails_first: bool,
    signal_in_sign_in: bool,
    start_delay: Option<Duration>,
    crash_on_start_call: Option<usize>,
    crash_on_poll_call: Option<usize>,
    fail_on_poll_call: Option<usize>,
    /// What the polls of one job return, one after the other.
    replies: Option<(&'static str, std::vec::IntoIter<Reply>)>,
    poll_delay: Option<Duration>,
    crash_while_stopping: Option<(&'static str, StopCrash)>,
    fail_first_stop_of: Option<&'static str>,
    blocked_stop: Option<(&'static str, u16)>,
    cleanup_clock: Option<Instant>,
    cleanup_waits: Vec<Duration>,
    expiry_waits: Option<Vec<Duration>>,
    expiry_wall_time: Option<time::OffsetDateTime>,
    expiry_start_delay: Option<Duration>,
    expiry_checkpoint: Option<PathBuf>,
    cleanup_checkpoint: Option<PathBuf>,
    cancel_cleanup_wait: bool,
    signal_after_stop: bool,
    cleanup_delay: Option<Duration>,
    delay_after_stop: Option<Duration>,
    use_wall_time: bool,
    start_error_code: Option<&'static str>,
    reported_phase: Option<DispatchPhase>,
    poll_count: usize,
}

impl SearchBackend for MockBackend {
    fn stage_audit_key(&mut self, key: &str) -> bool {
        if let Some(keys) = &mut self.audit_keys {
            keys.push(key.into());
            return true;
        }
        false
    }

    fn sign_in(&mut self) -> Result<(), network::SignInFailure> {
        if let Some(path) = &self.sign_in_checkpoint {
            assert_eq!(mcp::resumable_info(path).unwrap()["in_flight"], false);
        }
        if self.starts.is_empty() && !self.sign_in_fails_first {
            return Ok(());
        }
        if std::mem::take(&mut self.signal_in_sign_in) {
            network::CANCELLED.store(true, Ordering::Relaxed);
        }
        self.sign_ins.next().map_or(Ok(()), |retry_after| {
            let code = retry_after.map_or("AUTH_REJECTED", |_| "AUTH_TRANSPORT");
            Err(network::SignInFailure {
                diagnostic: Box::new(Diagnostic::error(code, "Synthetic sign-in failure.")),
                retry_after,
            })
        })
    }

    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        deadline: Instant,
    ) -> Result<String, Diagnostic> {
        let call = self.starts.len() + 1;
        self.deadlines.push((Instant::now(), deadline));
        self.starts
            .push(discovery::probe_id_for(view, query, start, end));
        if self.crash_on_start_call == Some(call) {
            self.crash_on_start_call = None;
            panic!("synthetic crash after reserve before POST response");
        }
        if let Some(delay) = self.start_delay {
            std::thread::sleep(delay);
        }
        if self.fail_on_start_call == Some(call) {
            if let Some(delay) = self.expiry_start_delay {
                self.cleanup_clock = Some(self.cleanup_now() + delay);
            }
            self.fail_on_start_call = None;
            let code = self.start_error_code.unwrap_or("HTTP_START_AMBIGUOUS");
            return Err(Diagnostic::error(code, "synthetic start failure"));
        }
        Ok(format!("native-job-{call}"))
    }

    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        self.poll_count += 1;
        if let Some(delay) = self.poll_delay {
            std::thread::sleep(delay);
        }
        if let Some((of, replies)) = &mut self.replies
            && *of == job
            && let Some(reply) = replies.next()
        {
            return reply.map_err(|code| Diagnostic::error(code, "Synthetic poll failure"));
        }
        if self.crash_on_poll_call == Some(self.poll_count) {
            self.crash_on_poll_call = None;
            panic!("synthetic crash after saved job ID");
        }
        if self.fail_on_poll_call == Some(self.poll_count) {
            return Err(Diagnostic::error(
                "HTTP_TRANSPORT",
                "Synthetic poll connection lost",
            ));
        }
        Ok(json!({
            "done": true,
            "cancelled": false,
            "metaData": {},
            "events": [{"events": "10"}]
        }))
    }

    fn stop(&mut self, _: &str, job: &str, _: Instant) -> Result<(), Diagnostic> {
        let fail = self.fail_first_stop_of == Some(job) && !self.stops.iter().any(|id| id == job);
        self.stops.push(job.into());
        if self.crash_while_stopping == Some((job, StopCrash::FirstTry)) {
            panic!("synthetic crash while a deletion runs");
        }
        if fail {
            return Err(Diagnostic::error(
                "HTTP_TRANSPORT",
                "Synthetic connection lost",
            ));
        }
        if self.signal_after_stop {
            self.signal_after_stop = false;
            network::CANCELLED.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    fn try_stop(
        &mut self,
        view: &str,
        job: &str,
        deadline: Instant,
    ) -> Result<(), network::CleanupFailure> {
        if let Some((blocked, status)) = self.blocked_stop
            && blocked == job
        {
            self.stops.push(job.into());
            return Err(network::CleanupFailure::from_http_status(status));
        }
        self.stop(view, job, deadline).map_err(Into::into)
    }

    fn cleanup_now(&self) -> Instant {
        self.cleanup_clock.unwrap_or_else(Instant::now)
    }

    fn wait_for_cleanup_retry(
        &mut self,
        delay: Duration,
        deadline: Instant,
    ) -> Result<(), Diagnostic> {
        self.cleanup_waits.push(delay);
        if matches!(self.crash_while_stopping, Some((_, StopCrash::Waiting))) {
            panic!("synthetic crash between two tries to delete a job");
        }
        if let Some(path) = &self.cleanup_checkpoint {
            let saved: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            let cleanup = &saved["session"]["attempts"][1]["cleanup"];
            assert_eq!(cleanup["tries"], self.cleanup_waits.len());
            assert_eq!(cleanup["last_failure"]["http_status"], 503);
        }
        let wake = self.cleanup_now() + delay;
        if wake > deadline {
            return Err(Diagnostic::error(
                "HTTP_DEADLINE",
                "Synthetic cleanup deadline",
            ));
        }
        if self.cancel_cleanup_wait {
            network::CANCELLED.store(true, Ordering::Relaxed);
        }
        if let Some(delay) = self.cleanup_delay {
            std::thread::sleep(delay);
        }
        self.cleanup_clock = Some(wake);
        Ok(())
    }

    fn cleanup_wall_time(&self) -> time::OffsetDateTime {
        self.expiry_wall_time
            .unwrap_or_else(time::OffsetDateTime::now_utc)
    }

    fn wait_for_cleanup_until(&mut self, deadline: Instant) -> Result<(), Diagnostic> {
        let now = self.cleanup_now();
        let Some(waits) = &mut self.expiry_waits else {
            return Err(Diagnostic::error("CANCELLED", "Synthetic interruption"));
        };
        waits.push(deadline.duration_since(now));
        if let Some(path) = &self.expiry_checkpoint {
            let saved: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            let period = saved["session"]["periods"]
                .as_array()
                .unwrap()
                .last()
                .unwrap();
            assert!(
                period["end"].is_string(),
                "search clock still open: {period}"
            );
            assert_eq!(saved["status"], "cleanup-pending");
        }
        if self.cancel_cleanup_wait {
            self.cleanup_clock = Some(now + Duration::from_secs(1));
            network::CANCELLED.store(true, Ordering::Relaxed);
            return Err(Diagnostic::error("CANCELLED", "Synthetic interruption"));
        }
        self.cleanup_clock = Some(deadline);
        Ok(())
    }

    fn observed_at(&self, job: &str) -> Option<String> {
        // The executor asks for this right after the confirmed deletion.
        if self.crash_while_stopping == Some((job, StopCrash::Confirmed)) {
            panic!("synthetic crash after a confirmed deletion");
        }
        if let Some(delay) = self.delay_after_stop {
            std::thread::sleep(delay);
        }
        if self.use_wall_time {
            return None;
        }
        let n: i64 = job.strip_prefix("native-job-")?.parse().ok()?;
        let base = cqlmatic::environment::parse_time("2026-01-01T01:01:00Z").ok()?;
        (base + time::Duration::seconds(n))
            .format(&time::format_description::well_known::Rfc3339)
            .ok()
    }

    fn start_dispatch_phase(&self) -> Option<DispatchPhase> {
        self.reported_phase
    }
}

#[test]
fn finished_native_search_survives_a_transient_delete_failure() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let run = Run::new(Transport::Native, 2);
    let mut backend = MockBackend {
        fail_first_stop_of: Some("native-job-2"),
        ..Default::default()
    };
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    println!("{}", json!(step));
    assert_eq!(step.status, "complete", "{}", json!(step));
    assert_eq!(step.answered, 2);
    assert_eq!(backend.starts.len(), 2);
    assert_eq!(
        backend.stops,
        ["native-job-1", "native-job-2", "native-job-2"]
    );
    assert!(run.pack.exists());
    assert!(run.receipt.exists());
}

#[test]
fn a_finished_answer_survives_a_kill_while_its_job_is_deleted() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    for scout in [false, true] {
        for crash in [
            StopCrash::FirstTry,
            StopCrash::Waiting,
            StopCrash::Confirmed,
        ] {
            // The killed search is the last one that the run may start.
            let mut request =
                mcp::resumable_request(&Run::new(Transport::Native, 2).state).unwrap();
            let (job, replies) = if scout {
                request.sources.clear();
                request.census = true;
                request.scout_only = true;
                request.scout_repository = Some("search-all".into());
                request.max_queries = 1;
                let sources = json!([{"#repo": "one", "#type": "two", "events": 10}]);
                ("native-job-1", vec![Ok(finished(sources))])
            } else {
                ("native-job-2", vec![])
            };
            let answers = request.max_queries as usize;
            let run = Run::with_request(Transport::Native, request);
            let mut backend = MockBackend {
                replies: Some((job, replies.into_iter())),
                fail_first_stop_of: (crash == StopCrash::Waiting).then_some(job),
                crash_while_stopping: Some((job, crash)),
                use_wall_time: true,
                ..Default::default()
            };
            let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                mcp::run_native(&run.state, &mut backend)
            }));
            assert!(killed.is_err());
            backend.crash_while_stopping = None;
            let case = format!("{crash:?}, scout {scout}");
            let status = cleanup_status_cli(&run);
            assert_eq!(
                status["cleanup_summary"]["automatic_cleanup_available"], 1,
                "{case}: {status}"
            );
            let step = mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
            assert_eq!((step.status, step.answered), ("paused", answers), "{case}");
            mcp::resume(&run.state).unwrap();
            let step = mcp::run_native(&run.state, &mut backend).unwrap();
            let done = if scout { "no-change" } else { "complete" };
            assert_eq!((step.status, step.answered), (done, answers), "{case}");
            assert_eq!(backend.starts.len(), answers, "{case}");
            mcp::inspect_completed_report(&run.state).unwrap();
        }
    }
}

fn finished(events: Value) -> Value {
    json!({"done": true, "cancelled": false, "metaData": {}, "events": events})
}

/// Whether the run can go on after a search without an answer depends on what went wrong and on the
/// searches and the time that are left. It does not depend on when the job is deleted.
#[test]
fn a_search_without_an_answer_ends_or_pauses_the_run_however_late_its_job_is_deleted() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let with = |key: &str, value: Value| {
        let mut reply = finished(json!([{"events": "10"}]));
        reply[key] = value;
        reply
    };
    let mut warned = with("warnings", json!(["Synthetic warning"]));
    warned["done"] = json!(false);
    let mut cancelled_with_warning = warned.clone();
    cancelled_with_warning["cancelled"] = json!(true);
    let rows = json!(vec![json!({"events": "10"}); 10_001]);
    let cases: Vec<(Vec<Reply>, u32, &str, bool)> = vec![
        (vec![Err("HTTP_TRANSPORT")], 3, "HTTP_TRANSPORT", true),
        (vec![Err("HTTP_TRANSPORT")], 2, "HTTP_TRANSPORT", false),
        (vec![Err("HTTP_DEADLINE")], 3, "HTTP_DEADLINE", true),
        (vec![Err("HTTP_DEADLINE")], 2, "HTTP_DEADLINE", false),
        (
            vec![Ok(with("cancelled", json!(true)))],
            3,
            "SEARCH_CANCELLED",
            true,
        ),
        (
            vec![Ok(cancelled_with_warning)],
            3,
            "SEARCH_CANCELLED",
            false,
        ),
        (
            vec![Ok(with("errors", json!(["Synthetic error"])))],
            3,
            "SEARCH_ERRORS",
            false,
        ),
        (
            vec![Ok(with("warnings", json!(["Synthetic warning"])))],
            3,
            "SEARCH_INCOMPLETE",
            false,
        ),
        (vec![Ok(finished(rows))], 3, "SEARCH_ROW_LIMIT", false),
        (
            vec![Ok(warned), Err("HTTP_TRANSPORT")],
            3,
            "HTTP_TRANSPORT",
            false,
        ),
    ];
    for (replies, max_queries, code, goes_on) in cases {
        for late in [false, true] {
            let case = format!("{code}, {max_queries} searches, deleted later: {late}");
            let run = Run::new(Transport::Native, max_queries);
            let mut backend = MockBackend {
                replies: Some(("native-job-2", replies.clone().into_iter())),
                blocked_stop: late.then_some(("native-job-2", 403)),
                ..Default::default()
            };
            let mut step = mcp::run_native(&run.state, &mut backend).unwrap();
            if late {
                assert_eq!(step.status, "cleanup-pending", "{case}");
                backend.blocked_stop = None;
                step = mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
            }
            if goes_on {
                assert_eq!((step.status, step.exit_code()), ("paused", 3), "{case}");
                mcp::resume(&run.state).unwrap();
                step = mcp::run_native(&run.state, &mut backend).unwrap();
                assert_eq!((step.status, step.answered), ("complete", 2), "{case}");
                assert_eq!(backend.starts.len(), 3, "{case}");
            } else {
                assert_eq!((step.status, step.exit_code()), ("failed", 2), "{case}");
                assert_eq!(step.diagnostics[0].code, code, "{case}");
                assert_eq!(cleanup_status_cli(&run)["status"], "failed", "{case}");
                assert_eq!(backend.starts.len(), 2, "{case}");
            }
        }
    }
}

#[test]
fn native_search_periods_do_not_consume_the_pause_history_limit() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 10_000);
    let mut backend = MockBackend {
        replies: Some(("native-job-2", vec![Err("HTTP_TRANSPORT")].into_iter())),
        ..Default::default()
    };
    let paused = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((paused.status, paused.answered), ("paused", 1));
    let mut saved = run.saved();
    let periods = saved["session"]["periods"].as_array_mut().unwrap();
    let end = periods.last().unwrap()["end"].clone();
    // Two charged searches allow two additional periods, but no more.
    periods.resize(4099, json!({"start":end, "end":end}));
    run.save(&saved);
    assert!(mcp::resumable_info(&run.state).is_err());
    saved["session"]["periods"]
        .as_array_mut()
        .unwrap()
        .truncate(4096);
    run.save(&saved);
    mcp::resume(&run.state).unwrap();
    let done = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((done.status, done.answered), ("complete", 2));
    assert_eq!(backend.starts.len(), 3);
    assert_eq!(backend.starts[1], backend.starts[2]);
    assert!(run.saved()["session"]["periods"].as_array().unwrap().len() > 4096);
    mcp::resumable_info(&run.state).unwrap();
}

/// After the census, the run knows how many searches its sources take at least. If they cannot fit,
/// it stops before it pays for any of them.
#[test]
fn a_census_that_finds_too_many_sources_stops_the_run_after_one_search() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let found = |count: usize| {
        let source =
            |n| json!({"#repo": "synthetic_repo", "#type": format!("type-{n}"), "events": "9"});
        finished((0..count).map(source).collect())
    };
    let census = |change: Value| {
        let request = mcp::resumable_request(&Run::new(Transport::Native, 1).state).unwrap();
        let mut request = json!(request);
        request["census"] = json!(true);
        request["sources"] = json!([]);
        for (key, value) in change.as_object().unwrap() {
            request[key] = value.clone();
        }
        Run::with_request(Transport::Native, serde_json::from_value(request).unwrap())
    };
    let values: Vec<_> = (0..200).map(|n| format!("field.{n}")).collect();
    for (change, sources, says) in [
        (
            json!({"depth": "full", "max_queries": 200}),
            80,
            &[
                "80 sources",
                "at least 241 searches",
                "is 200",
                "max_queries",
            ][..],
        ),
        (
            json!({"max_queries": 80}),
            80,
            &["80 sources", "81 searches", "is 80", "max_queries"],
        ),
        // A source that the request names and the census does not find still takes a search.
        (
            json!({"max_queries": 11, "sources": [{"repo": "quiet"}]}),
            10,
            &["11 sources", "12 searches"],
        ),
        // No run can send that many.
        (
            json!({"depth": "full", "max_queries": 10000, "value_fields": values}),
            50,
            &["50 sources", "at least 10151 searches", "at most 10000"],
        ),
    ] {
        let run = census(change.clone());
        let mut backend = MockBackend {
            replies: Some(("native-job-1", vec![Ok(found(sources))].into_iter())),
            ..Default::default()
        };
        let step = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!((step.status, step.exit_code()), ("failed", 2), "{change}");
        assert_eq!(backend.starts.len(), 1, "{change}");
        let said = &step.diagnostics[0];
        assert_eq!(said.code, "DISCOVERY_EVIDENCE");
        for part in says {
            assert!(said.message.contains(part), "{part}: {}", said.message);
        }
        assert!(said.message.contains("`sources`"), "{}", said.message);
        let larger = said.message.contains("larger max_queries");
        assert_eq!(larger, sources != 50, "{}", said.message);
        // The census is kept, and the command that shows the run again says the same.
        let saved = run.saved();
        let captures = saved["session"]["captures"].as_object().unwrap();
        let rows = captures.values().next().unwrap()["receipt"]["events"].clone();
        assert_eq!(rows.as_array().unwrap().len(), sources);
        let output = saved_native_command(&run.directory)
            .arg("--resume")
            .output()
            .unwrap();
        let report = native_failure_report(&output);
        assert_eq!(report["diagnostics"][0]["message"], said.message.as_str());
    }

    // With one more search, the same census is enough.
    let run = census(json!({"max_queries": 81}));
    let mut backend = MockBackend {
        replies: Some(("native-job-1", vec![Ok(found(80))].into_iter())),
        ..Default::default()
    };
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((step.status, step.answered), ("complete", 81));
}

/// A search without an answer is paid for as well. What is left has to be enough for the rest.
#[test]
fn a_run_stops_when_lost_searches_leave_too_few_for_the_sources_of_its_census() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let census = finished(json!([
        {"#repo": "one", "events": "9"},
        {"#repo": "two", "events": "9"},
    ]));
    // The census takes one search and each source one more. Either the census or a source is lost.
    for (lost, max_queries, goes_on) in [(1, 3, false), (2, 3, false), (1, 4, true), (2, 4, true)] {
        let request = mcp::resumable_request(&Run::new(Transport::Native, 1).state).unwrap();
        let mut request = json!(request);
        request["census"] = json!(true);
        request["sources"] = json!([]);
        request["max_queries"] = json!(max_queries);
        let run = Run::with_request(Transport::Native, serde_json::from_value(request).unwrap());
        let job = if lost == 1 {
            "native-job-2"
        } else {
            "native-job-1"
        };
        let mut backend = MockBackend {
            fail_on_poll_call: Some(lost),
            replies: Some((job, vec![Ok(census.clone())].into_iter())),
            ..Default::default()
        };
        let step = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!((step.status, step.answered), ("paused", lost - 1));
        mcp::resume(&run.state).unwrap();
        let step = mcp::run_native(&run.state, &mut backend).unwrap();
        let report = json!(step);
        if goes_on {
            assert_eq!((step.status, step.answered), ("complete", 3), "{report}");
            continue;
        }
        assert_eq!((step.status, step.answered), ("failed", 1), "{report}");
        assert_eq!(backend.starts.len(), 2, "{report}");
        let said = &step.diagnostics[0].message;
        for part in [
            "2 sources",
            "3 searches",
            "max_queries is 3",
            "1 search gave no answer",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }

    // A source without events takes only the search that said so.
    let request = mcp::resumable_request(&Run::new(Transport::Native, 1).state).unwrap();
    let mut request = json!(request);
    request["census"] = json!(true);
    request["sources"] = json!([]);
    request["depth"] = json!("full");
    request["max_queries"] = json!(7);
    let run = Run::with_request(Transport::Native, serde_json::from_value(request).unwrap());
    let mut backend = MockBackend {
        replies: Some(("native-job-1", vec![Ok(census)].into_iter())),
        ..Default::default()
    };
    backend.signal_after_stop = true;
    mcp::run_native(&run.state, &mut backend).unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    let quiet = finished(json!([{"total": "0"}]));
    backend.replies = Some(("native-job-2", vec![Ok(quiet)].into_iter()));
    backend.fail_on_poll_call = Some(3);
    mcp::resume(&run.state).unwrap();
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(
        (step.status, step.answered),
        ("paused", 2),
        "{}",
        json!(step)
    );
    mcp::resume(&run.state).unwrap();
    mcp::run_native(&run.state, &mut backend).unwrap();
    assert!(backend.starts.len() > 3);
}

/// The provider's own words say what to change. They stay readable, whenever the job is deleted.
#[test]
fn a_report_shows_what_the_provider_said_about_an_unusable_result() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let long = "far too long ".repeat(200);
    for (key, value, code, says) in [
        (
            "warnings",
            json!(["Some data was skipped.\nUse a shorter window."]),
            "SEARCH_INCOMPLETE",
            &["warnings: Some data was skipped.Use a shorter window."][..],
        ),
        (
            "metaData",
            json!({"warnings": [{"message": "Group limit reached"}], "eventsSkipped": 3}),
            "SEARCH_INCOMPLETE",
            &[
                "metaData.warnings: Group limit reached",
                "metaData.eventsSkipped: 3",
            ],
        ),
        // Three facts fit. What the provider wrote comes before what it only marked.
        (
            "metaData",
            json!({
                "warnings": ["Group limit reached", "Some data was skipped"],
                "eventsSkipped": 3, "limitReached": true, "partial": true,
            }),
            "SEARCH_INCOMPLETE",
            &["(metaData.warnings: Group limit reached; Some data was skipped; metaData."],
        ),
        (
            "errors",
            json!(["Unknown field"]),
            "SEARCH_ERRORS",
            &["errors: Unknown field"],
        ),
        (
            "warnings",
            json!([long]),
            "SEARCH_INCOMPLETE",
            &["far too long"],
        ),
    ] {
        for late in [false, true] {
            let run = Run::new(Transport::Native, 3);
            let mut reply = finished(json!([{"events": "10"}]));
            reply[key] = value.clone();
            let mut backend = MockBackend {
                replies: Some(("native-job-2", vec![Ok(reply)].into_iter())),
                blocked_stop: late.then_some(("native-job-2", 403)),
                ..Default::default()
            };
            mcp::run_native(&run.state, &mut backend).unwrap();
            if late {
                backend.blocked_stop = None;
                mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
            }
            let output = saved_native_command(&run.directory).output().unwrap();
            let report = native_failure_report(&output);
            let said = &report["diagnostics"][0];
            assert_eq!(said["code"], code);
            let said = said["message"].as_str().unwrap();
            for part in says {
                assert!(said.contains(part), "{part}: {said}");
            }
            // Which search it was. The second source is a type.
            assert!(said.contains(r##"#type = "two""##), "{said}");
            assert!(said.len() < 1000, "{said}");
        }
    }
}

/// A search needs two seconds. A run with less time left is over, and nothing says that it is not.
#[test]
fn a_run_without_time_for_a_search_ends_instead_of_asking_for_resume() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    // Three sources, one of them answered, and so many of 120 seconds used.
    let paused = |used| {
        let mut request = mcp::resumable_request(&Run::new(Transport::Native, 4).state).unwrap();
        let third = json!({"repo": "three"});
        request.sources.push(serde_json::from_value(third).unwrap());
        let run = Run::with_request(Transport::Native, request);
        let mut backend = MockBackend {
            signal_after_stop: true,
            ..Default::default()
        };
        let step = mcp::run_native(&run.state, &mut backend).unwrap();
        network::CANCELLED.store(false, Ordering::Relaxed);
        assert_eq!((step.status, step.answered), ("paused", 1));
        age_native_checkpoint(&run, Some(used));
        (run, backend)
    };
    for (used, goes_on) in [(118, true), (119, false)] {
        let (run, _) = paused(used);
        let status = cleanup_status_cli(&run);
        assert_eq!(status["time_limit_passed"], !goes_on, "{status}");
        let next = status["next_action"].as_str().unwrap();
        assert_eq!(next.contains("--resume"), goes_on, "{next}");
        let refused = mcp::resume(&run.state)
            .err()
            .map(|diagnostic| diagnostic.code);
        assert_eq!(refused.as_deref(), (!goes_on).then_some("MCP_DEADLINE"));
    }

    // The second search leaves less than two seconds, with and without an answer.
    let answer = finished(json!([{"events": "10"}]));
    for (reply, answered) in [(Err("HTTP_DEADLINE"), 1), (Ok(answer), 2)] {
        let (run, mut backend) = paused(117);
        mcp::resume(&run.state).unwrap();
        backend.replies = Some(("native-job-2", vec![reply].into_iter()));
        backend.poll_delay = Some(Duration::from_millis(1100));
        let started = Instant::now();
        let step = mcp::run_native(&run.state, &mut backend).unwrap();
        // On a busy machine, the answer can arrive too late.
        let late = started.elapsed() >= Duration::from_secs(3);
        let report = json!(step).to_string();
        assert_eq!(step.status, "failed", "{report}");
        assert!(step.answered == answered || late, "{report}");
        assert!(!report.contains("--resume"), "{report}");
        assert_eq!(backend.starts.len(), 2);
    }

    // The time that was left when the search failed also counts once its job is deleted.
    let run = Run::new(Transport::Native, 3);
    let mut backend = MockBackend {
        replies: Some(("native-job-2", vec![Err("HTTP_TRANSPORT")].into_iter())),
        blocked_stop: Some(("native-job-2", 403)),
        ..Default::default()
    };
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(step.status, "cleanup-pending");
    age_native_checkpoint(&run, Some(119));
    backend.blocked_stop = None;
    let step = mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
    assert_eq!((step.status, step.exit_code()), ("failed", 2));
    assert_eq!(step.diagnostics[0].code, "HTTP_TRANSPORT");

    // In a relay run, the agent sends the searches and the last second still counts.
    let relay = Run::new(Transport::Mcp, 3);
    mcp::pause(&relay.state).unwrap();
    age_native_checkpoint(&relay, Some(119));
    let started = Instant::now();
    let status = mcp::resume(&relay.state).unwrap().status;
    // On a busy machine, the resume itself can take that second.
    let late = started.elapsed() >= Duration::from_secs(1);
    assert!(status == "needs-probes" || late, "{status}");
}

/// The report and the saved run give the same reason, whenever the job of the answer is deleted.
#[test]
fn an_answer_that_the_plan_rejects_fails_the_run_also_after_a_late_deletion() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let mut reasons = Vec::new();
    for late in [false, true] {
        let mut request = mcp::resumable_request(&Run::new(Transport::Native, 2).state).unwrap();
        request.sources.clear();
        request.census = true;
        let run = Run::with_request(Transport::Native, request);
        let mut backend = MockBackend {
            replies: Some(("native-job-1", vec![Ok(finished(json!([])))].into_iter())),
            blocked_stop: late.then_some(("native-job-1", 403)),
            ..Default::default()
        };
        let mut step = mcp::run_native(&run.state, &mut backend).unwrap();
        if late {
            assert_eq!(step.status, "cleanup-pending");
            backend.blocked_stop = None;
            step = mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
            assert_eq!((step.status, step.answered), ("paused", 1));
            mcp::resume(&run.state).unwrap();
            step = mcp::run_native(&run.state, &mut backend).unwrap();
        }
        assert_eq!((step.status, step.exit_code()), ("failed", 2));
        assert_eq!(cleanup_status_cli(&run)["status"], "failed");
        assert_eq!(backend.starts.len(), 1);
        reasons.push(json!(step.diagnostics));
    }
    assert_eq!(reasons[0], reasons[1]);
}

#[test]
fn transient_native_poll_failure_pauses_and_retries_only_the_missing_answer() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let run = Run::new(Transport::Native, 3);
    let mut backend = MockBackend {
        fail_on_poll_call: Some(2),
        ..Default::default()
    };
    let paused = mcp::run_native(&run.state, &mut backend).unwrap();
    println!("{}", json!(paused));
    assert_eq!(
        (paused.status, paused.exit_code(), paused.answered),
        ("paused", 3, 1)
    );
    assert_eq!(backend.poll_count, 2);
    assert_eq!(backend.stops, ["native-job-1", "native-job-2"]);
    assert!(paused.diagnostics.iter().any(|diagnostic| {
        diagnostic
            .message
            .contains("Synthetic poll connection lost")
            && diagnostic.message.contains("--resume")
    }));
    mcp::resume(&run.state).unwrap();
    let complete = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((complete.status, complete.answered), ("complete", 2));
    assert_eq!(backend.starts.len(), 3);
    assert_eq!(backend.starts[1], backend.starts[2]);
    assert_ne!(backend.starts[0], backend.starts[2]);
}

#[test]
fn mistaken_native_sign_in_can_be_corrected_on_resume() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let run = Run::new(Transport::Native, 3);
    let mut backend = MockBackend {
        signal_after_stop: true,
        ..Default::default()
    };
    let paused = mcp::run_native(&run.state, &mut backend).unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    assert_eq!((paused.status, paused.answered), ("paused", 1));
    let wrong = run.write_evidence("credentials.json", &json!({"client_id":"synthetic"}));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrong, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let output = cli_support::command_in(&run.directory)
        .args(["env", "discover", "--execute", "--state"])
        .arg(&run.state)
        .args(["--resume", "--credentials-file"])
        .arg(wrong)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["diagnostics"][0]["code"], "AUTH_FILE");
    assert_eq!(report["answered"], 1);
    mcp::resume(&run.state).unwrap();
    backend.fail_on_start_call = Some(2);
    backend.start_error_code = Some("AUTH_REJECTED");
    backend.reported_phase = Some(DispatchPhase::PrePostFailed);
    let rejected = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(
        (rejected.status, rejected.exit_code(), rejected.answered),
        ("paused", 3, 1)
    );
    assert!(
        rejected
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "AUTH_REJECTED")
    );
    assert_eq!(backend.stops, ["native-job-1"]);
    mcp::resume(&run.state).unwrap();
    backend.reported_phase = None;
    let complete = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((complete.status, complete.answered), ("complete", 2));
    assert_eq!(backend.starts.len(), 3);
    assert_eq!(backend.starts[1], backend.starts[2]);
    assert_ne!(backend.starts[0], backend.starts[2]);
}

/// Nobody can reach the provider for a while. The searches that were never sent are free, and the
/// run is still good when the provider is back.
#[test]
fn an_outage_uses_up_none_of_the_searches() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for code in ["AUTH_TRANSPORT", "HTTP_CONNECT"] {
        // Two sources need both searches of this run.
        let run = Run::new(Transport::Native, 2);
        let mut backend = MockBackend {
            start_error_code: Some(code),
            reported_phase: Some(DispatchPhase::PrePostFailed),
            cleanup_clock: Some(Instant::now()),
            ..Default::default()
        };
        for tries in 0..5 {
            backend.fail_on_start_call = Some(2 + tries);
            if tries > 0 {
                mcp::resume(&run.state).unwrap();
            }
            let step = mcp::run_native(&run.state, &mut backend).unwrap();
            let report = json!(step);
            assert_eq!((step.status, step.exit_code()), ("paused", 3), "{report}");
            assert_eq!(step.answered, 1, "{report}");
            assert_eq!(report["cost"]["searches"]["used"], 1, "{report}");
            let said = &step.diagnostics[0];
            assert_eq!(said.code, code);
            assert!(said.message.contains("No search was sent"), "{report}");
            assert!(said.message.contains("--resume"), "{report}");
            let status = cleanup_status_cli(&run);
            assert_eq!(status["attempts"], 1, "{status}");
            assert_eq!(status["in_flight"], false, "{status}");
            let next = status["next_action"].as_str().unwrap();
            assert!(next.contains("--resume"), "{next}");
        }
        mcp::resume(&run.state).unwrap();
        let step = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!((step.status, step.answered), ("complete", 2), "{code}");
    }
}

/// A short outage between two searches does not even stop the run. The wait is not search time, and
/// no search is on record that a killed program would have to settle.
#[test]
fn a_run_waits_for_the_end_of_a_short_outage() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let delay = Duration::from_millis(400);
    let run = Run::new(Transport::Native, 2);
    let least = [0, 9, 0].map(|least| Some(Duration::from_secs(least)));
    let mut backend = MockBackend {
        sign_ins: Vec::from(least).into_iter(),
        sign_in_checkpoint: Some(run.state.clone()),
        cleanup_clock: Some(Instant::now()),
        cleanup_delay: Some(delay),
        ..Default::default()
    };
    let started = Instant::now();
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    let elapsed = started.elapsed();
    assert_eq!((step.status, step.answered), ("complete", 2));
    assert_eq!(backend.cleanup_waits, [1, 9, 4].map(Duration::from_secs));
    let [(_, first), (_, second)] = backend.deadlines[..] else {
        panic!("{:?}", backend.deadlines)
    };
    assert!(second.saturating_duration_since(first) >= 3 * delay);
    // The search time and the waits do not overlap, however slow the machine is.
    let active = mcp::resumable_info(&run.state).unwrap()["active_milliseconds"].clone();
    let active = Duration::from_millis(active.as_u64().unwrap());
    assert!(active + 3 * delay <= elapsed, "{active:?} {elapsed:?}");
}

/// How long a command waits before it pauses the run, and that every later command waits as well.
#[test]
fn a_longer_outage_or_a_refused_sign_in_pauses_the_run_after_a_bounded_wait() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let outage = Some(Duration::ZERO);
    for (failure, first, code, seconds) in [
        (outage, false, "AUTH_TRANSPORT", 121),
        // Without a saved answer there is nothing to wait for.
        (outage, true, "AUTH_TRANSPORT", 1),
        (None, false, "AUTH_REJECTED", 1),
        (None, true, "AUTH_REJECTED", 1),
    ] {
        let run = Run::new(Transport::Native, 2);
        let begin = Instant::now();
        let mut backend = MockBackend {
            sign_in_fails_first: first,
            cleanup_clock: Some(begin),
            ..Default::default()
        };
        for command in 1..=3 {
            backend.sign_ins = vec![failure; 100].into_iter();
            if command > 1 {
                mcp::resume(&run.state).unwrap();
            }
            let step = mcp::run_native(&run.state, &mut backend).unwrap();
            let report = json!(step);
            assert_eq!((step.status, step.exit_code()), ("paused", 3), "{report}");
            assert_eq!(step.answered, usize::from(!first), "{report}");
            assert_eq!(step.diagnostics[0].code, code, "{report}");
            let said = &step.diagnostics[0].message;
            assert!(said.contains("No search was sent"), "{report}");
            assert_eq!(report["cost"]["searches"]["used"], step.answered);
            // A program that is killed here leaves no search that somebody has to settle.
            let attempts = run.saved()["session"]["attempts"].clone();
            assert_eq!(attempts.as_array().unwrap().len(), step.answered);
            let waited = backend.cleanup_clock.unwrap() - begin;
            assert_eq!(waited, Duration::from_secs(command * seconds), "{report}");
        }
        assert_eq!(backend.starts.len(), usize::from(!first));
        backend.sign_ins = vec![].into_iter();
        mcp::resume(&run.state).unwrap();
        let step = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!((step.status, step.answered), ("complete", 2));
    }
}

/// Ctrl-C ends the wait for the provider.
#[test]
fn a_cancelled_wait_for_the_provider_pauses_the_run() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 2);
    let mut backend = MockBackend {
        sign_ins: vec![Some(Duration::ZERO); 100].into_iter(),
        cleanup_clock: Some(Instant::now()),
        cancel_cleanup_wait: true,
        ..Default::default()
    };
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    assert_eq!((step.status, step.answered), ("paused", 1));
    assert_eq!(backend.cleanup_waits.len(), 1);
    assert_eq!(backend.starts.len(), 1);
    assert_eq!(cleanup_status_cli(&run)["attempts"], 1);
}

/// Ctrl-C during a sign-in that works comes before the search.
#[test]
fn a_run_that_is_cancelled_while_it_signs_in_starts_no_search() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 2);
    let mut backend = MockBackend {
        signal_in_sign_in: true,
        ..Default::default()
    };
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    assert_eq!((step.status, step.answered), ("paused", 1));
    assert_eq!(backend.starts.len(), 1);
    assert_eq!(cleanup_status_cli(&run)["attempts"], 1);
    mcp::resume(&run.state).unwrap();
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((step.status, step.answered), ("complete", 2));
}

/// A search that was not sent takes none of the time for searches.
#[test]
fn a_connection_that_does_not_open_uses_up_no_search_time() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 2);
    let mut backend = MockBackend {
        signal_after_stop: true,
        ..Default::default()
    };
    mcp::run_native(&run.state, &mut backend).unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    let active = || mcp::resumable_info(&run.state).unwrap()["active_milliseconds"].clone();
    let before = active();
    mcp::resume(&run.state).unwrap();
    backend.fail_on_start_call = Some(2);
    backend.start_error_code = Some("HTTP_CONNECT");
    backend.reported_phase = Some(DispatchPhase::PrePostFailed);
    backend.start_delay = Some(Duration::from_millis(100));
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((step.status, step.answered), ("paused", 1));
    assert_eq!(active(), before);
    mcp::resume(&run.state).unwrap();
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((step.status, step.answered), ("complete", 2));
}

/// An earlier release kept every search that it could not send, and each used up one of the run.
#[test]
fn a_run_that_an_earlier_outage_used_up_goes_on() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 5);
    let mut backend = MockBackend {
        fail_on_start_call: Some(2),
        start_error_code: Some("AUTH_TRANSPORT"),
        reported_phase: Some(DispatchPhase::PrePostFailed),
        cleanup_clock: Some(Instant::now()),
        ..Default::default()
    };
    mcp::run_native(&run.state, &mut backend).unwrap();
    let mut saved = run.saved();
    let attempts = saved["session"]["attempts"].as_array_mut().unwrap();
    let unsent = attempts[1].clone();
    attempts.resize(5, unsent);
    run.save(&saved);
    mcp::resume(&run.state).unwrap();
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((step.status, step.answered), ("complete", 2));
}

#[test]
fn accepted_native_answers_and_cleanup_reason_survive_two_cleanup_windows() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let run = Run::new(Transport::Native, 2);
    let mut backend = MockBackend {
        blocked_stop: Some(("native-job-2", 503)),
        cleanup_clock: Some(Instant::now()),
        cleanup_checkpoint: Some(run.state.clone()),
        use_wall_time: true,
        ..Default::default()
    };
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(step.status, "cleanup-pending");
    assert_eq!(step.exit_code(), 3);
    assert_eq!(step.answered, 1);
    assert_eq!(backend.starts.len(), 2);
    assert_eq!(
        backend.cleanup_waits[..4],
        [1, 2, 4, 8].map(Duration::from_secs)
    );
    assert!(
        backend
            .cleanup_waits
            .iter()
            .skip(4)
            .all(|delay| *delay == Duration::from_secs(15))
    );
    assert_eq!(
        backend.cleanup_waits.iter().sum::<Duration>(),
        Duration::from_secs(120)
    );
    let message = &step.diagnostics[0].message;
    assert!(
        message.contains("HTTP 503") && message.contains("--resume again later"),
        "{message}"
    );

    let retry = mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
    assert_eq!((retry.status, retry.exit_code()), ("cleanup-pending", 3));
    assert!(retry.probes.is_empty());
    assert_eq!(backend.starts.len(), 2);
    let saved = run.saved();
    let attempt = &saved["session"]["attempts"][1];
    let received = attempt["answer_received_at"].as_str().unwrap();
    assert_eq!(saved["session"]["captures"].as_object().unwrap().len(), 1);
    assert_eq!(
        attempt["cleanup"]["tries"],
        2 * (backend.cleanup_waits.len() / 2)
    );
    let failure_at = attempt["cleanup"]["last_failure"]["failed_at"]
        .as_str()
        .unwrap();
    assert!(retry.diagnostics[0].message.contains(failure_at));
    let status = cleanup_status_cli(&run);
    assert_eq!(status["pending_attempts"][0]["cleanup"], attempt["cleanup"]);
    assert_eq!(
        status["pending_attempts"][0]["cleanup"]["last_failure"]["http_status"],
        503
    );
    assert!(
        status["next_action"]
            .as_str()
            .unwrap()
            .contains("repeat `--resume` later")
    );
    assert!(!status.to_string().contains("native-job-2"));

    backend.blocked_stop = None;
    let recovered = mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
    assert_eq!((recovered.status, recovered.answered), ("paused", 2));
    mcp::resume(&run.state).unwrap();
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "complete"
    );
    assert_eq!(backend.starts.len(), 2);
    let (_, proof) = mcp::inspect_completed_report(&run.state).unwrap();
    assert_eq!(proof.captures.len(), 2);
    assert_eq!(proof.captures[1].retrieved_at, received);
    let pack: Pack = serde_json::from_slice(&fs::read(&run.pack).unwrap()).unwrap();
    mcp::verify_native_proof(&fs::read(&run.state).unwrap(), &pack).unwrap();
    assert!(run.pack.exists());
}

#[test]
fn cleanup_wait_uses_the_original_search_deadline_for_the_finished_answer() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let mut request = mcp::resumable_request(&Run::new(Transport::Native, 2).state).unwrap();
    request.sources.truncate(1);
    request.max_seconds = SHORT_SEARCH_SECONDS;
    let run = Run::with_request(Transport::Native, request);
    let mut backend = MockBackend {
        fail_first_stop_of: Some("native-job-1"),
        cleanup_delay: Some(Duration::from_secs(SHORT_SEARCH_SECONDS + 1)),
        ..Default::default()
    };
    let final_step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(final_step.status, "complete", "{}", json!(final_step));
    assert_eq!(final_step.answered, 1);
    assert_eq!(
        mcp::native_cleanup_status(&run.state).unwrap()["time_limit_passed"],
        false
    );
    assert_eq!(backend.starts.len(), 1);
}

/// Only searching uses the time limit, so the next search gets back what a deletion took.
#[test]
fn time_spent_on_a_deletion_moves_the_deadline_of_the_next_search() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let delay = Duration::from_secs(1);
    let mut request = mcp::resumable_request(&Run::new(Transport::Native, 3).state).unwrap();
    request
        .sources
        .push(serde_json::from_value(json!({"repo": "three"})).unwrap());
    let run = Run::with_request(Transport::Native, request);
    let mut backend = MockBackend {
        fail_first_stop_of: Some("native-job-1"),
        cleanup_delay: Some(delay),
        ..Default::default()
    };
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((step.status, step.answered), ("complete", 3));
    let (first, first_deadline) = backend.deadlines[0];
    for (later, later_deadline) in &backend.deadlines[1..] {
        let moved = later_deadline.saturating_duration_since(first_deadline);
        assert!(moved >= delay && moved <= *later - first, "{moved:?}");
    }
}

#[test]
fn a_run_that_exhausts_the_process_deadline_between_searches_can_resume() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let mut request = mcp::resumable_request(&Run::new(Transport::Native, 2).state).unwrap();
    request.max_seconds = SHORT_SEARCH_SECONDS;
    let run = Run::with_request(Transport::Native, request);
    let mut backend = MockBackend {
        // The deletion moves the deadline. The time after it does not.
        fail_first_stop_of: Some("native-job-1"),
        cleanup_delay: Some(Duration::from_millis(500)),
        delay_after_stop: Some(Duration::from_secs(SHORT_SEARCH_SECONDS)),
        ..Default::default()
    };
    let paused = mcp::run_native(&run.state, &mut backend).unwrap();
    backend.delay_after_stop = None;
    assert_eq!(
        (paused.status, paused.exit_code(), paused.answered),
        ("paused", 3, 1)
    );
    assert_eq!(backend.starts.len(), 1);
    mcp::resume(&run.state).unwrap();
    let complete = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(
        (complete.status, complete.answered),
        ("complete", 2),
        "{}",
        json!(complete)
    );
    assert_eq!(backend.starts.len(), 2);
}

#[test]
fn cleanup_refusal_and_cancellation_are_visible_without_a_second_search() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    for (status, cancel) in [(403, false), (202, true)] {
        let run = Run::new(Transport::Native, 2);
        let mut backend = MockBackend {
            blocked_stop: Some(("native-job-1", status)),
            cancel_cleanup_wait: cancel,
            ..Default::default()
        };
        let step = mcp::run_native(&run.state, &mut backend).unwrap();
        network::CANCELLED.store(false, Ordering::Relaxed);
        assert_eq!(step.exit_code(), 3);
        assert_eq!(backend.starts.len(), 1);
        assert_eq!(backend.stops, ["native-job-1"]);
        assert_eq!(backend.cleanup_waits.len(), usize::from(cancel));
        let message = &step.diagnostics[0].message;
        assert!(message.contains(&format!("HTTP {status}")), "{message}");
        if status == 403 {
            assert!(message.contains("permission to stop jobs"), "{message}");
        }
        assert!(message.contains("after 1 cleanup try."), "{message}");
        assert_eq!(step.answered, 0);
    }
}

#[test]
fn opt_out_is_accepted_only_for_saved_native_execution() {
    let run = Run::new(Transport::Native, 2);
    let invoke = |args: &[&str], expected: &str| {
        let output = cli_support::command_in(&run.directory)
            .args(["env", "discover"])
            .args(args)
            .current_dir(&run.directory)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(expected)
                || String::from_utf8_lossy(&output.stderr).contains(expected),
            "{output:?}"
        );
    };
    invoke(
        &[
            "--execute",
            "--state",
            "state.json",
            "--no-audit-correlation",
            "--credentials-file",
            "missing.json",
        ],
        "AUTH_FILE",
    );
    for flag in ["--audit-correlation", "--no-audit-correlation"] {
        for options in [
            &["--execute"][..],
            &["--mcp", "--state", "state.json"],
            &["--execute", "--state", "state.json", "--cleanup-status"],
            &["--execute", "--state", "state.json", "--cancel"],
        ] {
            let mut args = options.to_vec();
            args.push(flag);
            invoke(&args, "only when executing or resuming");
        }
    }
    invoke(
        &[
            "--execute",
            "--state",
            "state.json",
            "--no-audit-correlation",
            "--audit-correlation",
        ],
        "cannot be used with",
    );
}

/// The program signs in before it writes anything about a search.
#[test]
fn a_failed_sign_in_of_the_program_leaves_no_search_on_record() {
    // Every connection goes to this proxy, which refuses it. So nothing leaves the machine.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || listener.incoming().for_each(drop));
    let run = Run::new(Transport::Native, 2);
    let credentials = run.write_evidence(
        "credentials.json",
        &json!({"client_id": "synthetic", "client_secret": "synthetic"}),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&credentials, fs::Permissions::from_mode(0o600)).unwrap();
    }
    for resume in [None, Some("--resume")] {
        let mut command = cli_support::command_in(&run.directory);
        for name in [
            "NO_PROXY",
            "no_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            command.env_remove(name);
        }
        let output = command
            .env("HTTPS_PROXY", &proxy)
            .args(["env", "discover", "--execute", "--state"])
            .arg(&run.state)
            .arg("--credentials-file")
            .arg(&credentials)
            .args(resume)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let said = &report["diagnostics"][0];
        assert_eq!(said["code"], "AUTH_TRANSPORT", "{report}");
        let said = said["message"].as_str().unwrap();
        assert!(said.contains("No search was sent"), "{said}");
        assert_eq!(run.saved()["session"]["attempts"], json!([]));
        let status = cleanup_status_cli(&run);
        assert_eq!(status["attempts"], 0, "{status}");
        assert_eq!(status["in_flight"], false, "{status}");
        let next = status["next_action"].as_str().unwrap();
        assert!(next.contains("--resume"), "{next}");
    }
}

fn binding_from_lookup(lookup_path: &Path) -> NativeLookupRecord {
    serde_json::from_slice(&fs::read(lookup_path).unwrap()).unwrap()
}

fn external_cleanup_evidence(
    record: &NativeLookupRecord,
    correlation_id: &str,
    job_id: &str,
    observed_at: &str,
    recorded_at: &str,
    record_seed: &[u8],
) -> NativeSettlementEvidence {
    let b = &record.settlement_binding;
    NativeSettlementEvidence {
        schema_version: b.schema_version,
        request_sha256: b.request_sha256.clone(),
        attempt_index: b.attempt_index,
        probe_id: b.probe_id.clone(),
        repository: b.repository.clone(),
        query_sha256: b.query_sha256.clone(),
        start: b.start.clone(),
        end: b.end.clone(),
        dispatched_at: b.dispatched_at.clone(),
        settlement_kind: NativeSettlementKind::ExternalCleanup,
        provider_correlation: ProviderCorrelation {
            kind: ProviderCorrelationKind::ProviderJobRecord,
            correlation_id: correlation_id.into(),
            job_id: Some(job_id.into()),
            observed_at: observed_at.into(),
            repository: b.repository.clone(),
            query_sha256: b.query_sha256.clone(),
            start: b.start.clone(),
            end: b.end.clone(),
        },
        terminal_record: NativeTerminalRecord {
            source: NativeTerminalSource::ExternalDeleteConfirmation,
            job_id: Some(job_id.into()),
            http_status: Some(204),
            terminal_state: "deleted".into(),
            recorded_at: recorded_at.into(),
            provider_record_sha256: sha256_hex(record_seed),
            summary: "Operator confirmed HTTP 204 DELETE for exact provider query job.".into(),
        },
    }
}

fn not_started_evidence(
    record: &NativeLookupRecord,
    correlation_id: &str,
    observed_at: &str,
    recorded_at: &str,
    record_seed: &[u8],
) -> NativeSettlementEvidence {
    let b = &record.settlement_binding;
    NativeSettlementEvidence {
        schema_version: b.schema_version,
        request_sha256: b.request_sha256.clone(),
        attempt_index: b.attempt_index,
        probe_id: b.probe_id.clone(),
        repository: b.repository.clone(),
        query_sha256: b.query_sha256.clone(),
        start: b.start.clone(),
        end: b.end.clone(),
        dispatched_at: b.dispatched_at.clone(),
        settlement_kind: NativeSettlementKind::NotStarted,
        provider_correlation: ProviderCorrelation {
            kind: ProviderCorrelationKind::RequestTraceId,
            correlation_id: correlation_id.into(),
            job_id: None,
            observed_at: observed_at.into(),
            repository: b.repository.clone(),
            query_sha256: b.query_sha256.clone(),
            start: b.start.clone(),
            end: b.end.clone(),
        },
        terminal_record: NativeTerminalRecord {
            source: NativeTerminalSource::ProviderRejectionRecord,
            job_id: None,
            http_status: Some(429),
            terminal_state: "rejected".into(),
            recorded_at: recorded_at.into(),
            provider_record_sha256: sha256_hex(record_seed),
            summary:
                "Provider gateway trace confirms POST rejected with HTTP 429 before job creation."
                    .into(),
        },
    }
}

fn binding_hash(saved: &Value) -> String {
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
    match saved["discovery_algorithm"].as_str().unwrap() {
        "bounded-discovery-v8" => bytes.extend_from_slice(b"\0bounded-discovery-v8"),
        "bounded-discovery-v6" => bytes.extend_from_slice(b"\0bounded-discovery-v6"),
        "bounded-discovery-v5" => bytes.extend_from_slice(b"\0bounded-discovery-v5"),
        "bounded-discovery-v4" => bytes.extend_from_slice(b"\0bounded-discovery-v4"),
        "bounded-discovery-v3" => bytes.extend_from_slice(b"\0bounded-discovery-v3"),
        _ => {}
    }
    sha256_hex(&bytes)
}

fn age_native_checkpoint(run: &Run, closed_seconds: Option<i64>) {
    let mut saved = run.saved();
    let base = cqlmatic::environment::parse_time("2026-01-02T00:00:00Z").unwrap();
    let at = |seconds: i64| {
        (base + time::Duration::seconds(seconds))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    saved["created_at"] = json!(at(0));
    saved["session"]["periods"] = json!([{"start": at(0), "end": closed_seconds.map(at)}]);
    for (index, attempt) in saved["session"]["attempts"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        let t = (index as i64) * 10 + 1;
        attempt["dispatched_at"] = json!(at(t));
        if attempt
            .get("dispatch_ended_at")
            .is_some_and(|v| !v.is_null())
        {
            attempt["dispatch_ended_at"] = json!(at(t + 2));
        }
        if attempt["cleanup"].is_object() {
            attempt["cleanup"]["last_failure"]["failed_at"] = json!(at(t + 2));
        }
        if attempt["answer_received_at"].is_string() {
            attempt["answer_received_at"] = json!(at(t + 2));
        }
    }
    saved["session"]["binding_sha256"] = json!(binding_hash(&saved));
    run.save(&saved);
    mcp::inspect_state(&run.state).unwrap();
}

#[test]
fn plain_native_execution_and_cancel_exclude_time_without_a_process() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let run = Run::new(Transport::Native, 2);
    age_native_checkpoint(&run, None);
    let mut backend = MockBackend::default();
    let completed = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((completed.status, completed.answered), ("complete", 2));

    let run = Run::new(Transport::Native, 2);
    age_native_checkpoint(&run, None);
    let output = cli_support::command_in(&run.directory)
        .args(["env", "discover", "--execute", "--state"])
        .arg(&run.state)
        .arg("--cancel")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let paused: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(paused["status"], "paused");
    let status = cleanup_status_cli(&run);
    assert_eq!(status["active_milliseconds"], 0);
    assert_eq!(status["time_limit_passed"], false);
    mcp::resume(&run.state).unwrap();
    let mut backend = MockBackend::default();
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "complete"
    );
}

#[test]
fn repeated_native_cleanup_preserves_the_time_left_for_searches() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let run = Run::new(Transport::Native, 3);
    let mut backend = MockBackend {
        blocked_stop: Some(("native-job-1", 403)),
        cleanup_clock: Some(Instant::now()),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    age_native_checkpoint(&run, Some(115));
    let periods = run.saved()["session"]["periods"].clone();
    assert_eq!(
        mcp::native_cleanup_status(&run.state).unwrap()["active_milliseconds"],
        115_000
    );
    backend.blocked_stop = Some(("native-job-1", 503));
    let mut observed = Vec::new();
    for _ in 0..3 {
        let step = mcp::recover_native_cleanup(&run.state, &mut backend).unwrap();
        assert_eq!((step.status, step.exit_code()), ("cleanup-pending", 3));
        let status = mcp::native_cleanup_status(&run.state).unwrap();
        observed.push((
            status["active_milliseconds"].clone(),
            run.saved()["session"]["periods"].clone(),
        ));
    }
    assert_eq!(backend.starts.len(), 1);
    assert_eq!(observed, vec![(json!(115_000), periods.clone()); 3]);

    backend.blocked_stop = None;
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(run.saved()["session"]["periods"], periods);
    assert_eq!(
        mcp::native_cleanup_status(&run.state).unwrap()["active_milliseconds"],
        115_000
    );
    mcp::resume(&run.state).unwrap();
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "complete"
    );
    assert_eq!(backend.starts.len(), 2);
}

#[test]
fn audit_settlement_keeps_the_time_left_before_an_unknown_start() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    let run = Run::new(Transport::Native, 3);
    let mut backend = MockBackend {
        fail_on_start_call: Some(1),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    age_native_checkpoint(&run, None);

    let lookup = run.directory.join("lookup.json");
    mcp::write_native_lookup(&run.state, &lookup).unwrap();
    let lookup = binding_from_lookup(&lookup);
    let evidence = not_started_evidence(
        &lookup,
        "example-provider-trace",
        &lookup.dispatched_at,
        &lookup.dispatched_at,
        b"example rejected start",
    );
    let settlement = run.write_evidence("settlement.json", &evidence);
    assert_eq!(
        mcp::settle_native(&run.state, &settlement).unwrap().status,
        "paused"
    );
    mcp::resume(&run.state).unwrap();
    let step = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(step.status, "complete");
    assert_eq!(backend.starts.len(), 3);
}

#[test]
fn protected_lookup_distinguishes_a_query_comment_from_an_earlier_metadata_tag() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        audit_keys: Some(vec![]),
        fail_on_start_call: Some(1),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    let mut saved = run.saved();
    let attempt = &mut saved["session"]["attempts"][0];
    assert_eq!(
        attempt
            .as_object_mut()
            .unwrap()
            .remove("audit_query_prefix"),
        Some(json!(true))
    );
    run.save(&saved);
    assert_eq!(
        mcp::inspect_state(&run.state).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );

    // Metadata tags used the original, unprefixed key derivation.
    let dispatched = saved["session"]["attempts"][0]["dispatched_at"]
        .as_str()
        .unwrap();
    let key = sha256_hex(
        format!(
            "{}:0:{}:{dispatched}",
            binding_hash(&saved),
            backend.starts[0]
        )
        .as_bytes(),
    );
    saved["session"]["attempts"][0]["audit_key"] = json!(key);
    run.save(&saved);
    let output = run.directory.join("metadata-lookup.json");
    let summary = mcp::write_native_lookup(&run.state, &output).unwrap();
    let lookup = binding_from_lookup(&output);
    assert_eq!(lookup.audit_key.as_deref(), Some(key.as_str()));
    assert!(lookup.dispatched_query.is_none());
    assert!(!lookup.instructions.join(" ").contains("query.queryString="));
    assert_eq!(lookup.query, lookup.probe.query);
    assert!(!serde_json::to_string(&summary).unwrap().contains(&key));
    assert_eq!(backend.starts.len(), 1);
}

#[test]
fn parsed_native_recovery_cli_enforces_boundaries_and_settles_without_credentials() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: Some(1),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    assert_eq!(backend.starts.len(), 1);
    assert_eq!(backend.poll_count, 0);
    assert!(backend.stops.is_empty());

    // Capture the CLI's JSON, including the local lookup path, inside the test.
    let discover = |args: &[&str], exit: i32| -> Value {
        let output = cli_support::command_in(&run.directory)
            .current_dir(&run.directory)
            .args(["env", "discover", "--state"])
            .arg(&run.state)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit), "{args:?}");
        if exit == 2 {
            if args.contains(&"--execute") {
                native_failure_report(&output);
            } else {
                assert!(output.stdout.is_empty());
            }
            serde_json::from_slice(&output.stderr).unwrap()
        } else {
            assert!(output.stderr.is_empty());
            serde_json::from_slice(&output.stdout).unwrap()
        }
    };
    let lookup = run.directory.join("lookup.json");
    for args in [
        &["--mcp", "--cleanup-status"][..],
        &["--cleanup-status"],
        &[
            "--execute",
            "--cleanup-status",
            "--credentials-file",
            "unused-creds",
        ],
        &["--execute", "--write-lookup", "lookup.json", "--resume"],
        &["--execute", "--settle-cancelled", "p-1=unused.json"],
    ] {
        assert_eq!(discover(args, 2)["code"], "CLI_INPUT");
    }
    assert!(!lookup.exists());

    let status = discover(&["--execute", "--cleanup-status"], 0);
    assert_eq!(status["cleanup_summary"]["start_expiry_available"], 1);
    let summary = discover(&["--execute", "--write-lookup", "lookup.json"], 0);
    assert_eq!(summary["redacted"], true);
    assert!(Path::new(summary["lookup_file"].as_str().unwrap()) == lookup.canonicalize().unwrap());
    assert_eq!(
        summary["lookup_sha256"],
        sha256_hex(&fs::read(&lookup).unwrap())
    );

    let record = binding_from_lookup(&lookup);
    let settlement = external_cleanup_evidence(
        &record,
        "trace-cli-001",
        "provider-job-cli-001",
        &record.settlement_binding.dispatched_at,
        &discovery::timestamp(),
        b"synthetic-delete-204",
    );
    run.write_evidence("settlement.json", &settlement);
    let settle = &["--execute", "--settle-native", "settlement.json"];
    assert_eq!(discover(settle, 3)["status"], "paused");
    assert_eq!(discover(settle, 2)["code"], "DISCOVERY_PHASE");
}

#[test]
fn lost_post_response_exports_protected_lookup_redacts_routine_output_and_recovers_on_resume() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: Some(2),
        audit_keys: Some(vec![]),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };

    let output = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(output.status, "cleanup-pending");
    assert_eq!(output.exit_code(), 3);
    assert_eq!(output.answered, 1);
    assert_eq!(backend.starts.len(), 2);
    assert_eq!(backend.stops, vec!["native-job-1"]);

    // No implicit redispatch or guessed stop.
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    assert_eq!(
        mcp::resume(&run.state).unwrap_err().code,
        "DISCOVERY_CLEANUP_PENDING"
    );
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap()
            .status,
        "cleanup-pending"
    );
    assert_eq!(backend.starts.len(), 2);
    assert_eq!(backend.stops, vec!["native-job-1"]);

    // Redacted routine cleanup status omits tenant, raw query, and raw job IDs.
    let status = mcp::native_cleanup_status(&run.state).unwrap();
    let status_text = serde_json::to_string(&status).unwrap();
    assert_eq!(status["redacted"], true);
    assert_eq!(status["cleanup_summary"]["pending_total"], 1);
    assert_eq!(status["cleanup_summary"]["automatic_cleanup_available"], 0);
    assert_eq!(status["cleanup_summary"]["start_expiry_available"], 1);
    assert_eq!(status["cleanup_summary"]["api_confirmed_cleanups"], 1);
    assert_eq!(
        status["pending_attempts"][0]["dispatch_phase"],
        "start-ambiguous"
    );
    assert_eq!(
        status["pending_attempts"][0]["cleanup_state"],
        "start-expiry-available"
    );
    assert!(!status_text.contains("00000000000000000000000000000000"));
    assert!(!status_text.contains("native-job-1"));

    // Protected lookup refuses colliding paths and existing files.
    assert_eq!(
        mcp::write_native_lookup(&run.state, &run.state)
            .unwrap_err()
            .code,
        "CLI_INPUT"
    );
    let lookup_path = run.directory.join("protected-lookup.json");
    let summary = mcp::write_native_lookup(&run.state, &lookup_path).unwrap();
    assert!(summary.redacted);
    assert_eq!(summary.attempt_index, 1);
    assert_eq!(summary.dispatch_phase, Some(DispatchPhase::StartAmbiguous));
    assert_eq!(
        summary.lookup_sha256,
        sha256_hex(&fs::read(&lookup_path).unwrap())
    );
    // Refuses overwriting existing lookup file.
    assert_eq!(
        mcp::write_native_lookup(&run.state, &lookup_path)
            .unwrap_err()
            .code,
        "CLI_INPUT"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&lookup_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "lookup record must be protected 0600");
    }

    let lookup = binding_from_lookup(&lookup_path);
    assert_eq!(lookup.format, "cqlmatic-native-lookup");
    assert_eq!(
        lookup.environment.tenant,
        "00000000000000000000000000000000"
    );
    assert_eq!(lookup.repository, "synthetic_view");
    assert_eq!(lookup.attempt_index, 1);
    assert_eq!(lookup.dispatch_phase, Some(DispatchPhase::StartAmbiguous));
    assert_eq!(lookup.query, lookup.probe.query);
    assert_eq!(lookup.window.start, "2026-01-01T00:00:00Z");
    assert_eq!(lookup.window.end, "2026-01-01T01:00:00Z");
    assert!(!status_text.contains(&lookup.query));
    let summary_text = serde_json::to_string(&summary).unwrap();
    assert!(!summary_text.contains("00000000000000000000000000000000"));
    assert!(!summary_text.contains(&lookup.query));

    // Settle with positively correlated external cleanup evidence; writes once and pauses.
    let keys = backend.audit_keys.as_ref().unwrap();
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0], keys[1]);
    assert_eq!(lookup.audit_key.as_deref(), Some(keys[1].as_str()));
    let tagged = format!("// cqlmatic-attempt {}\n{}", keys[1], lookup.query);
    assert_eq!(
        serde_json::to_value(&lookup).unwrap()["dispatched_query"],
        tagged
    );
    assert_eq!(lookup.query_sha256, sha256_hex(lookup.query.as_bytes()));
    assert_eq!(lookup.settlement_binding.query_sha256, lookup.query_sha256);
    assert!(!status_text.contains(&keys[1]));
    assert!(!summary_text.contains(&keys[1]));
    let guidance = lookup.instructions.join(" ");
    assert!(guidance.contains(&format!(
        r"query.queryString=/^\/\/ cqlmatic-attempt {}\n/",
        keys[1]
    )));
    assert!(guidance.contains("permission to read Next-Gen SIEM audit logs"));
    assert!(guidance.contains("parent account sees only its own searches"));
    assert!(guidance.contains("audit_key"));
    assert!(guidance.contains("dataspace.query"));
    assert!(guidance.contains("audit_view"));
    assert!(guidance.contains("externalQueryId"));
    assert!(guidance.contains("separate terminal record"));
    assert!(guidance.contains("audit log can omit API client searches"));
    assert!(guidance.contains("A missing entry proves nothing"));
    let mut evidence = external_cleanup_evidence(
        &lookup,
        &keys[0],
        "provider-orphaned-job-99",
        &lookup.dispatched_at,
        &discovery::timestamp(),
        b"raw-provider-delete-204-response",
    );
    let other = run.write_evidence("different-attempt.json", &evidence);
    let mismatch = mcp::settle_native(&run.state, &other).unwrap_err();
    assert_eq!(mismatch.code, "NATIVE_SETTLEMENT_EVIDENCE");
    assert!(mismatch.message.contains("audit_key"));
    assert!(!mismatch.message.contains(&keys[0]));
    assert!(!mismatch.message.contains(&keys[1]));
    evidence
        .provider_correlation
        .correlation_id
        .clone_from(&keys[1]);
    let evidence_file = run.write_evidence("settlement.json", &evidence);
    let settled = mcp::settle_native(&run.state, &evidence_file).unwrap();
    assert_eq!(settled.status, "paused");
    assert_eq!(settled.answered, 1);
    assert_eq!(settled.cost.searches.used, 2);

    // Operator-reported cleanup stays distinct from API-confirmed cleanup; job_id stays None;
    // zero rows imported from uncertain attempt.
    let saved = run.saved();
    let attempt1 = &saved["session"]["attempts"][1];
    assert_eq!(attempt1["outcome"], "settled-external-cleanup");
    assert!(attempt1["job_id"].is_null());
    assert_eq!(
        attempt1["native_settlement"]["cleanup_source"],
        "operator-reported"
    );
    assert_eq!(
        attempt1["native_settlement"]["settlement_kind"],
        "external-cleanup"
    );
    assert_eq!(
        saved["session"]["captures"].as_object().unwrap().len(),
        1,
        "settlement must not import rows from an uncertain attempt"
    );

    // Second settlement attempt is refused and leaves state byte-identical.
    let before = fs::read(&run.state).unwrap();
    assert_eq!(
        mcp::settle_native(&run.state, &evidence_file)
            .unwrap_err()
            .code,
        "DISCOVERY_PHASE"
    );
    assert_eq!(fs::read(&run.state).unwrap(), before);

    // Cleanup status distinguishes operator-reported cleanup from API-confirmed cleanup.
    let post_status = mcp::native_cleanup_status(&run.state).unwrap();
    assert_eq!(post_status["cleanup_summary"]["pending_total"], 0);
    assert_eq!(post_status["cleanup_summary"]["api_confirmed_cleanups"], 1);
    assert_eq!(
        post_status["cleanup_summary"]["operator_settled_external_cleanups"],
        1
    );
    assert_eq!(
        post_status["settled_attempts"][0]["cleanup_source"],
        "operator-reported"
    );
    assert!(
        !serde_json::to_string(&post_status)
            .unwrap()
            .contains("provider-orphaned-job-99")
    );

    // Separate resume reuses probe 1 capture and charges original settled attempt + new dispatch.
    backend.reported_phase = None;
    mcp::resume(&run.state).unwrap();
    let complete = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(complete.status, "complete", "{:?}", complete.diagnostics);
    assert_eq!(backend.starts.len(), 3);
    assert_eq!(backend.starts[1], backend.starts[2]);
    let keys = backend.audit_keys.as_ref().unwrap();
    assert_ne!(keys[1], keys[2]);
    assert_ne!(backend.starts[0], backend.starts[2]);
    assert_eq!(backend.stops, vec!["native-job-1", "native-job-3"]);
    assert!(run.pack.exists() && run.receipt.exists());
    mcp::inspect_completed_report(&run.state).unwrap();
}

#[test]
fn crash_after_reserve_records_reserved_phase_and_settles_with_not_started_and_completed_without_importing_rows()
 {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);

    // Case A: Crash after reserve -> settled with ProviderRejectionRecord (NotStarted) -> resumes cleanly.
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        crash_on_start_call: Some(1),
        ..Default::default()
    };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mcp::run_native(&run.state, &mut backend)
        }))
        .is_err()
    );
    assert_eq!(
        run.saved()["session"]["attempts"][0]["dispatch_phase"],
        "reserved"
    );
    assert_eq!(
        run.saved()["session"]["attempts"][0]["outcome"],
        "dispatched"
    );
    assert_eq!(backend.starts.len(), 1);
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    assert_eq!(backend.starts.len(), 1);

    let lookup_path = run.directory.join("crash-lookup.json");
    mcp::write_native_lookup(&run.state, &lookup_path).unwrap();
    let lookup = binding_from_lookup(&lookup_path);
    assert_eq!(lookup.dispatch_phase, Some(DispatchPhase::Reserved));
    assert!(
        serde_json::to_value(&lookup)
            .unwrap()
            .get("dispatched_query")
            .is_none()
    );
    assert!(lookup.dispatch_ended_at.is_none());

    let ev = not_started_evidence(
        &lookup,
        "req-trace-429-01",
        &lookup.dispatched_at,
        &discovery::timestamp(),
        b"gateway-429-log",
    );
    let ev_path = run.write_evidence("not-started.json", &ev);
    assert_eq!(
        mcp::settle_native(&run.state, &ev_path).unwrap().status,
        "paused"
    );
    assert_eq!(
        run.saved()["session"]["attempts"][0]["outcome"],
        "settled-not-started"
    );
    assert_eq!(
        mcp::native_cleanup_status(&run.state).unwrap()["cleanup_summary"]["operator_settled_non_starts"],
        1
    );

    mcp::resume(&run.state).unwrap();
    let done = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(done.status, "complete", "{:?}", done.diagnostics);
    assert_eq!(backend.starts.len(), 3);

    // Case B: ProviderJobTerminalRecord with terminal_state="completed" settles cleanup without importing rows.
    let run2 = Run::new(Transport::Native, 4);
    let mut backend2 = MockBackend {
        fail_on_start_call: Some(1),
        start_error_code: Some("HTTP_TRANSPORT"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run2.state, &mut backend2).unwrap().status,
        "cleanup-pending"
    );
    let lookup2_path = run2.directory.join("lookup2.json");
    mcp::write_native_lookup(&run2.state, &lookup2_path).unwrap();
    let lookup2 = binding_from_lookup(&lookup2_path);
    let mut ev2 = external_cleanup_evidence(
        &lookup2,
        "job-audit-completed-01",
        "provider-finished-job-7",
        &lookup2.dispatched_at,
        &discovery::timestamp(),
        b"provider-job-status-completed",
    );
    ev2.terminal_record.source = NativeTerminalSource::ProviderJobTerminalRecord;
    ev2.terminal_record.http_status = Some(200);
    ev2.terminal_record.terminal_state = "completed".into();
    let ev2_path = run2.write_evidence("completed-terminal.json", &ev2);
    assert_eq!(
        mcp::settle_native(&run2.state, &ev2_path).unwrap().status,
        "paused"
    );
    assert!(
        run2.saved()["session"]["captures"]
            .as_object()
            .unwrap()
            .is_empty(),
        "ProviderJobTerminalRecord(completed) must never import rows"
    );
}

#[test]
fn oauth_pre_post_and_definite_rejections_record_exact_phases_and_are_not_in_flight() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for (code, expected_phase) in [
        ("AUTH_TRANSPORT", "pre-post-failed"),
        ("AUTH_RESPONSE", "pre-post-failed"),
        ("AUTH_REJECTED", "pre-post-failed"),
        ("HTTP_START_REJECTED", "start-rejected"),
    ] {
        let run = Run::new(Transport::Native, 3);
        let mut backend = MockBackend {
            fail_on_start_call: Some(1),
            start_error_code: Some(code),
            ..Default::default()
        };
        let out = mcp::run_native(&run.state, &mut backend).unwrap();
        let expected_status = if code == "HTTP_START_REJECTED" {
            "failed"
        } else {
            "paused"
        };
        assert_eq!(out.status, expected_status, "{code}");
        let state = mcp::inspect_state(&run.state).unwrap();
        assert!(!mcp::has_in_flight(&state), "{code}");
        let attempt = &run.saved()["session"]["attempts"][0];
        assert_eq!(attempt["dispatch_phase"], expected_phase, "{code}");
        assert_eq!(attempt["no_start_confirmed"], true, "{code}");
        assert_eq!(attempt["receipt"]["cleanup"], "not-started", "{code}");
        let status = mcp::native_cleanup_status(&run.state).unwrap();
        assert_eq!(status["cleanup_summary"]["pending_total"], 0, "{code}");
        assert_eq!(
            status["cleanup_summary"]["definite_non_starts"], 1,
            "{code}"
        );
    }
}

#[test]
fn native_settlement_rejects_bare_assertions_404_202_timers_unrelated_queries_stale_proofs_and_different_jobs()
 {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 5);
    let mut backend = MockBackend {
        fail_on_start_call: Some(2),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    age_native_checkpoint(&run, None);
    let lookup_path = run.directory.join("lookup.json");
    mcp::write_native_lookup(&run.state, &lookup_path).unwrap();
    let lookup = binding_from_lookup(&lookup_path);
    // Attempt 1 dispatched_at = 2026-01-02T00:00:11Z, dispatch_ended_at = 2026-01-02T00:00:13Z.
    let valid_observed = "2026-01-02T00:00:12Z";
    let valid_recorded = "2026-01-02T00:00:20Z";
    let valid = external_cleanup_evidence(
        &lookup,
        "corr-valid-1",
        "provider-job-900",
        valid_observed,
        valid_recorded,
        b"valid-provider-record",
    );
    let before = fs::read(&run.state).unwrap();

    // 1. Bare typed assertion / DelegatedCancellation JSON is rejected.
    let bare_path = run.write_evidence(
        "bare.json",
        &json!({
            "schema_version": 1,
            "request_sha256": lookup.request_sha256,
            "probe_id": lookup.probe_id,
            "repository": lookup.repository,
            "query_sha256": lookup.query_sha256,
            "start": lookup.window.start,
            "end": lookup.window.end,
            "dispatched_at": lookup.dispatched_at,
            "outcome": "cancelled",
            "cleanup": "confirmed",
            "caller_assertion": "exact-host-attempt-terminal-cleanup"
        }),
    );
    assert_eq!(
        mcp::settle_native(&run.state, &bare_path).unwrap_err().code,
        "NATIVE_SETTLEMENT_EVIDENCE"
    );

    // 2. Mutations covering every forbidden counterexample.
    let cases: Vec<Mutation<NativeSettlementEvidence>> = vec![
        (
            "bare-404-delete",
            Box::new(|e| e.terminal_record.http_status = Some(404)),
        ),
        (
            "async-202-delete",
            Box::new(|e| e.terminal_record.http_status = Some(202)),
        ),
        (
            "bare-404-rejection",
            Box::new(|e| {
                e.settlement_kind = NativeSettlementKind::NotStarted;
                e.provider_correlation.kind = ProviderCorrelationKind::RequestTraceId;
                e.provider_correlation.job_id = None;
                e.terminal_record.job_id = None;
                e.terminal_record.source = NativeTerminalSource::ProviderRejectionRecord;
                e.terminal_record.http_status = Some(404);
                e.terminal_record.terminal_state = "rejected".into();
            }),
        ),
        (
            "elapsed-time-expired",
            Box::new(|e| {
                e.terminal_record.source = NativeTerminalSource::ProviderJobTerminalRecord;
                e.terminal_record.http_status = Some(200);
                e.terminal_record.terminal_state = "expired".into();
            }),
        ),
        (
            "unrelated-later-identical-query",
            Box::new(|e| {
                // dispatch_ended_at is 00:00:13Z; +15s upper bound is 00:00:28Z.
                e.provider_correlation.observed_at = "2026-01-02T00:05:00Z".into();
                e.terminal_record.recorded_at = "2026-01-02T00:05:10Z".into();
            }),
        ),
        (
            "stale-predating-dispatch",
            Box::new(|e| {
                e.provider_correlation.observed_at = "2026-01-02T00:00:10Z".into();
            }),
        ),
        (
            "future-observed",
            Box::new(|e| {
                e.provider_correlation.observed_at = "2099-01-01T00:00:00Z".into();
                e.terminal_record.recorded_at = "2099-01-01T00:00:01Z".into();
            }),
        ),
        (
            "recorded-before-observed",
            Box::new(|e| {
                e.terminal_record.recorded_at = "2026-01-02T00:00:11Z".into();
            }),
        ),
        (
            "mismatched-window-start",
            Box::new(|e| {
                e.provider_correlation.start = "2026-01-01T00:05:00Z".into();
            }),
        ),
        (
            "mismatched-dispatched-at",
            Box::new(|e| {
                e.dispatched_at = "2026-01-02T00:00:01Z".into();
            }),
        ),
        (
            "wrong-request-sha",
            Box::new(|e| {
                e.request_sha256 = "0".repeat(64);
            }),
        ),
        (
            "different-job-id-in-terminal",
            Box::new(|e| {
                e.terminal_record.job_id = Some("provider-job-other".into());
            }),
        ),
        (
            "job-id-belonging-to-attempt-0",
            Box::new(|e| {
                e.provider_correlation.job_id = Some("native-job-1".into());
                e.terminal_record.job_id = Some("native-job-1".into());
            }),
        ),
        (
            "wrong-repository",
            Box::new(|e| {
                e.provider_correlation.repository = "other_view".into();
            }),
        ),
        (
            "wrong-query-digest",
            Box::new(|e| {
                e.provider_correlation.query_sha256 = "f".repeat(64);
            }),
        ),
        (
            "invalid-provider-record-sha",
            Box::new(|e| {
                e.terminal_record.provider_record_sha256 = "not-a-sha256".into();
            }),
        ),
        (
            "blank-summary",
            Box::new(|e| {
                e.terminal_record.summary = "   ".into();
            }),
        ),
    ];

    for (name, mutate) in cases {
        let mut bad = valid.clone();
        mutate(&mut bad);
        let path = run.write_evidence(&format!("bad-{name}.json"), &bad);
        let err = mcp::settle_native(&run.state, &path).unwrap_err();
        assert_eq!(err.code, "NATIVE_SETTLEMENT_EVIDENCE", "{name}: {err:?}");
        assert_eq!(fs::read(&run.state).unwrap(), before, "{name}");
    }

    // Wrong attempt_index (pointing at already-complete attempt 0) -> DISCOVERY_PHASE.
    let mut wrong_idx = valid.clone();
    wrong_idx.attempt_index = 0;
    let wrong_idx_path = run.write_evidence("wrong-idx.json", &wrong_idx);
    assert_eq!(
        mcp::settle_native(&run.state, &wrong_idx_path)
            .unwrap_err()
            .code,
        "DISCOVERY_PHASE"
    );
    assert_eq!(fs::read(&run.state).unwrap(), before);

    // Now settle attempt 1 validly, then trigger a second ambiguous start on the SAME probe
    // (attempt 2) and confirm reusing attempt 1's correlation_id / job_id / provider_record_sha256 fails.
    // Digests in capital letters are the same digests, also where a later attempt reuses one.
    let mut valid = valid;
    for digest in [
        &mut valid.request_sha256,
        &mut valid.query_sha256,
        &mut valid.provider_correlation.query_sha256,
        &mut valid.terminal_record.provider_record_sha256,
    ] {
        digest.make_ascii_uppercase();
    }
    let valid_path = run.write_evidence("valid-1.json", &valid);
    assert_eq!(
        mcp::settle_native(&run.state, &valid_path).unwrap().status,
        "paused"
    );
    // Reset periods to fresh clock so resume succeeds after our aged timestamp check.
    let mut refreshed = run.saved();
    refreshed["session"]["periods"] = json!([{
        "start": "2026-01-02T00:00:00Z",
        "end": "2026-01-02T00:00:30Z"
    }]);
    run.save(&refreshed);
    mcp::resume(&run.state).unwrap();

    backend.fail_on_start_call = Some(3);
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    let lookup2_path = run.directory.join("lookup-attempt-2.json");
    mcp::write_native_lookup(&run.state, &lookup2_path).unwrap();
    let lookup2 = binding_from_lookup(&lookup2_path);
    assert_eq!(lookup2.attempt_index, 2);
    assert_eq!(lookup2.probe_id, lookup.probe_id);

    for (name, corr_id, job_id, seed) in [
        (
            "reused-corr-id",
            "corr-valid-1",
            "provider-job-901",
            b"fresh-record-1".as_slice(),
        ),
        (
            "reused-job-id",
            "corr-valid-2",
            "provider-job-900",
            b"fresh-record-2".as_slice(),
        ),
        (
            "reused-record-sha",
            "corr-valid-3",
            "provider-job-902",
            b"valid-provider-record".as_slice(),
        ),
    ] {
        let dup = external_cleanup_evidence(
            &lookup2,
            corr_id,
            job_id,
            &lookup2.dispatched_at,
            &discovery::timestamp(),
            seed,
        );
        let p = run.write_evidence(&format!("dup-{name}.json"), &dup);
        assert_eq!(
            mcp::settle_native(&run.state, &p).unwrap_err().code,
            "NATIVE_SETTLEMENT_EVIDENCE",
            "{name}"
        );
    }
}

#[test]
fn budget_exhaustion_spent_clock_and_changed_predecessor_block_progress_after_settlement() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);

    // 1. Exhausted max_queries (2 attempts used: attempt 0 complete, attempt 1 settled) blocks new dispatch
    // without clobbering attempt 1's settled outcome.
    let run = Run::new(Transport::Native, 2);
    let mut backend = MockBackend {
        fail_on_start_call: Some(2),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    let lookup_path = run.directory.join("lookup.json");
    mcp::write_native_lookup(&run.state, &lookup_path).unwrap();
    let lookup = binding_from_lookup(&lookup_path);
    let ev = external_cleanup_evidence(
        &lookup,
        "corr-budget-1",
        "provider-job-budget-1",
        &lookup.dispatched_at,
        &discovery::timestamp(),
        b"delete-budget-1",
    );
    let ev_path = run.write_evidence("ev-budget.json", &ev);
    assert_eq!(
        mcp::settle_native(&run.state, &ev_path).unwrap().status,
        "paused"
    );
    mcp::resume(&run.state).unwrap();
    let exhausted = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(exhausted.status, "failed");
    assert_eq!(exhausted.diagnostics[0].code, "DISCOVERY_EVIDENCE");
    assert_eq!(
        backend.starts.len(),
        2,
        "exhausted budget must not dispatch again"
    );
    assert_eq!(
        run.saved()["session"]["attempts"][1]["outcome"],
        "settled-external-cleanup",
        "failed reserve must never clobber the settled attempt"
    );
    mcp::inspect_state(&run.state).unwrap();

    // 2. Spent active-time clock blocks resume even after settlement.
    let run_clock = Run::new(Transport::Native, 4);
    let mut backend_clock = MockBackend {
        fail_on_start_call: Some(1),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run_clock.state, &mut backend_clock)
            .unwrap()
            .status,
        "cleanup-pending"
    );
    age_native_checkpoint(&run_clock, Some(130));
    let lookup_clock_path = run_clock.directory.join("lookup-clock.json");
    mcp::write_native_lookup(&run_clock.state, &lookup_clock_path).unwrap();
    let lookup_clock = binding_from_lookup(&lookup_clock_path);
    let ev_clock = not_started_evidence(
        &lookup_clock,
        "corr-clock-1",
        "2026-01-02T00:00:02Z",
        "2026-01-02T00:00:05Z",
        b"clock-rejection",
    );
    let ev_clock_path = run_clock.write_evidence("ev-clock.json", &ev_clock);
    assert_eq!(
        mcp::settle_native(&run_clock.state, &ev_clock_path)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(
        mcp::resume(&run_clock.state).unwrap_err().code,
        "MCP_DEADLINE"
    );

    // 3. Changed predecessor pack blocks resume and run_native even after settlement.
    let run_pred = Run::new(Transport::Native, 4);
    let mut backend_pred = MockBackend {
        fail_on_start_call: Some(1),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run_pred.state, &mut backend_pred)
            .unwrap()
            .status,
        "cleanup-pending"
    );
    let req = mcp::resumable_request(&run_pred.state).unwrap();
    let new_pack = Pack::new(req.environment, discovery::timestamp(), Default::default()).unwrap();
    storage::Writer::acquire(&run_pred.pack)
        .unwrap()
        .commit(&new_pack)
        .unwrap();
    let lookup_pred_path = run_pred.directory.join("lookup-pred.json");
    mcp::write_native_lookup(&run_pred.state, &lookup_pred_path).unwrap();
    let lookup_pred = binding_from_lookup(&lookup_pred_path);
    let ev_pred = not_started_evidence(
        &lookup_pred,
        "corr-pred-1",
        &lookup_pred.dispatched_at,
        &discovery::timestamp(),
        b"pred-rejection",
    );
    let ev_pred_path = run_pred.write_evidence("ev-pred.json", &ev_pred);
    // Settlement still closes cleanup history, while resume and execution remain blocked.
    assert_eq!(
        mcp::settle_native(&run_pred.state, &ev_pred_path)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(
        mcp::resume(&run_pred.state).unwrap_err().code,
        "MCP_ACTIVATION_CONFLICT"
    );
    assert_eq!(
        mcp::run_native(&run_pred.state, &mut backend_pred)
            .unwrap_err()
            .code,
        "MCP_ACTIVATION_CONFLICT"
    );
}

#[test]
fn known_job_id_hosted_settlement_historical_runs_and_oneshot_receipts_keep_strict_boundaries() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);

    // 1. Saved job ID refuses manual lookup/settlement and uses automatic API cleanup.
    let known = Run::new(Transport::Native, 4);
    let mut known_backend = MockBackend {
        crash_on_poll_call: Some(1),
        ..Default::default()
    };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mcp::run_native(&known.state, &mut known_backend)
        }))
        .is_err()
    );
    let status = mcp::native_cleanup_status(&known.state).unwrap();
    assert_eq!(status["cleanup_summary"]["automatic_cleanup_available"], 1);
    assert_eq!(status["cleanup_summary"]["manual_settlement_required"], 0);
    assert_eq!(
        mcp::write_native_lookup(&known.state, &known.directory.join("no-lookup.json"))
            .unwrap_err()
            .code,
        "DISCOVERY_PHASE"
    );
    let dummy_ev = known.write_evidence(
        "dummy-ev.json",
        &json!({
            "schema_version": 1,
            "request_sha256": known.saved()["request_sha256"],
            "attempt_index": 0,
            "probe_id": "p-unused",
            "repository": "synthetic_view",
            "query_sha256": "0".repeat(64),
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T01:00:00Z",
            "dispatched_at": known.saved()["session"]["attempts"][0]["dispatched_at"],
            "settlement_kind": "not-started",
            "provider_correlation": {
                "kind": "request-trace-id",
                "correlation_id": "c1",
                "observed_at": known.saved()["session"]["attempts"][0]["dispatched_at"],
                "repository": "synthetic_view",
                "query_sha256": "0".repeat(64),
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-01T01:00:00Z"
            },
            "terminal_record": {
                "source": "provider-rejection-record",
                "http_status": 429,
                "terminal_state": "rejected",
                "recorded_at": discovery::timestamp(),
                "provider_record_sha256": "0".repeat(64),
                "summary": "should fail because job_id is known"
            }
        }),
    );
    assert_eq!(
        mcp::settle_native(&known.state, &dummy_ev)
            .unwrap_err()
            .code,
        "DISCOVERY_PHASE"
    );
    assert_eq!(
        mcp::recover_native_cleanup(&known.state, &mut known_backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(known_backend.stops, vec!["native-job-1"]);

    // 2. Hosted MCP checkpoints and native checkpoints stay strictly separate.
    let hosted = Run::new(Transport::Mcp, 4);
    assert_eq!(
        mcp::native_cleanup_status(&hosted.state).unwrap_err().code,
        "DISCOVERY_TRANSPORT"
    );
    assert_eq!(
        mcp::write_native_lookup(&hosted.state, &hosted.directory.join("hosted-lookup.json"))
            .unwrap_err()
            .code,
        "DISCOVERY_TRANSPORT"
    );
    assert_eq!(
        mcp::settle_native(&hosted.state, &dummy_ev)
            .unwrap_err()
            .code,
        "DISCOVERY_TRANSPORT"
    );
    assert_eq!(
        mcp::settle_cancelled(&known.state, "p-unused", &dummy_ev)
            .unwrap_err()
            .code,
        "DISCOVERY_TRANSPORT"
    );

    // 3. One-shot native failure receipt is explicit and non-resumable.
    let oneshot_request = mcp::resumable_request(&known.state).unwrap();
    let mut oneshot_backend = MockBackend {
        fail_on_start_call: Some(1),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    let (candidate, report) = discovery::execute(&oneshot_request, &mut oneshot_backend);
    assert!(candidate.is_none());
    assert_eq!(report.status, "error");
    assert_eq!(report.captures[0].receipt.cleanup, "unknown-job");
    assert!(!report.captures[0].receipt.cleanup_complete());
    let oneshot_receipt = known.write_evidence("oneshot-receipt.json", &report);
    assert!(mcp::inspect_state(&oneshot_receipt).is_err());
    assert!(mcp::native_cleanup_status(&oneshot_receipt).is_err());
    assert!(mcp::settle_native(&oneshot_receipt, &dummy_ev).is_err());
    assert!(mcp::resume(&oneshot_receipt).is_err());

    // 4. Historical producer checkpoint refuses native settlement without modifying bytes.
    let hist = Run::new(Transport::Native, 3);
    let mut hist_backend = MockBackend {
        fail_on_start_call: Some(1),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    mcp::run_native(&hist.state, &mut hist_backend).unwrap();
    let mut saved = hist.saved();
    saved["producer_version"] = json!("0.1.16");
    saved["discovery_algorithm"] = json!("bounded-discovery-v5");
    saved["session"]["attempts"][0]
        .as_object_mut()
        .unwrap()
        .remove("dispatch_phase");
    saved["session"]["attempts"][0]
        .as_object_mut()
        .unwrap()
        .remove("dispatch_ended_at");
    saved["session"]["binding_sha256"] = json!(binding_hash(&saved));
    hist.save(&saved);
    let before = fs::read(&hist.state).unwrap();
    assert_eq!(
        mcp::native_cleanup_status(&hist.state).unwrap()["resumable_by_this_build"],
        false
    );
    assert_eq!(
        mcp::settle_native(&hist.state, &dummy_ev).unwrap_err().code,
        "MCP_STATE_PRODUCER"
    );
    assert_eq!(fs::read(&hist.state).unwrap(), before);
}

#[test]
fn tampering_with_saved_native_settlement_or_dispatch_phase_fails_closed() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);

    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: Some(1),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    mcp::run_native(&run.state, &mut backend).unwrap();
    let lookup_path = run.directory.join("lookup.json");
    mcp::write_native_lookup(&run.state, &lookup_path).unwrap();
    let lookup = binding_from_lookup(&lookup_path);
    let ev = external_cleanup_evidence(
        &lookup,
        "corr-tamper-1",
        "provider-job-tamper-1",
        &lookup.dispatched_at,
        &discovery::timestamp(),
        b"tamper-record-1",
    );
    let ev_path = run.write_evidence("ev-tamper.json", &ev);
    assert_eq!(
        mcp::settle_native(&run.state, &ev_path).unwrap().status,
        "paused"
    );
    let settled = run.saved();
    mcp::inspect_state(&run.state).unwrap();

    let tamper_cases: Vec<Mutation<Value>> = vec![
        (
            "drop-native-settlement",
            Box::new(|v| {
                v["session"]["attempts"][0]["native_settlement"] = Value::Null;
            }),
        ),
        (
            "forge-cleanup-source",
            Box::new(|v| {
                v["session"]["attempts"][0]["native_settlement"]["cleanup_source"] =
                    json!("api-confirmed");
            }),
        ),
        (
            "mismatch-outcome-kind",
            Box::new(|v| {
                v["session"]["attempts"][0]["outcome"] = json!("settled-not-started");
            }),
        ),
        (
            "corrupt-raw-hash",
            Box::new(|v| {
                v["session"]["attempts"][0]["native_settlement"]["raw_sha256"] =
                    json!("0".repeat(64));
            }),
        ),
        (
            "attach-job-id-to-settled",
            Box::new(|v| {
                v["session"]["attempts"][0]["job_id"] = json!("forged-job");
            }),
        ),
        (
            "set-no-start-confirmed-on-settled",
            Box::new(|v| {
                v["session"]["attempts"][0]["no_start_confirmed"] = json!(true);
            }),
        ),
        (
            "relabel-dispatch-phase-to-started",
            Box::new(|v| {
                v["session"]["attempts"][0]["dispatch_phase"] = json!("job-started");
            }),
        ),
        (
            "relabel-dispatch-phase-to-pre-post-failed",
            Box::new(|v| {
                v["session"]["attempts"][0]["dispatch_phase"] = json!("pre-post-failed");
            }),
        ),
        (
            "dispatch-ended-before-dispatched",
            Box::new(|v| {
                v["session"]["attempts"][0]["dispatch_ended_at"] = json!("2020-01-01T00:00:00Z");
            }),
        ),
        (
            "settled-before-dispatched",
            Box::new(|v| {
                v["session"]["attempts"][0]["native_settlement"]["settled_at"] =
                    json!("2020-01-01T00:00:00Z");
            }),
        ),
        (
            "historical-producer-with-native-settlement",
            Box::new(|v| {
                v["producer_version"] = json!("0.1.16");
                v["discovery_algorithm"] = json!("bounded-discovery-v5");
                v["session"]["binding_sha256"] = json!(binding_hash(v));
            }),
        ),
    ];

    for (name, mutate) in tamper_cases {
        let mut altered = settled.clone();
        mutate(&mut altered);
        run.save(&altered);
        assert_eq!(
            mcp::inspect_state(&run.state).unwrap_err().code,
            "MCP_STATE_TAMPERED",
            "{name}"
        );
    }
}

#[test]
fn native_settlement_preserves_terminal_failure_and_refuses_activation_states() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);

    // Settling an uncertain attempt on a failed run closes cleanup while preserving status="failed".
    let run = Run::new(Transport::Native, 3);
    let mut backend = MockBackend {
        fail_on_start_call: Some(1),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    let mut failed = run.saved();
    failed["status"] = json!("failed");
    failed["failure"] = serde_json::to_value(Diagnostic::error("MCP_DEADLINE", "Expired")).unwrap();
    run.save(&failed);

    let lookup_path = run.directory.join("failed-lookup.json");
    mcp::write_native_lookup(&run.state, &lookup_path).unwrap();
    let lookup = binding_from_lookup(&lookup_path);
    let ev = not_started_evidence(
        &lookup,
        "corr-failed-1",
        &lookup.dispatched_at,
        &discovery::timestamp(),
        b"failed-run-rejection",
    );
    let ev_path = run.write_evidence("failed-ev.json", &ev);
    let out = mcp::settle_native(&run.state, &ev_path).unwrap();
    assert_eq!(out.status, "failed");
    assert_eq!(out.diagnostics[0].code, "MCP_DEADLINE");
    let after = mcp::inspect_state(&run.state).unwrap();
    assert_eq!(after.status, "failed");
    assert!(!mcp::has_in_flight(&after));

    // Activated runs refuse native settlement.
    let complete = Run::new(Transport::Native, 3);
    let mut ok_backend = MockBackend::default();
    assert_eq!(
        mcp::run_native(&complete.state, &mut ok_backend)
            .unwrap()
            .status,
        "complete"
    );
    assert_eq!(
        mcp::settle_native(&complete.state, &ev_path)
            .unwrap_err()
            .code,
        "DISCOVERY_PHASE"
    );
}

#[test]
fn cleanup_status_covers_real_activation_activation_blocked_exhausted_pauses_pending_cleanup_and_earlier_producers()
 {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);

    let cli_discover = |dir: &Path, state: &Path, args: &[&str], expected_exit: i32| -> Value {
        let output = cli_support::command_in(dir)
            .current_dir(dir)
            .args(["env", "discover", "--execute", "--state"])
            .arg(state)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{args:?}: {output:?}"
        );
        if expected_exit == 2 {
            native_failure_report(&output);
            serde_json::from_slice(&output.stderr).unwrap()
        } else {
            assert!(output.stderr.is_empty(), "{output:?}");
            serde_json::from_slice(&output.stdout).unwrap()
        }
    };

    // 1. Real pack activation: completion_outcome=pack-activated, active_pack_updated=true,
    // CLI reopen matches JSON without credentials.
    {
        let run = Run::new(Transport::Native, 4);
        let mut backend = MockBackend::default();
        let done = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!(done.status, "complete");
        assert!(done.active_pack_updated);

        let status = cli_discover(&run.directory, &run.state, &["--cleanup-status"], 0);
        assert_eq!(status["status"], "activated");
        assert_eq!(status["completion_outcome"], "pack-activated");
        assert_eq!(status["active_pack_updated"], true);
        let next = status["next_action"].as_str().unwrap();
        assert!(next.contains("activated its output pack"), "{next}");
        assert!(!next.contains("--resume"), "{next}");

        let reopen = cli_discover(&run.directory, &run.state, &[], 0);
        assert_eq!(reopen["status"], "complete");
        assert_eq!(reopen["active_pack_updated"], true);
        let reopen_resume = cli_discover(&run.directory, &run.state, &["--resume"], 0);
        assert_eq!(reopen_resume["status"], "complete");
        assert_eq!(reopen_resume["active_pack_updated"], true);
    }

    // 2. Activation blocked (pack lock held) and interrupted activating (target hidden vs visible).
    {
        let run = Run::new(Transport::Native, 4);
        let mut backend = MockBackend::default();
        let held_pack_lock = storage::Writer::acquire(&run.pack).unwrap();
        let blocked = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!(blocked.status, "activation-blocked");
        assert!(!blocked.active_pack_updated);

        let blocked_status = cli_discover(&run.directory, &run.state, &["--cleanup-status"], 0);
        assert_eq!(blocked_status["status"], "activation-blocked");
        assert_eq!(blocked_status["completion_outcome"], Value::Null);
        assert_eq!(blocked_status["active_pack_updated"], false);
        let blocked_next = blocked_status["next_action"].as_str().unwrap();
        assert!(blocked_next.contains("blocked"), "{blocked_next}");
        assert!(
            blocked_next.contains("without `--resume`"),
            "{blocked_next}"
        );
        assert!(
            !blocked_next.contains("activated its output pack"),
            "{blocked_next}"
        );

        drop(held_pack_lock);
        let recovered = cli_discover(&run.directory, &run.state, &[], 0);
        assert_eq!(recovered["status"], "complete");
        assert_eq!(recovered["active_pack_updated"], true);

        // Simulate interrupted activating with target pack absent vs present on disk.
        let mut activating = run.saved();
        activating["status"] = json!("activating");
        activating.as_object_mut().unwrap().remove("pack_sha256");
        run.save(&activating);

        let visible_status = mcp::native_cleanup_status(&run.state).unwrap();
        assert_eq!(visible_status["status"], "activating");
        assert_eq!(visible_status["completion_outcome"], Value::Null);
        assert_eq!(visible_status["active_pack_updated"], true);
        assert!(
            visible_status["next_action"]
                .as_str()
                .unwrap()
                .contains("visible on disk")
        );

        fs::remove_file(&run.pack).unwrap();
        fs::remove_file(&run.receipt).unwrap();
        let hidden_status = mcp::native_cleanup_status(&run.state).unwrap();
        assert_eq!(hidden_status["status"], "activating");
        assert_eq!(hidden_status["completion_outcome"], Value::Null);
        assert_eq!(hidden_status["active_pack_updated"], false);
        assert!(
            hidden_status["next_action"]
                .as_str()
                .unwrap()
                .contains("without `--resume`")
        );
    }

    // 3. Exhausted pauses (attempt budget, active-time budget, changed predecessor) never
    // recommend an unavailable resume, whereas a genuinely resumable pause does.
    {
        // 3a. Attempt budget exhausted after settlement.
        let run = Run::new(Transport::Native, 2);
        let mut backend = MockBackend {
            fail_on_start_call: Some(2),
            start_error_code: Some("HTTP_START_AMBIGUOUS"),
            reported_phase: Some(DispatchPhase::StartAmbiguous),
            ..Default::default()
        };
        let pending = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!(pending.status, "cleanup-pending");
        assert!(
            !pending.diagnostics[0]
                .message
                .contains("Resuming after settlement"),
            "{:?}",
            pending.diagnostics
        );
        let pending_exhausted = mcp::native_cleanup_status(&run.state).unwrap();
        let pending_action = pending_exhausted["next_action"].as_str().unwrap();
        assert!(
            !pending_action.contains("run `--resume` separately"),
            "{pending_action}"
        );
        assert!(pending_action.contains("--resume"), "{pending_action}");
        assert!(
            pending_action.contains("attempt budget is exhausted"),
            "{pending_action}"
        );

        let lookup_path = run.directory.join("exhausted-lookup.json");
        mcp::write_native_lookup(&run.state, &lookup_path).unwrap();
        let lookup = binding_from_lookup(&lookup_path);
        let ev = external_cleanup_evidence(
            &lookup,
            "corr-exhausted-1",
            "provider-job-exhausted-1",
            &lookup.dispatched_at,
            &discovery::timestamp(),
            b"delete-exhausted-1",
        );
        let ev_path = run.write_evidence("ev-exhausted.json", &ev);
        assert_eq!(
            mcp::settle_native(&run.state, &ev_path).unwrap().status,
            "paused"
        );
        let paused_exhausted = mcp::native_cleanup_status(&run.state).unwrap();
        assert_eq!(paused_exhausted["status"], "paused");
        assert_eq!(paused_exhausted["completion_outcome"], Value::Null);
        assert_eq!(paused_exhausted["active_pack_updated"], false);
        let paused_action = paused_exhausted["next_action"].as_str().unwrap();
        assert!(paused_action.contains("attempt budget"), "{paused_action}");
        assert!(paused_action.contains("unavailable"), "{paused_action}");
        assert!(!paused_action.contains("--resume"), "{paused_action}");

        // 3b. Active-time allowance was spent before the pause.
        let run_expired = Run::new(Transport::Native, 4);
        let mut backend_expired = MockBackend {
            fail_on_start_call: Some(1),
            start_error_code: Some("HTTP_START_AMBIGUOUS"),
            reported_phase: Some(DispatchPhase::StartAmbiguous),
            ..Default::default()
        };
        assert_eq!(
            mcp::run_native(&run_expired.state, &mut backend_expired)
                .unwrap()
                .status,
            "cleanup-pending"
        );
        age_native_checkpoint(&run_expired, Some(130));
        let lookup_exp = run_expired.directory.join("expired-lookup.json");
        mcp::write_native_lookup(&run_expired.state, &lookup_exp).unwrap();
        let rec_exp = binding_from_lookup(&lookup_exp);
        let ev_exp = not_started_evidence(
            &rec_exp,
            "corr-exp-1",
            "2026-01-02T00:00:02Z",
            "2026-01-02T00:00:05Z",
            b"expired-rejection",
        );
        let ev_exp_path = run_expired.write_evidence("ev-exp.json", &ev_exp);
        assert_eq!(
            mcp::settle_native(&run_expired.state, &ev_exp_path)
                .unwrap()
                .status,
            "paused"
        );
        let expired_status = mcp::native_cleanup_status(&run_expired.state).unwrap();
        assert_eq!(expired_status["time_limit_passed"], true);
        let expired_action = expired_status["next_action"].as_str().unwrap();
        assert!(expired_action.contains("expired"), "{expired_action}");
        assert!(!expired_action.contains("--resume"), "{expired_action}");

        // 3c. Predecessor pack changed while paused.
        let run_pred = Run::new(Transport::Native, 4);
        let mut backend_pred = MockBackend {
            fail_on_start_call: Some(1),
            start_error_code: Some("HTTP_START_AMBIGUOUS"),
            reported_phase: Some(DispatchPhase::StartAmbiguous),
            ..Default::default()
        };
        assert_eq!(
            mcp::run_native(&run_pred.state, &mut backend_pred)
                .unwrap()
                .status,
            "cleanup-pending"
        );
        let resumable = mcp::native_cleanup_status(&run_pred.state).unwrap();
        let resumable_action = resumable["next_action"].as_str().unwrap();
        assert!(resumable_action.contains("--resume"), "{resumable_action}");
        assert!(
            resumable_action.contains("continues with the saved answers"),
            "{resumable_action}"
        );
        let lookup_pred = run_pred.directory.join("pred-lookup.json");
        mcp::write_native_lookup(&run_pred.state, &lookup_pred).unwrap();
        let rec_pred = binding_from_lookup(&lookup_pred);
        let ev_pred = not_started_evidence(
            &rec_pred,
            "corr-pred-status-1",
            &rec_pred.dispatched_at,
            &discovery::timestamp(),
            b"pred-status-rejection",
        );
        let ev_pred_path = run_pred.write_evidence("ev-pred-status.json", &ev_pred);
        assert_eq!(
            mcp::settle_native(&run_pred.state, &ev_pred_path)
                .unwrap()
                .status,
            "paused"
        );
        let resumable_paused = mcp::native_cleanup_status(&run_pred.state).unwrap();
        assert!(
            resumable_paused["next_action"]
                .as_str()
                .unwrap()
                .contains("--resume")
        );
        let req = mcp::resumable_request(&run_pred.state).unwrap();
        let newer = Pack::new(req.environment, discovery::timestamp(), Default::default()).unwrap();
        storage::Writer::acquire(&run_pred.pack)
            .unwrap()
            .commit(&newer)
            .unwrap();
        let conflict_paused = mcp::native_cleanup_status(&run_pred.state).unwrap();
        let conflict_action = conflict_paused["next_action"].as_str().unwrap();
        assert!(
            conflict_action.contains("MCP_ACTIVATION_CONFLICT"),
            "{conflict_action}"
        );
        assert!(!conflict_action.contains("--resume"), "{conflict_action}");
    }

    // 4. Earlier producer checkpoints (0.1.19) preserve read-only guidance, never recommend
    // --resume, and still derive accurate completion_outcome and active_pack_updated.
    {
        // 4a. Earlier producer real activation.
        let run = Run::new(Transport::Native, 4);
        let mut backend = MockBackend::default();
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "complete"
        );
        let mut saved = run.saved();
        saved["producer_version"] = json!("0.1.19");
        saved["discovery_algorithm"] = json!("bounded-discovery-v6");
        saved["session"]["binding_sha256"] = json!(binding_hash(&saved));
        run.save(&saved);
        let old_activated = mcp::native_cleanup_status(&run.state).unwrap();
        assert_eq!(old_activated["resumable_by_this_build"], false);
        assert_eq!(old_activated["status"], "activated");
        assert_eq!(old_activated["completion_outcome"], "pack-activated");
        assert_eq!(old_activated["active_pack_updated"], true);
        let next = old_activated["next_action"].as_str().unwrap();
        assert!(next.contains("0.1.19"), "{next}");
        assert!(next.contains("read-only"), "{next}");
        assert!(!next.contains("--resume"), "{next}");

        // 4b. Earlier producer pending cleanup.
        let pending = Run::new(Transport::Native, 4);
        let mut pending_backend = MockBackend {
            fail_on_start_call: Some(1),
            start_error_code: Some("HTTP_START_AMBIGUOUS"),
            reported_phase: Some(DispatchPhase::StartAmbiguous),
            ..Default::default()
        };
        assert_eq!(
            mcp::run_native(&pending.state, &mut pending_backend)
                .unwrap()
                .status,
            "cleanup-pending"
        );
        let mut pending_saved = pending.saved();
        pending_saved["producer_version"] = json!("0.1.19");
        pending_saved["discovery_algorithm"] = json!("bounded-discovery-v6");
        pending_saved["session"]["binding_sha256"] = json!(binding_hash(&pending_saved));
        pending.save(&pending_saved);
        let old_pending = mcp::native_cleanup_status(&pending.state).unwrap();
        assert_eq!(old_pending["resumable_by_this_build"], false);
        assert_eq!(old_pending["completion_outcome"], Value::Null);
        assert_eq!(old_pending["active_pack_updated"], false);
        let next = old_pending["next_action"].as_str().unwrap();
        assert!(next.contains("read-only"), "{next}");
        assert!(!next.contains("--resume"), "{next}");
        assert!(!next.contains("--settle-native"), "{next}");
    }
}

#[test]
fn offline_ambiguous_start_recovery_reports_pending_state_before_credentials_and_preserves_auth_for_recovery()
 {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);

    let cli_discover = |dir: &Path, state: &Path, args: &[&str], expected_exit: i32| -> Value {
        let output = cli_support::command_in(dir)
            .current_dir(dir)
            .args(["env", "discover", "--execute", "--state"])
            .arg(state)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{args:?}: {output:?}"
        );
        if expected_exit == 2 {
            native_failure_report(&output)
        } else {
            assert!(output.stderr.is_empty(), "{output:?}");
            serde_json::from_slice(&output.stdout).unwrap()
        }
    };

    // 1. Lost start (HTTP_START_AMBIGUOUS on attempt 2 after attempt 1 completed with audit key):
    // A plain invocation reports the pending attempt without credentials or sensitive identifiers.
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: Some(2),
        audit_keys: Some(vec![]),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    let keys = backend.audit_keys.clone().unwrap();
    let before_bytes = fs::read(&run.state).unwrap();

    {
        let args = &[];
        let step = cli_discover(&run.directory, &run.state, args, 3);
        assert_eq!(step["status"], "cleanup-pending", "{args:?}");
        assert_eq!(step["answered"], 1);
        assert_eq!(step["max_queries"], 4);
        let report_text = step.to_string();
        assert!(!report_text.contains(&keys[1]));
        assert!(!report_text.contains("native-job-1"));
        assert!(!report_text.contains("#repo"));
        let said = &step["diagnostics"][0];
        assert_eq!(said["code"], "DISCOVERY_CLEANUP_PENDING", "{args:?}");
        let said = said["message"].as_str().unwrap();
        for part in ["--resume", "expiry", "stays charged"] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert!(!said.contains("00000000000000000000000000000000"), "{said}");
    }
    assert_eq!(fs::read(&run.state).unwrap(), before_bytes);

    // 2. Crash after reserve (status="needs-probes", dispatch_phase="reserved", job_id=None):
    // A plain invocation reports the pending start without changing the reserved attempt.
    let crashed = Run::new(Transport::Native, 4);
    let mut crash_backend = MockBackend {
        crash_on_start_call: Some(1),
        ..Default::default()
    };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mcp::run_native(&crashed.state, &mut crash_backend)
        }))
        .is_err()
    );
    let attempts = crashed.saved()["session"]["attempts"].clone();
    {
        let step = cli_discover(&crashed.directory, &crashed.state, &[], 3);
        assert_eq!(step["status"], "cleanup-pending");
        assert_eq!(step["diagnostics"][0]["code"], "DISCOVERY_CLEANUP_PENDING");
        assert_eq!(crashed.saved()["session"]["attempts"], attempts);
    }

    // 3. Failed settlement leaves checkpoint untouched and unresolved attempt preserved across
    // restart.
    let lookup_path = run.directory.join("offline-lookup.json");
    let lookup_summary = cli_discover(
        &run.directory,
        &run.state,
        &["--write-lookup", "offline-lookup.json"],
        0,
    );
    assert_eq!(lookup_summary["redacted"], true);
    let lookup = binding_from_lookup(&lookup_path);

    let mut bad_ev = external_cleanup_evidence(
        &lookup,
        &keys[1],
        "provider-job-bad-404",
        &lookup.dispatched_at,
        &discovery::timestamp(),
        b"bad-delete-404",
    );
    bad_ev.terminal_record.http_status = Some(404);
    run.write_evidence("bad-settlement.json", &bad_ev);
    let bad_err = cli_discover(
        &run.directory,
        &run.state,
        &["--settle-native", "bad-settlement.json"],
        2,
    );
    assert_eq!(
        bad_err["diagnostics"][0]["code"],
        "NATIVE_SETTLEMENT_EVIDENCE"
    );
    assert_eq!(fs::read(&run.state).unwrap(), before_bytes);

    // After restart (fresh inspect + CLI cleanup-status), accepted capture and pending attempt
    // remain intact.
    let after_failed = cli_discover(&run.directory, &run.state, &["--cleanup-status"], 0);
    assert_eq!(after_failed["cleanup_summary"]["start_expiry_available"], 1);
    assert_eq!(after_failed["cleanup_summary"]["api_confirmed_cleanups"], 1);
    assert_eq!(
        cli_discover(&run.directory, &run.state, &[], 3)["diagnostics"][0]["code"],
        "DISCOVERY_CLEANUP_PENDING"
    );

    // 4. Confirmed operator settlement closes cleanup -> no pending attempt -> lookup/settlement
    // refuse, and authenticated --resume NOW strictly requires credentials.
    let good_ev = external_cleanup_evidence(
        &lookup,
        &keys[1],
        "provider-job-confirmed-204",
        &lookup.dispatched_at,
        &discovery::timestamp(),
        b"confirmed-delete-204",
    );
    run.write_evidence("good-settlement.json", &good_ev);
    let settled = cli_discover(
        &run.directory,
        &run.state,
        &["--settle-native", "good-settlement.json"],
        3,
    );
    assert_eq!(settled["status"], "paused");
    assert_eq!(settled["answered"], 1);
    let paused_bytes = fs::read(&run.state).unwrap();

    let settled_status = cli_discover(&run.directory, &run.state, &["--cleanup-status"], 0);
    assert_eq!(settled_status["cleanup_summary"]["pending_total"], 0);
    assert_eq!(
        settled_status["cleanup_summary"]["operator_settled_external_cleanups"],
        1
    );
    assert_eq!(
        settled_status["settled_attempts"][0]["cleanup_source"],
        "operator-reported"
    );
    assert_eq!(
        cli_discover(
            &run.directory,
            &run.state,
            &["--write-lookup", "no-pending.json"],
            2
        )["diagnostics"][0]["code"],
        "DISCOVERY_PHASE"
    );
    assert_eq!(
        cli_discover(
            &run.directory,
            &run.state,
            &["--settle-native", "good-settlement.json"],
            2
        )["diagnostics"][0]["code"],
        "DISCOVERY_PHASE"
    );

    // Fixing missing or unreadable credentials can continue from these same paused bytes.
    assert_eq!(
        cli_discover(&run.directory, &run.state, &["--resume"], 3)["diagnostics"][0]["code"],
        "AUTH_MISSING"
    );
    assert_eq!(
        cli_discover(
            &run.directory,
            &run.state,
            &["--resume", "--credentials-file", "missing-creds.json"],
            3
        )["diagnostics"][0]["code"],
        "AUTH_FILE"
    );
    assert_eq!(fs::read(&run.state).unwrap(), paused_bytes);

    // Complete via mock authenticated backend and verify no replay of settled attempt.
    backend.reported_phase = None;
    mcp::resume(&run.state).unwrap();
    let complete = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(complete.status, "complete");
    assert!(complete.active_pack_updated);
    assert_eq!(backend.starts.len(), 3);
    assert_eq!(backend.stops, vec!["native-job-1", "native-job-3"]);

    // Repeated resume on completed checkpoint succeeds locally without dispatching again.
    let repeat = cli_discover(&run.directory, &run.state, &["--resume"], 0);
    assert_eq!(repeat["status"], "complete");
    assert_eq!(repeat["active_pack_updated"], true);

    // 5. Saved job IDs require credentials for authenticated API deletion on either command.
    let known = Run::new(Transport::Native, 4);
    let mut known_backend = MockBackend {
        crash_on_poll_call: Some(1),
        ..Default::default()
    };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mcp::run_native(&known.state, &mut known_backend)
        }))
        .is_err()
    );
    let known_status = cli_discover(&known.directory, &known.state, &["--cleanup-status"], 0);
    assert_eq!(
        known_status["cleanup_summary"]["automatic_cleanup_available"],
        1
    );
    assert_eq!(
        known_status["cleanup_summary"]["manual_settlement_required"],
        0
    );
    assert_eq!(
        cli_discover(&known.directory, &known.state, &["--resume"], 3)["diagnostics"][1]["code"],
        "AUTH_MISSING"
    );
    assert_eq!(
        cli_discover(
            &known.directory,
            &known.state,
            &["--resume", "--credentials-file", "missing-creds.json"],
            3
        )["diagnostics"][1]["code"],
        "AUTH_FILE"
    );
    let known_pending = cli_discover(&known.directory, &known.state, &[], 3);
    assert_eq!(known_pending["status"], "cleanup-pending");
    assert_eq!(
        known_pending["diagnostics"][0]["code"],
        "DISCOVERY_CLEANUP_PENDING"
    );
    assert_eq!(known_pending["diagnostics"][1]["code"], "AUTH_MISSING");
    let cancelled = cli_discover(&known.directory, &known.state, &["--cancel"], 3);
    let message = cancelled["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains("--resume"), "{message}");
    assert_eq!(
        mcp::recover_native_cleanup(&known.state, &mut known_backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(known_backend.stops, vec!["native-job-1"]);
    let after_api_cleanup = cli_discover(&known.directory, &known.state, &["--cleanup-status"], 0);
    assert_eq!(after_api_cleanup["cleanup_summary"]["pending_total"], 0);
    assert_eq!(
        after_api_cleanup["cleanup_summary"]["api_confirmed_cleanups"],
        1
    );

    // 6. Terminal failed run with an unresolved unknown-job attempt still reports
    // expiry guidance and settles with exact evidence while preserving status="failed".
    let failed_pending = Run::new(Transport::Native, 3);
    let mut fp_backend = MockBackend {
        fail_on_start_call: Some(1),
        start_error_code: Some("HTTP_START_AMBIGUOUS"),
        reported_phase: Some(DispatchPhase::StartAmbiguous),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&failed_pending.state, &mut fp_backend)
            .unwrap()
            .status,
        "cleanup-pending"
    );
    let mut fp_saved = failed_pending.saved();
    fp_saved["status"] = json!("failed");
    fp_saved["failure"] =
        serde_json::to_value(Diagnostic::error("MCP_DEADLINE", "Expired")).unwrap();
    failed_pending.save(&fp_saved);

    let fp_status = cli_discover(
        &failed_pending.directory,
        &failed_pending.state,
        &["--cleanup-status"],
        0,
    );
    assert_eq!(fp_status["status"], "failed");
    assert_eq!(fp_status["completion_outcome"], Value::Null);
    assert_eq!(fp_status["active_pack_updated"], false);
    let fp_next = fp_status["next_action"].as_str().unwrap();
    assert!(fp_next.contains("--resume"), "{fp_next}");
    assert!(fp_next.contains("terminal failure"), "{fp_next}");
    assert!(!fp_next.contains("run `--resume` separately"), "{fp_next}");
    assert!(!fp_next.contains("Resuming after settlement"), "{fp_next}");

    let fp_lookup_path = failed_pending.directory.join("fp-lookup.json");
    cli_discover(
        &failed_pending.directory,
        &failed_pending.state,
        &["--write-lookup", "fp-lookup.json"],
        0,
    );
    let fp_lookup = binding_from_lookup(&fp_lookup_path);
    let fp_ev = not_started_evidence(
        &fp_lookup,
        "trace-fp-429",
        &fp_lookup.dispatched_at,
        &discovery::timestamp(),
        b"fp-gateway-429",
    );
    failed_pending.write_evidence("fp-not-started.json", &fp_ev);
    let fp_settled_out = cli_support::command_in(&failed_pending.directory)
        .current_dir(&failed_pending.directory)
        .args(["env", "discover", "--execute", "--state"])
        .arg(&failed_pending.state)
        .args(["--settle-native", "fp-not-started.json"])
        .output()
        .unwrap();
    let fp_settled = native_failure_report(&fp_settled_out);
    assert_eq!(fp_settled["status"], "failed");
    assert_eq!(fp_settled["checkpoint"]["status"], "failed");
    assert_eq!(fp_settled["diagnostics"][0]["code"], "MCP_DEADLINE");
    let output = saved_native_command(&failed_pending.directory)
        .arg("--resume")
        .output()
        .unwrap();
    let failure = native_failure_report(&output);
    assert_eq!(failure["status"], "failed");
    assert_eq!(failure["checkpoint"]["status"], "failed");
    assert_eq!(failure["diagnostics"][0]["code"], "MCP_DEADLINE");
    let fp_after = cli_discover(
        &failed_pending.directory,
        &failed_pending.state,
        &["--cleanup-status"],
        0,
    );
    assert_eq!(fp_after["cleanup_summary"]["pending_total"], 0);
    assert_eq!(
        fp_after["cleanup_summary"]["operator_settled_non_starts"],
        1
    );
    let fp_after_next = fp_after["next_action"].as_str().unwrap();
    assert!(
        fp_after_next.contains("A new run needs new state and receipt paths."),
        "{fp_after_next}"
    );
}

fn recover_with_test_clock(run: &Run, backend: &mut MockBackend) -> mcp::StepOutput {
    mcp::recover_native_cleanup(&run.state, backend).unwrap()
}

fn expiry_backend() -> MockBackend {
    MockBackend {
        fail_on_start_call: Some(1),
        cleanup_clock: Some(Instant::now()),
        expiry_waits: Some(vec![]),
        ..Default::default()
    }
}

fn attempt_time(run: &Run, index: usize, key: &str) -> time::OffsetDateTime {
    cqlmatic::environment::parse_time(
        run.saved()["session"]["attempts"][index][key]
            .as_str()
            .unwrap(),
    )
    .unwrap()
}

#[test]
fn lost_start_waits_with_the_search_clock_closed_and_pauses_with_its_cause() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: Some(2),
        start_error_code: Some("HTTP_TRANSPORT"),
        expiry_start_delay: Some(Duration::from_secs(12)),
        use_wall_time: true,
        expiry_wall_time: Some(time::OffsetDateTime::now_utc() + time::Duration::hours(1)),
        expiry_checkpoint: Some(run.state.clone()),
        ..expiry_backend()
    };
    let paused = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(
        (paused.status, paused.exit_code(), paused.answered),
        ("paused", 3, 1)
    );
    assert_eq!(paused.diagnostics[0].code, "HTTP_TRANSPORT");
    assert!(paused.diagnostics[0].message.contains("--resume"));
    assert_eq!(
        backend.expiry_waits.as_deref(),
        Some(&[Duration::from_secs(120)][..])
    );
    assert_eq!(backend.starts.len(), 2);
    assert_eq!(backend.stops, ["native-job-1"]);
    let saved = run.saved();
    assert_eq!(saved["session"]["attempts"][1]["outcome"], "start-expired");
    assert_eq!(
        saved["session"]["periods"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["end"],
        saved["session"]["attempts"][1]["dispatch_ended_at"]
    );
    assert_eq!(mcp::resumable_info(&run.state).unwrap()["attempts"], 2);

    assert_eq!(mcp::resume(&run.state).unwrap().status, "needs-probes");
    let complete = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!((complete.status, complete.answered), ("complete", 2));
    assert_eq!(backend.starts.len(), 3);
    assert_eq!(backend.starts[1], backend.starts[2]);
    mcp::inspect_completed_report(&run.state).unwrap();

    let mut invalid = run.saved();
    invalid["session"]["attempts"][1]["job_id"] = json!("unconfirmed-job");
    invalid["session"]["attempts"][1]["dispatch_phase"] = json!("job-started");
    run.save(&invalid);
    assert_eq!(
        mcp::inspect_state(&run.state).unwrap_err().code,
        "MCP_STATE_TAMPERED"
    );
}

#[test]
fn interrupted_expiry_status_is_read_only_and_resume_handles_clock_changes() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        cancel_cleanup_wait: true,
        ..expiry_backend()
    };
    let pending = mcp::run_native(&run.state, &mut backend).unwrap();
    assert_eq!(
        (pending.status, pending.exit_code()),
        ("cleanup-pending", 3)
    );
    assert!(network::CANCELLED.swap(false, Ordering::Relaxed));
    assert_eq!(backend.starts.len(), 1);
    assert!(backend.stops.is_empty());
    let before = fs::read(&run.state).unwrap();
    let ended = attempt_time(&run, 0, "dispatch_ended_at");
    let status = cleanup_status_cli(&run);
    let skip_wait_at = status["pending_attempts"][0]["resume_without_wait_at"]
        .as_str()
        .unwrap();
    assert_eq!(
        cqlmatic::environment::parse_time(skip_wait_at).unwrap(),
        ended + time::Duration::minutes(10)
    );
    let next = status["next_action"].as_str().unwrap();
    assert!(
        next.contains("--resume") && !next.contains("--write-lookup"),
        "{next}"
    );
    assert_eq!(fs::read(&run.state).unwrap(), before);

    // A clock correction in either direction must not shorten the wait. A saved
    // end at least ten minutes ago allows immediate settlement.
    for (seconds, waits) in [(-180, 1), (180, 1), (599, 1), (600, 0), (86400, 0)] {
        fs::write(&run.state, &before).unwrap();
        backend.expiry_wall_time = Some(ended + time::Duration::seconds(seconds));
        backend.cancel_cleanup_wait = false;
        backend.expiry_waits = Some(vec![]);
        assert_eq!(recover_with_test_clock(&run, &mut backend).status, "paused");
        assert_eq!(
            backend.expiry_waits.as_ref().unwrap(),
            &vec![Duration::from_secs(120); waits]
        );
        assert_eq!(backend.starts.len(), 1);
        let settled = cleanup_status_cli(&run);
        assert_eq!(settled["cleanup_summary"]["expired_starts"], 1);
        assert_eq!(settled["cleanup_summary"]["api_confirmed_cleanups"], 0);
        assert_eq!(settled["settled_attempts"][0]["outcome"], "start-expired");
    }
}

#[test]
fn reserved_start_requires_a_full_wait_even_the_next_day() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: None,
        crash_on_start_call: Some(1),
        ..expiry_backend()
    };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mcp::run_native(&run.state, &mut backend)
        }))
        .is_err()
    );
    let dispatched = attempt_time(&run, 0, "dispatched_at");
    backend.expiry_wall_time = Some(dispatched + time::Duration::days(1));
    assert_eq!(recover_with_test_clock(&run, &mut backend).status, "paused");
    assert_eq!(backend.expiry_waits.unwrap(), [Duration::from_secs(120)]);
    assert_eq!(
        run.saved()["session"]["attempts"][0]["outcome"],
        "start-expired"
    );
    assert_eq!(mcp::resumable_info(&run.state).unwrap()["attempts"], 1);
}

#[test]
fn repeated_start_losses_each_wait_and_exhaust_the_attempt_budget() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 2);
    let mut backend = expiry_backend();
    for call in 1..=2 {
        backend.fail_on_start_call = Some(call);
        let paused = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!((paused.status, paused.exit_code()), ("paused", 3));
        assert_eq!(paused.cost.searches.used, call);
        if call == 1 {
            mcp::resume(&run.state).unwrap();
        } else {
            let _ = mcp::resume(&run.state);
            let _ = mcp::run_native(&run.state, &mut backend);
        }
    }
    assert_eq!(backend.starts.len(), 2);
    assert_eq!(backend.starts[0], backend.starts[1]);
    assert!(backend.stops.is_empty());
    assert_eq!(backend.expiry_waits.unwrap(), [Duration::from_secs(120); 2]);
}

#[test]
fn start_expiry_never_replaces_saved_job_cleanup_or_resumes_old_plans() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: None,
        crash_on_poll_call: Some(1),
        blocked_stop: Some(("native-job-1", 403)),
        ..expiry_backend()
    };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mcp::run_native(&run.state, &mut backend)
        }))
        .is_err()
    );
    backend.expiry_wall_time = Some(time::OffsetDateTime::now_utc() + time::Duration::hours(1));
    let pending = recover_with_test_clock(&run, &mut backend);
    assert_eq!(pending.status, "cleanup-pending");
    assert_eq!(backend.stops, ["native-job-1"]);
    assert!(backend.expiry_waits.as_ref().unwrap().is_empty());

    let run = Run::new(Transport::Native, 4);
    backend.fail_on_start_call = Some(2);
    backend.expiry_waits = None;
    mcp::run_native(&run.state, &mut backend).unwrap();
    let mut saved = run.saved();
    saved["producer_version"] = json!("0.1.19");
    saved["discovery_algorithm"] = json!("bounded-discovery-v6");
    saved["session"]["binding_sha256"] = json!(binding_hash(&saved));
    run.save(&saved);
    let before = fs::read(&run.state).unwrap();
    let status = cleanup_status_cli(&run);
    assert_eq!(status["resumable_by_this_build"], false);
    assert_eq!(
        mcp::recover_native_cleanup(&run.state, &mut backend)
            .unwrap_err()
            .code,
        "MCP_STATE_PRODUCER"
    );
    assert_eq!(fs::read(&run.state).unwrap(), before);
}

#[test]
fn cli_resume_records_expiry_before_it_needs_credentials() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let run = Run::new(Transport::Native, 4);
    let mut backend = MockBackend {
        fail_on_start_call: Some(1),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    age_native_checkpoint(&run, Some(3));
    let output = cli_support::command_in(&run.directory)
        .args(["env", "discover", "--execute", "--state"])
        .arg(&run.state)
        .args(["--resume", "--credentials-file", "missing.json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let step: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(step["status"], "paused");
    assert_eq!(step["diagnostics"][0]["code"], "AUTH_FILE");
    assert_eq!(step["cost"]["searches"]["used"], 1);
    assert_eq!(
        run.saved()["session"]["attempts"][0]["outcome"],
        "start-expired"
    );
}

#[test]
fn cli_resume_of_last_lost_start_reports_exhaustion_without_credentials() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    let mut request = mcp::resumable_request(&Run::new(Transport::Native, 4).state).unwrap();
    request.sources.clear();
    request.census = true;
    request.scout_only = true;
    request.scout_repository = Some("search-all".into());
    request.max_queries = 1;
    let run = Run::with_request(Transport::Native, request);
    let mut backend = MockBackend {
        fail_on_start_call: Some(1),
        ..Default::default()
    };
    assert_eq!(
        mcp::run_native(&run.state, &mut backend).unwrap().status,
        "cleanup-pending"
    );
    age_native_checkpoint(&run, Some(3));
    let output = cli_support::command_in(&run.directory)
        .args(["env", "discover", "--execute", "--state"])
        .arg(&run.state)
        .arg("--resume")
        .output()
        .unwrap();
    let step = native_failure_report(&output);
    assert_eq!(step["cost"]["searches"]["used"], 1);
    let diagnostic = step["diagnostics"][0]["message"].as_str().unwrap();
    assert!(
        diagnostic.contains("attempt budget exhausted"),
        "{diagnostic}"
    );
    assert_eq!(
        run.saved()["session"]["attempts"][0]["outcome"],
        "start-expired"
    );
}

#[test]
fn inventory_imports_pack_census_and_quiet_proofs_after_expiry() {
    let _lock = cli_support::lock_signal(&SIGNAL);
    network::CANCELLED.store(false, Ordering::Relaxed);
    for (census, quiet) in [(true, false), (false, true)] {
        let request: DiscoverRequest = serde_json::from_value(json!({
            "schema_version": 1,
            "environment": {"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"},
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T01:00:00Z",
            "census": census,
            "sources": if census { json!([]) } else { json!([{"repo":"one"}]) },
            "depth": "sources-only",
            "max_queries": 4,
            "max_seconds": 120
        }))
        .unwrap();
        let run = Run::with_request(Transport::Native, request.clone());
        let row = if quiet {
            json!({"events": 0})
        } else {
            json!({"#repo":"one","#type":"sample","events":10})
        };
        let mut backend = MockBackend {
            use_wall_time: true,
            replies: Some((
                "native-job-2",
                vec![Ok(json!({
                    "done": true, "cancelled": false, "metaData": {}, "events": [row]
                }))]
                .into_iter(),
            )),
            ..expiry_backend()
        };
        assert_eq!(
            mcp::run_native(&run.state, &mut backend).unwrap().status,
            "paused"
        );
        mcp::resume(&run.state).unwrap();
        let done = mcp::run_native(&run.state, &mut backend).unwrap();
        assert_eq!(
            done.status,
            if quiet { "failed" } else { "complete" },
            "{done:?}"
        );
        assert_eq!(
            run.saved()["session"]["attempts"][0]["outcome"],
            "start-expired"
        );
        let inv_state = run.directory.join("inventory").join("state.json");
        let inv = |action: Value| {
            let input = run.directory.join("action.json");
            fs::write(
                &input,
                serde_json::to_vec(&json!({"schema_version": 1, "action": action})).unwrap(),
            )
            .unwrap();
            let output = cli_support::command_in(&run.directory)
                .args(["env", "inventory", "--json", "--state"])
                .arg(&inv_state)
                .arg("--request")
                .arg(input)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            serde_json::from_slice::<Value>(&output.stdout).unwrap()
        };
        if census {
            inv(json!({"kind":"init"}));
            inv(json!({"kind":"set-discovery-mode","mode":"full"}));
            let scout = inv(json!({"kind":"import-native-scout","proof_file":run.state}));
            assert_eq!(scout["status"]["scouting"], "done", "{scout}");
        }
        inv(json!({
            "kind":"confirm-target", "environment":request.environment,
            "scope":"selected-sources", "expected_sources":[{"repo":"one"}],
            "context":"Synthetic proof import"
        }));
        if quiet {
            let result = inv(json!({"kind":"import-quiet-run","proof_file":run.state}));
            assert_eq!(
                result["action"]["quiet_source_ids"],
                json!([discovery::source_id(&request.sources[0])]),
                "{result}"
            );
        } else {
            let result = inv(json!({
                "kind":"import-pack","mode":"update","pack_file":run.pack,"native_proof_file":run.state,
            }));
            assert!(
                result["status"]["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|source| source["native_measurement"].is_object()),
                "{result}"
            );
        }
    }
}
