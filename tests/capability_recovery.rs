#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    capability::{CapabilityRun, CaseId},
    contracts::{Cloud, Diagnostic, EnvironmentId},
    discovery,
    environment::{Pack, PackData},
    inventory::RawSnapshot,
    sha256_hex,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

const START: &str = "2026-01-01T00:00:00Z";
const CONTEXT: &str = "synthetic-auth";
const SESSION: &str = "synthetic-session";

const UNRESOLVED: &str = "An earlier attempt in this capability checkpoint is unresolved. Settle it with submit-capability and its terminal settlement before another dispatch.";
const OTHER_CONTEXT: &str = "The execution_context_id differs from the one this capability checkpoint was prepared with. Dispatch with that context; its cases cannot be prepared again under another context while this checkpoint can still dispatch them.";
const OTHER_SESSION: &str = "The session_id differs from the host session this capability checkpoint was prepared with. Dispatch with that session, or use prepare-capabilities with host evidence for the new session.";
const NOT_IN_RUN: &str = "This case is not in the capability checkpoint. Pause the checkpoint with pause-capabilities, then use prepare-capabilities for the cases it does not hold.";
const EARLIER_REVISION: &str = "The capability checkpoint holds an earlier revision of this case. Pause the checkpoint with pause-capabilities if it is active, then use prepare-capabilities to prepare the current revision.";
const COMPLETE: &str = "Every case this capability checkpoint holds at its current revision is verified, so it dispatches no further attempts. Use prepare-capabilities to check a case again; the checkpoint keeps its history.";
const NO_ATTEMPTS: &str = "The capability checkpoint has used all of its max_queries attempts. Use prepare-capabilities for a new run; the checkpoint keeps its history.";
const BELOW_LIFETIME: &str = "The capability checkpoint's remaining active time does not cover the host evidence's max_search_seconds for another dispatch; a paused checkpoint needs more than that, because it must resume first. Use prepare-capabilities for a new run; the checkpoint keeps its history.";
const PAUSED: &str = "The capability checkpoint is paused. Resume it with resume-capabilities and its execution_context_id before dispatching.";
const PAUSED_BEHIND_ACTIVE: &str = "The capability checkpoint is paused, and another checkpoint for its execution context and session is active. Pause that one with pause-capabilities, then resume this one with resume-capabilities and its execution_context_id before dispatching.";
const RESUME_RETAINED: &str =
    "Resume the retained capability checkpoint with its original remaining allowance.";
const RESUME_RETAINED_BEHIND_ACTIVE: &str = "Resume the retained capability checkpoint with its original remaining allowance. Another checkpoint for its execution context and session is active, so pause that one with pause-capabilities first.";
const PAUSE_FIRST: &str = "A retained capability checkpoint for this execution context and session can still dispatch. Pause it with pause-capabilities before preparing cases it does not hold.";
const RECONCILE_FIRST: &str = "A capability attempt is unresolved. Submit its terminal settlement with submit-capability before another inventory search; status marks its checkpoint termination_pending.";
const HELD_ELSEWHERE: &str = "A retained capability checkpoint for this host session can still dispatch a requested case, so preparing it again would renew its allowance. Use that checkpoint's run_id and execution_context_id from status, resuming it first if it is paused.";
const HELD_BEHIND_ACTIVE: &str = "A retained capability checkpoint for this host session can still dispatch a requested case, so preparing it again would renew its allowance. It is paused while another checkpoint for its execution context and session is active: pause that one with pause-capabilities, then resume the retained checkpoint with its run_id and execution_context_id from status.";
const OTHER_ACTIVE_PREPARE: &str = "Another capability checkpoint for this execution context and session is active. Pause it with pause-capabilities, then use prepare-capabilities for this case.";
const OTHER_ACTIVE_RESUME: &str = "Another capability checkpoint for this execution context and session is active. Pause it with pause-capabilities before resuming this one.";
const CANNOT_RESUME: &str = "This capability checkpoint cannot dispatch again: every case it holds at its current revision is verified, it holds no case at its current revision, its max_queries attempts are used, its remaining active time does not exceed the host evidence's max_search_seconds, or it has been resumed its limit of 4,095 times. Use prepare-capabilities for a new run; the checkpoint keeps its history.";
const WRONG_CONTEXT_RESUME: &str = "Resume requires safe termination, the same authorization context and remaining original allowance.";
const HISTORY_LIMIT: &str = "Capability reconciliation history reached its finite limit. Submit the attempt's terminal settlement with submit-capability.";
const AT_CAPACITY: &str = "This inventory already retains 100 capability checkpoints, its limit, and keeps their history. Use a separately initialized inventory (another --state path) for further capability checks.";

fn too_short(lifetime: u64) -> String {
    format!(
        "max_seconds must exceed the host evidence's max_search_seconds ({lifetime}): every dispatch needs that much active time left, and active time counts from preparation. Use at least {}; the time above {lifetime} is what remains for reaching each dispatch.",
        lifetime + 1
    )
}

fn environment() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "synthetic".into(),
    }
}

fn host(lifetime: u64, session: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"schema_version":1,"environment":environment(),
        "session_id":session,"verified_at":START,
        "mechanism":"provider-enforced-search-lifetime","max_search_seconds":lifetime,
        "capability_reference":"Synthetic provider search lifetime",
        "verification_evidence":"Synthetic host verification"}))
    .unwrap()
}

fn prepared(
    cases: Vec<CaseId>,
    lifetime: u64,
    max_queries: u32,
    max_seconds: u64,
) -> Result<CapabilityRun, Diagnostic> {
    CapabilityRun::prepare(
        environment(),
        CONTEXT.into(),
        SESSION.into(),
        cases,
        &host(lifetime, SESSION),
        max_queries,
        max_seconds,
        START,
        0,
    )
}

fn refusal<T: std::fmt::Debug>(result: Result<T, Diagnostic>) -> String {
    let error = result.unwrap_err();
    assert_eq!(error.code, "CAPABILITY_INPUT", "{error:?}");
    error.message
}

fn settle(run: &mut CapabilityRun, now: &str) {
    let attempt = run.attempts.last().unwrap();
    let report = serde_json::to_vec(&json!({"schema_version":1,"attempt_id":attempt.reservation.id,
        "environment":run.environment,"session_id":run.session_id,"arguments":attempt.reservation.arguments,
        "termination":"cancelled","recorded_at":now,"evidence":"Synthetic exact-attempt terminal report"}))
    .unwrap();
    let id = attempt.reservation.id.clone();
    run.submit(&id, CONTEXT, None, &report, now, now).unwrap();
}

fn verify(run: &mut CapabilityRun, now: &str) {
    let attempt = run.attempts.last().unwrap();
    let raw = serde_json::to_vec(&json!({"result":[{"out":3}]})).unwrap();
    let report = serde_json::to_vec(&json!({"schema_version":1,"attempt_id":attempt.reservation.id,
        "environment":run.environment,"session_id":run.session_id,"arguments":attempt.reservation.arguments,
        "termination":"completed","recorded_at":now,"search_started_at":null,"result_sha256":sha256_hex(&raw),
        "evidence":"Synthetic exact-attempt terminal report"}))
    .unwrap();
    let id = attempt.reservation.id.clone();
    run.submit(&id, CONTEXT, Some(&raw), &report, now, now)
        .unwrap();
}

#[test]
fn prepare_refuses_max_seconds_that_cannot_dispatch_one_case() {
    for max_seconds in [1, 59, 60] {
        assert_eq!(
            refusal(prepared(vec![CaseId::MathSqrt], 60, 2, max_seconds)),
            too_short(60)
        );
    }
    let mut smallest = prepared(vec![CaseId::MathSqrt], 60, 2, 61).unwrap();
    smallest
        .dispatch(CaseId::MathSqrt, CONTEXT, SESSION, "2026-01-01T00:00:01Z")
        .unwrap();
}

#[test]
fn dispatch_still_refuses_below_the_host_search_lifetime() {
    for pause in [false, true] {
        let mut run = prepared(vec![CaseId::MathSqrt], 60, 2, 61).unwrap();
        if pause {
            run.pause("2026-01-01T00:00:01.000000001Z").unwrap();
        }
        assert_eq!(
            refusal(run.dispatch(
                CaseId::MathSqrt,
                CONTEXT,
                SESSION,
                "2026-01-01T00:00:01.000000001Z"
            )),
            BELOW_LIFETIME
        );
    }
}

#[test]
fn dispatch_names_the_condition_that_stopped_it() {
    let mut run = prepared(vec![CaseId::ArrayUnion, CaseId::MathSqrt], 60, 2, 600).unwrap();
    let at = |second: u32| format!("2026-01-01T00:00:{second:02}Z");
    assert_eq!(
        refusal(run.dispatch(CaseId::ArrayUnion, "other-auth", SESSION, &at(1))),
        OTHER_CONTEXT
    );
    assert_eq!(
        refusal(run.dispatch(CaseId::ArrayUnion, CONTEXT, "other-session", &at(1))),
        OTHER_SESSION
    );
    assert_eq!(
        refusal(run.dispatch(CaseId::ArrayUnion, "other-auth", "other-session", &at(1))),
        OTHER_CONTEXT
    );
    assert_eq!(
        refusal(run.dispatch(CaseId::ArrayIntersection, CONTEXT, SESSION, &at(1))),
        NOT_IN_RUN
    );
    run.pause(&at(1)).unwrap();
    assert_eq!(
        refusal(run.dispatch(CaseId::ArrayUnion, CONTEXT, SESSION, &at(2))),
        PAUSED
    );
    run.resume(CONTEXT, &at(2)).unwrap();
    run.dispatch(CaseId::ArrayUnion, CONTEXT, SESSION, &at(2))
        .unwrap();
    assert_eq!(
        refusal(run.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, &at(3))),
        UNRESOLVED
    );
    assert_eq!(
        refusal(run.dispatch(CaseId::MathSqrt, "other-auth", "other-session", &at(3))),
        UNRESOLVED
    );
    settle(&mut run, &at(3));
    run.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, &at(4))
        .unwrap();
    settle(&mut run, &at(5));
    assert_eq!(
        refusal(run.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, &at(6))),
        NO_ATTEMPTS
    );
    run.pause(&at(6)).unwrap();
    assert_eq!(
        refusal(run.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, &at(7))),
        NO_ATTEMPTS
    );
    assert_eq!(refusal(run.resume(CONTEXT, &at(7))), CANNOT_RESUME);

    // A paused run points to resuming only while resuming could still lead to a dispatch.
    let mut short = prepared(vec![CaseId::MathSqrt], 60, 2, 61).unwrap();
    short.pause("2026-01-01T00:00:00.5Z").unwrap();
    assert_eq!(
        refusal(short.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, &at(9))),
        PAUSED
    );
    let mut spent = prepared(vec![CaseId::MathSqrt], 60, 2, 61).unwrap();
    spent.pause("2026-01-01T00:00:01.5Z").unwrap();
    assert_eq!(
        refusal(spent.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, &at(9))),
        BELOW_LIFETIME
    );
}

#[test]
fn a_paused_run_needs_more_than_one_search_lifetime_to_resume() {
    // Paused with exactly the host lifetime left: the dispatch after resuming would come later.
    for paused_at in ["2026-01-01T00:00:01Z", "2026-01-01T00:00:01.5Z"] {
        let mut run = prepared(vec![CaseId::MathSqrt], 60, 2, 61).unwrap();
        run.pause(paused_at).unwrap();
        assert_eq!(
            refusal(run.resume(CONTEXT, "2026-01-01T00:00:09Z")),
            CANNOT_RESUME
        );
        assert_eq!(
            refusal(run.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, "2026-01-01T00:00:09Z")),
            BELOW_LIFETIME
        );
    }
    let mut run = prepared(vec![CaseId::MathSqrt], 60, 2, 61).unwrap();
    run.pause("2026-01-01T00:00:00.999999999Z").unwrap();
    run.resume(CONTEXT, "2026-01-01T00:00:09Z").unwrap();
    run.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, "2026-01-01T00:00:09Z")
        .unwrap();
    // An active run still dispatches with exactly the host lifetime left.
    let mut active = prepared(vec![CaseId::MathSqrt], 60, 2, 61).unwrap();
    active
        .dispatch(CaseId::MathSqrt, CONTEXT, SESSION, "2026-01-01T00:00:01Z")
        .unwrap();
}

#[test]
fn a_fully_verified_run_dispatches_no_further_attempts() {
    let mut run = prepared(vec![CaseId::MathSqrt], 60, 3, 600).unwrap();
    run.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, "2026-01-01T00:00:01Z")
        .unwrap();
    verify(&mut run, "2026-01-01T00:00:02Z");
    assert_eq!(
        refusal(run.dispatch(CaseId::MathSqrt, CONTEXT, SESSION, "2026-01-01T00:00:03Z")),
        COMPLETE
    );
    run.pause("2026-01-01T00:00:03Z").unwrap();
    assert_eq!(
        refusal(run.resume(CONTEXT, "2026-01-01T00:00:04Z")),
        CANNOT_RESUME
    );
}

#[test]
fn prepare_names_the_retained_checkpoint_limit() {
    let error = CapabilityRun::prepare(
        environment(),
        CONTEXT.into(),
        SESSION.into(),
        vec![CaseId::MathSqrt],
        &host(60, SESSION),
        1,
        61,
        START,
        100,
    );
    assert_eq!(refusal(error), AT_CAPACITY);
}

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-capability-recovery-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn protected_file(directory: &Path, name: &str, raw: &[u8]) -> String {
    let path = directory.join(name);
    std::fs::write(&path, raw).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path.to_string_lossy().into_owned()
}

fn inventory_command(directory: &Path, action: Value) -> Command {
    let request = protected_file(
        directory,
        "request.json",
        &serde_json::to_vec(&json!({"schema_version":1,"action":action})).unwrap(),
    );
    let mut command = cli_support::command_in(directory);
    command
        .args(["env", "inventory", "--json", "--state"])
        .arg(directory.join("state.json"))
        .arg("--request")
        .arg(request);
    command
}

fn call(directory: &Path, action: Value) -> Value {
    let output = inventory_command(directory, action).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// Runs a refused action and returns its diagnostic; the saved inventory must be unchanged.
fn refused(directory: &Path, action: Value) -> Value {
    let state = directory.join("state.json");
    let before = std::fs::read(&state).unwrap();
    let output = inventory_command(directory, action).output().unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(std::fs::read(&state).unwrap(), before);
    serde_json::from_slice(&output.stderr).unwrap()
}

fn active_inventory() -> Temp {
    let directory = Temp::new();
    call(&directory.0, json!({"kind":"init"}));
    call(
        &directory.0,
        json!({"kind":"confirm-target","environment":environment(),"scope":"full-environment",
        "context":"Synthetic capability recovery","expected_sources":[]}),
    );
    let pack = Pack::new(environment(), START.into(), PackData::default()).unwrap();
    let pack_file = protected_file(
        &directory.0,
        "pack.json",
        &serde_json::to_vec(&pack).unwrap(),
    );
    call(
        &directory.0,
        json!({"kind":"import-pack","pack_file":pack_file}),
    );
    directory
}

fn preparation(
    directory: &Path,
    context: &str,
    session: &str,
    cases: &[&str],
    lifetime: u64,
    max_queries: u32,
    max_seconds: u64,
) -> Value {
    let host_file = protected_file(
        directory,
        &format!("host-{session}-{lifetime}.json"),
        &host(lifetime, session),
    );
    json!({"kind":"prepare-capabilities","execution_context_id":context,"session_id":session,
        "case_ids":cases,"host_evidence_file":host_file,"max_queries":max_queries,"max_seconds":max_seconds})
}

fn prepare(
    directory: &Path,
    cases: &[&str],
    lifetime: u64,
    max_queries: u32,
    max_seconds: u64,
) -> Value {
    preparation(
        directory,
        CONTEXT,
        SESSION,
        cases,
        lifetime,
        max_queries,
        max_seconds,
    )
}

fn dispatch(run_id: &Value, case: &str) -> Value {
    json!({"kind":"dispatch-capability","run_id":run_id,"case_id":case,
        "execution_context_id":CONTEXT,"session_id":SESSION})
}

fn pause(run_id: &Value) -> Value {
    json!({"kind":"pause-capabilities","run_id":run_id})
}

fn resume(run_id: &Value) -> Value {
    json!({"kind":"resume-capabilities","run_id":run_id,"execution_context_id":CONTEXT})
}

fn verified(directory: &Path, run_id: &Value, reserved: &Value) -> Value {
    let now = discovery::timestamp();
    let raw = serde_json::to_vec(&if reserved["action"]["case_id"] == "array-union" {
        json!({"result":[{"out[0]":1,"out[1]":2,"out[2]":3}]})
    } else {
        json!({"result":[{"out":3}]})
    })
    .unwrap();
    let result = protected_file(directory, "result.json", &raw);
    let settlement = protected_file(
        directory,
        "settlement.json",
        &serde_json::to_vec(&json!({"schema_version":1,"attempt_id":reserved["action"]["attempt_id"],
            "environment":environment(),"session_id":SESSION,"arguments":reserved["action"]["arguments"],
            "termination":"completed","recorded_at":now,"search_started_at":null,
            "result_sha256":sha256_hex(&raw),"evidence":"Synthetic exact-attempt terminal report"}))
        .unwrap(),
    );
    json!({"kind":"submit-capability","run_id":run_id,"attempt_id":reserved["action"]["attempt_id"],
        "execution_context_id":CONTEXT,"result_file":result,"settlement_file":settlement,"retrieved_at":now})
}

#[test]
fn a_result_in_utf16_does_not_settle_the_attempt() {
    let directory = active_inventory();
    let directory = &directory.0;
    let prepared = call(directory, prepare(directory, &["array-union"], 30, 2, 60));
    let run_id = run_id(&prepared);
    let reserved = call(directory, dispatch(&run_id, "array-union"));
    let submit = verified(directory, &run_id, &reserved);
    let result = PathBuf::from(submit["result_file"].as_str().unwrap());
    let settlement = PathBuf::from(submit["settlement_file"].as_str().unwrap());
    let (saved, settled) = (
        std::fs::read_to_string(&result).unwrap(),
        std::fs::read_to_string(&settlement).unwrap(),
    );
    // The settlement holds the digest of the file in UTF-16, as a caller would record it.
    let utf16: Vec<u8> = std::iter::once(0xfeff)
        .chain(saved.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    std::fs::write(&result, &utf16).unwrap();
    std::fs::write(
        &settlement,
        settled.replace(&sha256_hex(saved.as_bytes()), &sha256_hex(&utf16)),
    )
    .unwrap();
    assert_eq!(refused(directory, submit.clone())["code"], "LOCAL_ENCODING");

    // Saved again as UTF-8, with the digest of that file, the same attempt counts.
    std::fs::write(&result, &saved).unwrap();
    std::fs::write(&settlement, &settled).unwrap();
    let accepted = call(directory, submit);
    assert_eq!(
        accepted["action"]["capability"]["cases"][0]["last_outcome"],
        "verified"
    );
}

/// Rewrites one retained case to an earlier revision, as a run prepared by an older release holds it.
fn hold_earlier_revision(directory: &Path, index: usize, case: CaseId) -> Value {
    let path = directory.join("state.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut run: CapabilityRun =
        serde_json::from_value(state["capability_runs"][index].clone()).unwrap();
    let position = run.case_ids.iter().position(|id| *id == case).unwrap();
    run.case_revisions[position] = "f".repeat(64);
    run.id = format!(
        "capability:{}",
        sha256_hex(
            &serde_json::to_vec(&(
                &run.environment,
                &run.execution_context_id,
                &run.session_id,
                &run.case_ids,
                &run.case_revisions,
                run.max_queries,
                run.max_seconds,
                &run.prepared_at,
                &run.host_evidence.sha256,
                index,
            ))
            .unwrap()
        )
    );
    for (position, attempt) in run.attempts.iter_mut().enumerate() {
        if attempt.case_id == case {
            attempt.case_revision = "f".repeat(64);
        }
        let reservation = &attempt.reservation;
        let reservation_id = format!(
            "refresh:{}",
            sha256_hex(
                &serde_json::to_vec(&(
                    &reservation.environment,
                    &reservation.session_id,
                    &reservation.arguments,
                    &reservation.host_evidence.sha256,
                    &reservation.prepared_at,
                    position,
                ))
                .unwrap()
            )
        );
        let id = format!(
            "capability-attempt:{}",
            sha256_hex(
                &serde_json::to_vec(&(
                    &run.id,
                    attempt.case_id,
                    &attempt.case_revision,
                    &attempt.resources,
                    reservation_id,
                ))
                .unwrap()
            )
        );
        let reservation = &mut attempt.reservation;
        for snapshot in reservation
            .settlement_history
            .iter_mut()
            .chain(reservation.settlement.iter_mut())
        {
            let mut report: Value = serde_json::from_slice(&snapshot.bytes().unwrap()).unwrap();
            report["attempt_id"] = json!(id);
            *snapshot = RawSnapshot::new(
                &serde_json::to_vec(&report).unwrap(),
                &snapshot.retrieved_at,
            )
            .unwrap();
        }
        reservation.id = id;
    }
    state["capability_runs"][index] = serde_json::to_value(&run).unwrap();
    protected_file(
        directory,
        "state.json",
        &serde_json::to_vec_pretty(&state).unwrap(),
    );
    json!(run.id)
}

fn cancel(directory: &Path, run_id: &Value, reserved: &Value) -> Value {
    let now = discovery::timestamp();
    let settlement = protected_file(
        directory,
        "settlement.json",
        &serde_json::to_vec(&json!({"schema_version":1,"attempt_id":reserved["action"]["attempt_id"],
            "environment":environment(),"session_id":SESSION,"arguments":reserved["action"]["arguments"],
            "termination":"cancelled","recorded_at":now,"evidence":"Synthetic exact-attempt terminal report"}))
        .unwrap(),
    );
    json!({"kind":"submit-capability","run_id":run_id,"attempt_id":reserved["action"]["attempt_id"],
        "execution_context_id":CONTEXT,"settlement_file":settlement,"retrieved_at":now})
}

fn run_id(prepared: &Value) -> Value {
    prepared["action"]["capability"]["run_id"].clone()
}

fn runs(directory: &Path) -> Vec<Value> {
    let state: Value =
        serde_json::from_slice(&std::fs::read(directory.join("state.json")).unwrap()).unwrap();
    state["capability_runs"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn assert_reserved(directory: &Path, run_id: &Value, case: &str) {
    let reserved = call(directory, dispatch(run_id, case));
    assert_eq!(reserved["action"]["phase"], "dispatched");
    assert_eq!(reserved["status"]["capability_blocked"], true);
}

#[test]
fn prepare_refuses_before_retaining_a_run_that_cannot_dispatch() {
    let directory = active_inventory();
    let directory = &directory.0;
    for max_seconds in [299, 300] {
        let error = refused(
            directory,
            prepare(directory, &["math-sqrt"], 300, 4, max_seconds),
        );
        assert_eq!(error["code"], "CAPABILITY_INPUT");
        assert_eq!(error["message"], too_short(300));
    }
    assert!(runs(directory).is_empty());
    let accepted = call(directory, prepare(directory, &["math-sqrt"], 300, 4, 301));
    assert_eq!(accepted["action"]["capability"]["max_seconds"], 301);
}

#[test]
fn a_run_that_cannot_dispatch_again_does_not_block_preparing() {
    for paused in [false, true] {
        let directory = active_inventory();
        let directory = &directory.0;
        let first = run_id(&call(
            directory,
            prepare(directory, &["math-sqrt"], 5, 4, 6),
        ));
        thread::sleep(Duration::from_millis(1500));
        if paused {
            call(directory, pause(&first));
        }
        let retained = runs(directory)[0].clone();
        let second = call(directory, prepare(directory, &["math-sqrt"], 5, 4, 600));
        let after = runs(directory);
        assert_eq!(after.len(), 2);
        assert_eq!(after[0], retained, "the retained run keeps its history");
        let granted = &second["action"]["capability"];
        assert_eq!(granted["max_seconds"], 600);
        assert_eq!(granted["max_queries"], 4);
        assert_eq!(granted["attempts"], 0);
        assert_eq!(
            refused(directory, dispatch(&first, "math-sqrt"))["message"],
            HELD_ELSEWHERE,
            "the replacement already holds the case"
        );
        assert_reserved(directory, &run_id(&second), "math-sqrt");
    }
}

#[test]
fn preparing_still_waits_for_an_unresolved_attempt() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 5, 4, 10),
    ));
    call(directory, dispatch(&first, "math-sqrt"));
    // Past the point where this run could dispatch again, its unresolved attempt still blocks.
    thread::sleep(Duration::from_millis(5500));
    for cases in [&["math-sqrt"][..], &["array-union"][..]] {
        let error = refused(directory, prepare(directory, cases, 5, 4, 600));
        assert_eq!(error["code"], "INVENTORY_INPUT");
        assert_eq!(error["message"], RECONCILE_FIRST);
    }
}

#[test]
fn dispatch_still_waits_for_an_unresolved_attempt() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["array-union", "math-sqrt"], 1, 4, 600),
    ));
    call(directory, dispatch(&first, "array-union"));
    let error = refused(directory, dispatch(&first, "math-sqrt"));
    assert_eq!(error["code"], "INVENTORY_INPUT");
    assert_eq!(error["message"], RECONCILE_FIRST);
}

#[test]
fn a_paused_run_does_not_block_cases_it_does_not_hold() {
    for settled_first in [false, true] {
        let directory = active_inventory();
        let directory = &directory.0;
        let first = run_id(&call(
            directory,
            prepare(directory, &["array-union"], 30, 4, 300),
        ));
        if settled_first {
            let reserved = call(directory, dispatch(&first, "array-union"));
            call(directory, cancel(directory, &first, &reserved));
        }
        call(directory, pause(&first));
        let retained = runs(directory)[0].clone();
        let second = call(directory, prepare(directory, &["math-sqrt"], 30, 4, 300));
        assert_eq!(runs(directory)[0], retained);
        assert_eq!(
            refused(directory, dispatch(&first, "math-sqrt"))["message"],
            HELD_ELSEWHERE,
            "the new run already holds the case"
        );
        for cases in [&["array-union"][..], &["array-union", "math-sqrt"][..]] {
            assert_eq!(
                refused(directory, prepare(directory, cases, 30, 4, 300))["message"],
                RESUME_RETAINED_BEHIND_ACTIVE,
                "the same cases reuse the retained allowance once the new run is paused"
            );
        }
        assert_reserved(directory, &run_id(&second), "math-sqrt");
    }
}

#[test]
fn an_active_run_is_paused_before_other_cases_are_prepared() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 30, 4, 300),
    ));
    assert_eq!(
        refused(directory, prepare(directory, &["math-sqrt"], 30, 4, 300))["message"],
        PAUSE_FIRST
    );
    for cases in [&["array-union"][..], &["math-sqrt", "array-union"][..]] {
        assert_eq!(
            refused(directory, prepare(directory, cases, 30, 4, 300))["message"],
            RESUME_RETAINED
        );
    }
    call(directory, pause(&first));
    let second = call(directory, prepare(directory, &["math-sqrt"], 30, 4, 300));
    assert_reserved(directory, &run_id(&second), "math-sqrt");
}

#[test]
fn dispatch_refusals_lead_to_a_next_action_that_works() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 1, 1, 600),
    ));

    let mut other_context = dispatch(&first, "array-union");
    other_context["execution_context_id"] = json!("other-auth");
    assert_eq!(refused(directory, other_context)["message"], OTHER_CONTEXT);
    assert_eq!(
        refused(
            directory,
            preparation(
                directory,
                "other-auth",
                SESSION,
                &["array-union"],
                1,
                1,
                600
            )
        )["message"],
        HELD_ELSEWHERE
    );
    call(
        directory,
        preparation(
            directory,
            "other-auth",
            SESSION,
            &["array-intersection"],
            1,
            1,
            600,
        ),
    );

    let mut other_session = dispatch(&first, "array-union");
    other_session["session_id"] = json!("other-session");
    assert_eq!(refused(directory, other_session)["message"], OTHER_SESSION);
    call(
        directory,
        preparation(
            directory,
            CONTEXT,
            "other-session",
            &["array-union"],
            1,
            1,
            600,
        ),
    );

    call(directory, pause(&first));
    assert_eq!(
        refused(directory, dispatch(&first, "array-union"))["message"],
        PAUSED
    );
    call(directory, resume(&first));
    let reserved = call(directory, dispatch(&first, "array-union"));
    call(directory, cancel(directory, &first, &reserved));

    assert_eq!(
        refused(directory, dispatch(&first, "array-union"))["message"],
        NO_ATTEMPTS
    );
    let next = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 1, 2, 600),
    ));

    assert_eq!(
        refused(directory, dispatch(&next, "math-sqrt"))["message"],
        NOT_IN_RUN
    );
    call(directory, pause(&next));
    let other = call(directory, prepare(directory, &["math-sqrt"], 1, 2, 600));
    assert_reserved(directory, &run_id(&other), "math-sqrt");
}

#[test]
fn a_paused_run_blocks_every_request_that_includes_a_case_it_holds() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["array-union", "math-sqrt"], 30, 4, 300),
    ));
    call(directory, pause(&first));
    for cases in [
        &["array-union"][..],
        &["math-sqrt"][..],
        &["math-sqrt", "array-union"][..],
        &["array-intersection", "math-sqrt"][..],
        &["array-union", "array-intersection"][..],
    ] {
        assert_eq!(
            refused(directory, prepare(directory, cases, 30, 4, 300))["message"],
            RESUME_RETAINED,
            "{cases:?}"
        );
    }
    let other = call(
        directory,
        prepare(directory, &["array-intersection"], 30, 4, 300),
    );
    assert_reserved(directory, &run_id(&other), "array-intersection");
}

#[test]
fn another_execution_context_does_not_renew_a_held_allowance() {
    for paused in [false, true] {
        let directory = active_inventory();
        let directory = &directory.0;
        let first = run_id(&call(
            directory,
            prepare(directory, &["array-union", "math-sqrt"], 30, 2, 300),
        ));
        let reserved = call(directory, dispatch(&first, "array-union"));
        call(directory, cancel(directory, &first, &reserved));
        if paused {
            call(directory, pause(&first));
        }
        for cases in [
            &["array-union"][..],
            &["math-sqrt", "array-intersection"][..],
        ] {
            assert_eq!(
                refused(
                    directory,
                    preparation(directory, "other-auth", SESSION, cases, 30, 2, 300)
                )["message"],
                HELD_ELSEWHERE,
                "{cases:?}"
            );
        }
        // Cases no usable run holds, and another host session, still prepare.
        call(
            directory,
            preparation(
                directory,
                "other-auth",
                SESSION,
                &["array-intersection"],
                30,
                2,
                300,
            ),
        );
        call(
            directory,
            preparation(
                directory,
                "other-auth",
                "other-session",
                &["array-union"],
                30,
                2,
                300,
            ),
        );
    }
}

#[test]
fn a_fully_verified_run_is_replaced_not_reused() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 3, 300),
    ));
    let reserved = call(directory, dispatch(&first, "math-sqrt"));
    let settled = call(directory, verified(directory, &first, &reserved));
    assert_eq!(
        settled["action"]["capability"]["cases"][0]["last_outcome"],
        "verified"
    );
    assert_eq!(
        refused(directory, dispatch(&first, "math-sqrt"))["message"],
        COMPLETE
    );
    call(directory, pause(&first));
    let second = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 3, 300),
    ));
    assert_eq!(
        refused(directory, dispatch(&first, "math-sqrt"))["message"],
        HELD_ELSEWHERE,
        "the replacement already holds the case"
    );
    assert_eq!(
        refused(directory, resume(&first))["message"],
        CANNOT_RESUME,
        "pausing the active replacement would not help"
    );
    call(directory, pause(&second));
    assert_eq!(refused(directory, resume(&first))["message"], CANNOT_RESUME);
    call(directory, resume(&second));
    assert_reserved(directory, &second, "math-sqrt");
}

#[test]
fn a_revised_case_does_not_release_its_unchanged_siblings() {
    let directory = active_inventory();
    let directory = &directory.0;
    call(
        directory,
        prepare(directory, &["array-union", "math-sqrt"], 30, 4, 300),
    );
    let first = hold_earlier_revision(directory, 0, CaseId::MathSqrt);
    assert_eq!(
        refused(directory, dispatch(&first, "math-sqrt"))["message"],
        EARLIER_REVISION
    );
    for cases in [&["array-union"][..], &["math-sqrt", "array-union"][..]] {
        assert_eq!(
            refused(directory, prepare(directory, cases, 30, 4, 300))["message"],
            RESUME_RETAINED,
            "{cases:?}"
        );
    }
    assert_eq!(
        refused(directory, prepare(directory, &["math-sqrt"], 30, 4, 300))["message"],
        PAUSE_FIRST
    );
    call(directory, pause(&first));
    let revised = call(directory, prepare(directory, &["math-sqrt"], 30, 4, 300));
    assert_reserved(directory, &run_id(&revised), "math-sqrt");
}

#[test]
fn an_earlier_revision_leads_to_preparing_the_current_one() {
    let directory = active_inventory();
    let directory = &directory.0;
    call(directory, prepare(directory, &["array-union"], 30, 4, 300));
    let first = hold_earlier_revision(directory, 0, CaseId::ArrayUnion);
    assert_eq!(
        refused(directory, dispatch(&first, "array-union"))["message"],
        EARLIER_REVISION
    );
    let current = call(directory, prepare(directory, &["array-union"], 30, 4, 300));
    assert_reserved(directory, &run_id(&current), "array-union");
}

#[test]
fn several_retained_runs_lead_to_the_one_that_holds_the_case() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 30, 4, 300),
    ));
    call(directory, pause(&first));
    let second = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 4, 300),
    ));
    call(directory, pause(&second));
    call(directory, resume(&first));
    // The paused run holds the case; it resumes once the active one is paused.
    for cases in [&["math-sqrt"][..], &["math-sqrt", "array-intersection"][..]] {
        assert_eq!(
            refused(directory, prepare(directory, cases, 30, 4, 300))["message"],
            RESUME_RETAINED_BEHIND_ACTIVE,
            "{cases:?}"
        );
    }
    assert_eq!(
        refused(
            directory,
            preparation(directory, "other-auth", SESSION, &["math-sqrt"], 30, 4, 300)
        )["message"],
        HELD_BEHIND_ACTIVE
    );
    assert_eq!(
        refused(directory, dispatch(&first, "math-sqrt"))["message"],
        HELD_BEHIND_ACTIVE
    );
    assert_eq!(
        refused(directory, dispatch(&second, "math-sqrt"))["message"],
        PAUSED_BEHIND_ACTIVE
    );
    assert_eq!(
        refused(directory, resume(&second))["message"],
        OTHER_ACTIVE_RESUME
    );
    let mut wrong_context = resume(&second);
    wrong_context["execution_context_id"] = json!("wrong-auth");
    assert_eq!(
        refused(directory, wrong_context)["message"],
        WRONG_CONTEXT_RESUME,
        "a wrong context is named before the active sibling"
    );
    call(directory, pause(&first));
    call(directory, resume(&second));
    assert_reserved(directory, &second, "math-sqrt");
}

#[test]
fn a_spent_run_points_past_an_active_sibling() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 30, 1, 300),
    ));
    let reserved = call(directory, dispatch(&first, "array-union"));
    call(directory, cancel(directory, &first, &reserved));
    let second = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 4, 300),
    ));
    assert_eq!(
        refused(directory, dispatch(&first, "array-union"))["message"],
        OTHER_ACTIVE_PREPARE
    );
    call(directory, pause(&second));
    let third = call(directory, prepare(directory, &["array-union"], 30, 4, 300));
    assert_reserved(directory, &run_id(&third), "array-union");
}

#[test]
fn an_unresolved_attempt_names_submit_capability() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["array-union", "math-sqrt"], 30, 4, 300),
    ));
    let reserved = call(directory, dispatch(&first, "array-union"));
    let mut other_context = dispatch(&first, "math-sqrt");
    other_context["execution_context_id"] = json!("other-auth");
    for action in [
        dispatch(&first, "math-sqrt"),
        other_context,
        prepare(directory, &["array-intersection"], 30, 4, 300),
        resume(&first),
    ] {
        let error = refused(directory, action);
        assert_eq!(error["code"], "INVENTORY_INPUT");
        assert_eq!(error["message"], RECONCILE_FIRST);
    }
    call(directory, cancel(directory, &first, &reserved));
    assert_reserved(directory, &first, "math-sqrt");
}

#[test]
fn the_retained_checkpoint_limit_names_a_separate_inventory() {
    let directory = active_inventory();
    let directory = &directory.0;
    for session in 0..100 {
        call(
            directory,
            preparation(
                directory,
                CONTEXT,
                &format!("session-{session}"),
                &["math-sqrt"],
                30,
                1,
                300,
            ),
        );
    }
    let error = refused(
        directory,
        preparation(
            directory,
            CONTEXT,
            "session-100",
            &["math-sqrt"],
            30,
            1,
            300,
        ),
    );
    assert_eq!(error["code"], "CAPABILITY_INPUT");
    assert_eq!(error["message"], AT_CAPACITY);
}

#[test]
fn a_completed_run_stays_complete_when_one_case_is_revised() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["array-union", "math-sqrt"], 30, 3, 300),
    ));
    for case in ["array-union", "math-sqrt"] {
        let reserved = call(directory, dispatch(&first, case));
        call(directory, verified(directory, &first, &reserved));
    }
    let first = hold_earlier_revision(directory, 0, CaseId::MathSqrt);
    let retained: CapabilityRun = serde_json::from_value(runs(directory)[0].clone()).unwrap();
    assert!(retained.complete());
    assert!(
        !retained
            .can_dispatch_again(&discovery::timestamp())
            .unwrap()
    );
    assert_eq!(
        refused(directory, dispatch(&first, "array-union"))["message"],
        COMPLETE
    );
    assert_eq!(
        refused(directory, dispatch(&first, "math-sqrt"))["message"],
        EARLIER_REVISION
    );
    assert_eq!(refused(directory, resume(&first))["message"], CANNOT_RESUME);
    let retained = runs(directory)[0].clone();
    let revised = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 3, 300),
    ));
    call(directory, pause(&revised));
    let again = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 30, 3, 300),
    ));
    assert_eq!(
        runs(directory)[0],
        retained,
        "the completed run keeps its history"
    );
    assert_reserved(directory, &again, "array-union");
}

#[test]
fn a_terminal_settlement_is_recorded_after_many_unresolved_reports() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 2, 300),
    ));
    let reserved = call(directory, dispatch(&first, "math-sqrt"));
    let unresolved = |report: usize| {
        let now = discovery::timestamp();
        let settlement = protected_file(
            directory,
            "settlement.json",
            &serde_json::to_vec(&json!({"schema_version":1,"attempt_id":reserved["action"]["attempt_id"],
                "environment":environment(),"session_id":SESSION,"arguments":reserved["action"]["arguments"],
                "termination":"unresolved","recorded_at":now,
                "evidence":format!("Synthetic unresolved report {report}")}))
            .unwrap(),
        );
        json!({"kind":"submit-capability","run_id":first,"attempt_id":reserved["action"]["attempt_id"],
            "execution_context_id":CONTEXT,"settlement_file":settlement,"retrieved_at":now})
    };
    for report in 0..21 {
        call(directory, unresolved(report));
    }
    let error = refused(directory, unresolved(21));
    assert_eq!(error["code"], "CAPABILITY_INPUT");
    assert_eq!(error["message"], HISTORY_LIMIT);
    let settled = call(directory, cancel(directory, &first, &reserved));
    assert_eq!(settled["status"]["capability_blocked"], false);
    let history = &runs(directory)[0]["attempts"][0]["reservation"]["settlement_history"];
    assert_eq!(history.as_array().unwrap().len(), 20);
    assert_reserved(directory, &first, "math-sqrt");
}

#[test]
fn a_run_at_its_resume_limit_does_not_block_preparing() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 4, 300),
    ));
    call(directory, pause(&first));
    let path = directory.join("state.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let prepared_at = state["capability_runs"][0]["prepared_at"].clone();
    state["capability_runs"][0]["periods"] =
        json!(vec![json!({"start":prepared_at,"end":prepared_at}); 4096]);
    protected_file(
        directory,
        "state.json",
        &serde_json::to_vec_pretty(&state).unwrap(),
    );
    let retained: CapabilityRun = serde_json::from_value(runs(directory)[0].clone()).unwrap();
    retained.validate(0).unwrap();
    assert!(
        !retained
            .can_dispatch_again(&discovery::timestamp())
            .unwrap()
    );
    assert_eq!(refused(directory, resume(&first))["message"], CANNOT_RESUME);
    let second = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 4, 300),
    ));
    assert_reserved(directory, &second, "math-sqrt");
}

#[test]
fn an_earlier_revision_points_to_the_current_holder() {
    let directory = active_inventory();
    let directory = &directory.0;
    call(directory, prepare(directory, &["array-union"], 30, 4, 300));
    let first = hold_earlier_revision(directory, 0, CaseId::ArrayUnion);
    let second = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 30, 4, 300),
    ));
    assert_eq!(
        refused(directory, dispatch(&first, "array-union"))["message"],
        HELD_ELSEWHERE
    );
    assert_reserved(directory, &second, "array-union");
}

#[test]
fn a_sibling_holding_an_earlier_revision_is_not_the_holder() {
    let directory = active_inventory();
    let directory = &directory.0;
    call(
        directory,
        prepare(directory, &["array-union", "math-sqrt"], 30, 4, 300),
    );
    let first = hold_earlier_revision(directory, 0, CaseId::ArrayUnion);
    call(directory, pause(&first));
    let second = run_id(&call(
        directory,
        prepare(directory, &["array-intersection"], 30, 4, 300),
    ));
    assert_eq!(
        refused(directory, dispatch(&second, "array-union"))["message"],
        NOT_IN_RUN
    );
    call(directory, pause(&second));
    let third = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 30, 4, 300),
    ));
    assert_reserved(directory, &third, "array-union");
}

#[test]
fn a_revised_case_can_be_prepared_under_another_context() {
    let directory = active_inventory();
    let directory = &directory.0;
    call(
        directory,
        prepare(directory, &["array-union", "math-sqrt"], 30, 4, 300),
    );
    hold_earlier_revision(directory, 0, CaseId::MathSqrt);
    let revised = call(
        directory,
        preparation(directory, "other-auth", SESSION, &["math-sqrt"], 30, 4, 300),
    );
    let mut reserve = dispatch(&run_id(&revised), "math-sqrt");
    reserve["execution_context_id"] = json!("other-auth");
    assert_eq!(call(directory, reserve)["action"]["phase"], "dispatched");
}

#[test]
fn another_context_holder_is_named_before_pausing_an_active_run() {
    let directory = active_inventory();
    let directory = &directory.0;
    call(
        directory,
        preparation(
            directory,
            "other-auth",
            SESSION,
            &["array-union"],
            30,
            4,
            300,
        ),
    );
    let first = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 4, 300),
    ));
    assert_eq!(
        refused(directory, prepare(directory, &["array-union"], 30, 4, 300))["message"],
        HELD_ELSEWHERE
    );
    assert_eq!(
        refused(directory, dispatch(&first, "array-union"))["message"],
        HELD_ELSEWHERE
    );
}

#[test]
fn a_run_holding_only_earlier_revisions_cannot_resume() {
    let directory = active_inventory();
    let directory = &directory.0;
    let first = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 30, 4, 300),
    ));
    call(directory, pause(&first));
    let first = hold_earlier_revision(directory, 0, CaseId::ArrayUnion);
    assert_eq!(refused(directory, resume(&first))["message"], CANNOT_RESUME);
}

#[test]
fn only_an_active_run_that_can_dispatch_holds_back_a_paused_one() {
    let directory = active_inventory();
    let directory = &directory.0;
    let paused = run_id(&call(
        directory,
        prepare(directory, &["math-sqrt"], 30, 4, 300),
    ));
    call(directory, pause(&paused));
    let spent = run_id(&call(
        directory,
        prepare(directory, &["array-union"], 30, 1, 300),
    ));
    let reserved = call(directory, dispatch(&spent, "array-union"));
    call(directory, cancel(directory, &spent, &reserved));
    call(
        directory,
        preparation(
            directory,
            "other-auth",
            SESSION,
            &["array-intersection"],
            30,
            4,
            300,
        ),
    );
    call(
        directory,
        preparation(
            directory,
            CONTEXT,
            "other-session",
            &["array-reduce-row"],
            30,
            4,
            300,
        ),
    );
    assert_eq!(
        refused(directory, prepare(directory, &["math-sqrt"], 30, 4, 300))["message"],
        RESUME_RETAINED
    );
    assert_eq!(
        refused(directory, dispatch(&paused, "math-sqrt"))["message"],
        PAUSED
    );
    call(directory, resume(&paused));
    assert_reserved(directory, &paused, "math-sqrt");
}
