//! A next step that the tool prints must lead out of the situation it is printed for. Each test
//! here meets a dead end, follows the printed step and goes on until the work is done.
#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/relay_clock.rs"]
mod relay_clock;

use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::Output,
    sync::atomic::{AtomicU64, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-run-next-steps-{}-{}",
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
    fn state(&self) -> PathBuf {
        self.0.join("workflow").join("state.json")
    }
    fn send(&self, action: &Value, brief: bool) -> Output {
        let request = self.0.join("request.json");
        fs::write(
            &request,
            json!({"schema_version":1,"action":action}).to_string(),
        )
        .unwrap();
        let mut command = cli_support::command_in(&self.0);
        command
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.state())
            .arg("--request")
            .arg(request);
        if brief {
            command.arg("--brief");
        }
        command.output().unwrap()
    }
    fn reply(&self, action: Value, brief: bool) -> Value {
        let output = self.send(&action, brief);
        assert!(
            output.status.success(),
            "{action}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn call(&self, action: Value) -> Value {
        self.reply(action, false)
    }
    fn brief(&self, action: Value) -> Value {
        self.reply(action, true)
    }
    fn file(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, value.to_string()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }
    fn quick(&self, depth: &str, types: &[&str]) {
        self.call(json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":depth}));
        self.confirm(types);
    }
    fn confirm(&self, types: &[&str]) {
        let sources: Vec<_> = types.iter().map(|name| json!({"type":name})).collect();
        self.call(json!({"kind":"confirm-target","environment":environment(),
            "scope":"selected-sources","context":"Synthetic target","expected_sources":sources}));
    }
    fn poll(&self) -> Value {
        self.call(json!({"kind":"next-probe"}))["action"].clone()
    }
    /// Hands `result` back for the outstanding probe.
    fn answer(&self, reply: &Value, result: &Value) -> Value {
        static TRACE: AtomicU64 = AtomicU64::new(0);
        let mut result = result.clone();
        result["trace_id"] = json!(format!(
            "00000000-0000-0000-0000-{:012}",
            TRACE.fetch_add(1, Ordering::Relaxed)
        ));
        let file = self.file("answer.json", &result);
        self.call(json!({"kind":"next-probe","run_index":reply["run_index"],
            "answer":{"probe_id":reply["outstanding_probe_id"],"result_file":file}}))["action"]
            .clone()
    }
    /// Answers every search with events until the run asks for no more.
    fn finish(&self, mut reply: Value) -> Value {
        for _ in 0..40 {
            if reply["state"] != "probe" {
                return reply;
            }
            let query = reply["probe"]["arguments"]["query_string"]
                .as_str()
                .unwrap();
            let answered = self.answer(&reply, &json!({"result":rows(query)}));
            assert_ne!(answered["state"], "paused", "{query}: {answered}");
            reply = answered;
        }
        panic!("the run did not end: {reply}");
    }
    /// The message of a refused action.
    fn refused(&self, action: Value, brief: bool) -> String {
        let output = self.send(&action, brief);
        assert_eq!(output.status.code(), Some(2), "{action}: {output:?}");
        let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
        diagnostic["message"].as_str().unwrap().to_owned()
    }
    fn status(&self) -> Value {
        self.status_with(&["--json"])
    }
    fn status_with(&self, form: &[&str]) -> Value {
        let output = cli_support::command_in(&self.0)
            .arg("status")
            .args(form)
            .arg("--state")
            .arg(self.state())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn environment() -> Value {
    json!({"cloud":"us1","tenant":"0".repeat(32),"view":"synthetic-view"})
}
/// Ten events with one field, `user`, and no tags.
fn rows(query: &str) -> Value {
    if query.contains("#event.dataset], function=[count(as=events)") {
        json!([{"total":10}])
    } else if query.contains("| fieldset()") {
        json!([{"field":"user"}])
    } else if query.contains("stats([count(as=total)") {
        let mut row = json!({"total":10});
        let count = if query.contains("count(field=\"#") {
            0
        } else {
            10
        };
        for index in 0..query.matches(", as=c").count() {
            row[format!("c{index}")] = json!(count);
        }
        json!([row])
    } else if query.contains("stats([count(as=events), collect([#repo.cid]") {
        json!([{"events":10}])
    } else if query.contains("groupBy([\"user\"]") {
        json!([{"user":"synthetic","events":10}])
    } else {
        json!([{"user":"synthetic"}])
    }
}
/// The same rows for a source with so many events that its fields come from the last 15 minutes.
fn busy_rows(query: &str) -> Value {
    if query.contains("#event.dataset], function=[count(as=events)") {
        json!([{"total":60_000}])
    } else {
        rows(query)
    }
}
fn prepare(end: &str, max_queries: u32) -> Value {
    json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z","end":end,
        "max_queries":max_queries,"max_seconds":120})
}
const DAY: &str = "2026-01-02T00:00:00Z";
const HOUR: &str = "2026-01-01T01:00:00Z";
fn next(reply: &Value) -> &str {
    reply["next_action"]
        .as_str()
        .unwrap_or_else(|| panic!("no next step in {reply}"))
}
fn hosted(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/mcp/hosted-{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
/// Checks that `text` names an action together with every field that the action requires.
fn assert_names(text: &str, action: &str, fields: &[&str]) {
    for word in std::iter::once(&action).chain(fields) {
        assert!(text.contains(word), "{word} is missing in: {text}");
    }
}
const WINDOW: [&str; 4] = ["start", "end", "max_queries", "max_seconds"];

/// Every way to ask about the run gives the same step, also a brief one.
fn assert_same_step_everywhere(dir: &Temp, step: &str) {
    let poll = json!({"kind":"next-probe","run_index":0});
    let look = json!({"kind":"discovery-step","run_index":0,"answers":[]});
    for action in [poll, look] {
        assert_eq!(next(&dir.call(action.clone())["action"]), step, "{action}");
        assert_eq!(next(&dir.brief(action.clone())["action"]), step, "{action}");
    }
}

#[test]
fn a_timed_out_search_leads_to_a_shorter_window() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    dir.call(prepare(DAY, 10));
    let first = dir.poll();
    let stopped = dir.answer(&first, &hosted("timeout"));
    assert_eq!(stopped["state"], "paused", "{stopped}");
    let step = next(&stopped);
    assert_names(step, "prepare-discovery", &WINDOW);
    assert_names(step, "resume-discovery", &["run_index=0"]);
    assert!(step.contains("shorter window"), "{step}");
    assert_same_step_everywhere(&dir, step);

    // The offered repeat asks for the same search, and a second timeout ends that way out.
    dir.call(json!({"kind":"resume-discovery","run_index":0}));
    let again = dir.poll();
    assert_eq!(again["probe"], first["probe"]);
    let stopped = dir.answer(&again, &hosted("timeout"));
    let step = next(&stopped);
    assert_names(step, "prepare-discovery", &WINDOW);
    assert!(!step.contains("resume-discovery"), "{step}");
    assert_same_step_everywhere(&dir, step);

    dir.call(prepare(HOUR, 10));
    let done = dir.finish(dir.poll());
    assert_eq!(done["state"], "complete", "{done}");
    assert_eq!(done["run_index"], 1);
}

#[test]
fn a_used_up_budget_after_a_timeout_never_asks_for_a_larger_one() {
    for (answer, words) in [
        ("timeout", "shorter window"),
        ("rejected", "nothing ran"),
        ("poll-failed", "another window"),
    ] {
        let dir = Temp::new();
        dir.quick("sources-only", &["synthetic"]);
        dir.call(prepare(DAY, 3));
        for round in 0..3 {
            let stopped = dir.answer(&dir.poll(), &hosted(answer));
            assert_eq!(stopped["state"], "paused", "{stopped}");
            let step = next(&stopped);
            assert!(step.contains(words), "{answer}, round {round}: {step}");
            assert!(!step.contains("larger"), "{answer}, round {round}: {step}");
            if round < 2 {
                dir.call(json!({"kind":"resume-discovery","run_index":0}));
            } else {
                assert_names(step, "prepare-discovery", &WINDOW);
                assert!(!step.contains("resume-discovery"), "{answer}: {step}");
                assert_same_step_everywhere(&dir, step);
            }
        }
        let step = next(&dir.poll()).to_owned();
        // Resuming all the same ends the run, and the step stays the same.
        let resume = json!({"kind":"resume-discovery","run_index":0});
        assert_eq!(next(&dir.brief(resume.clone())["action"]), step, "{answer}");
        assert_same_step_everywhere(&dir, &step);
    }
}

#[test]
fn a_refused_start_names_what_to_check_and_the_same_run() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    dir.call(prepare(DAY, 10));
    let stopped = dir.answer(&dir.poll(), &hosted("rejected"));
    let step = next(&stopped);
    for word in ["nothing ran", "sign-in", "permission", "rate limit"] {
        assert!(step.contains(word), "{word}: {step}");
    }
    assert_names(step, "resume-discovery", &["run_index=0"]);
    assert_same_step_everywhere(&dir, step);
    dir.call(json!({"kind":"resume-discovery","run_index":0}));
    let done = dir.finish(dir.poll());
    assert_eq!(done["state"], "complete", "{done}");
}

#[test]
fn a_timed_out_search_over_the_last_minutes_names_their_length() {
    let dir = Temp::new();
    dir.quick("sources-and-fields", &["synthetic"]);
    dir.call(prepare(DAY, 20));
    let mut reply = dir.poll();
    while reply["probe"]["arguments"]["start"] == "2026-01-01T00:00:00Z" {
        let query = reply["probe"]["arguments"]["query_string"]
            .as_str()
            .unwrap();
        reply = dir.answer(&reply, &json!({"result":busy_rows(query)}));
    }
    assert_eq!(reply["probe"]["arguments"]["start"], "2026-01-01T23:45:00Z");
    let stopped = dir.answer(&reply, &hosted("timeout"));
    let step = next(&stopped);
    assert!(step.contains("last 15 minutes"), "{step}");
    assert_names(step, "prepare-discovery", &WINDOW);
    assert_same_step_everywhere(&dir, step);

    dir.call(prepare("2026-01-01T12:00:00Z", 20));
    let done = dir.finish(dir.poll());
    assert_eq!(done["state"], "complete", "{done}");
}

/// An error answer of the hosted search tool, as its documented object.
fn tool_error(text: &str, status: u64) -> Value {
    json!({"result":{"error":text,"details":{"body":{"errors":[{"message":"synthetic"}]},
        "status_code":status}}})
}

#[test]
fn a_refused_start_with_a_definite_status_leaves_the_run_free() {
    for status in [400, 401, 403, 404, 405, 413, 415, 422, 429] {
        let dir = Temp::new();
        dir.quick("sources-only", &["synthetic"]);
        dir.call(prepare(DAY, 10));
        let error = tool_error(
            &format!("Failed to start NGSIEM search: Request failed with status code {status}"),
            status,
        );
        let stopped = dir.answer(&dir.poll(), &error);
        assert_eq!(stopped["state"], "paused", "{status}: {stopped}");
        assert!(stopped.get("outstanding_probe_id").is_none(), "{stopped}");
        assert!(next(&stopped).contains("nothing ran"), "{stopped}");
        // Another window can be prepared at once, and the same run can go on.
        if status == 403 {
            dir.call(prepare(HOUR, 10));
            assert_eq!(dir.finish(dir.poll())["state"], "complete");
        } else {
            dir.call(json!({"kind":"resume-discovery","run_index":0}));
            assert_eq!(dir.finish(dir.poll())["state"], "complete");
        }
    }
}

#[test]
fn an_unclear_error_is_settled_before_the_search_runs_again() {
    for error in [
        tool_error(
            "Failed to start NGSIEM search: HTTP 500 Internal Server Error",
            403,
        ),
        tool_error(
            "Failed to start NGSIEM search: Request failed (status 500)",
            403,
        ),
        tool_error("Failed to start NGSIEM search: Request failed", 500),
        tool_error("Failed to start NGSIEM search: Request failed", 408),
        tool_error("Failed to start NGSIEM search: Request failed", 409),
        tool_error("Failed to start NGSIEM search: Request failed", 499),
        tool_error("Access denied", 403),
        tool_error("Failed to read NGSIEM search: Forbidden", 403),
        json!({"result":{"error":"Failed to start NGSIEM search: Request failed with status code 403"}}),
        json!({"isError":true,"content":[{"type":"text","text":"Your sign-in has expired."}]}),
    ] {
        let dir = Temp::new();
        dir.quick("sources-only", &["synthetic"]);
        dir.call(prepare(DAY, 10));
        let first = dir.poll();
        let stuck = dir.answer(&first, &error);
        assert_eq!(stuck["state"], "cleanup-pending", "{error}: {stuck}");
        assert_eq!(stuck["outstanding_probe_id"], first["outstanding_probe_id"]);
        let step = next(&stuck);
        assert!(!step.contains("once more"), "{step}");
        assert_names(step, "settle-cancelled-discovery", &REPORT);
        assert_names(step, "resume-discovery", &["not-started", "counts it"]);
        assert_same_step_everywhere(&dir, step);
        // The reply still says which search it is.
        let poll = dir.poll();
        assert_eq!(poll["outstanding_probe"], first["probe"]);
        assert!(poll.get("probe").is_none(), "{poll}");
        assert_eq!(poll["dispatched"], false);
        assert_eq!(poll["cost"]["searches"]["used"], 1);

        let settled = dir.call(settle(
            &poll,
            &dir.file("report.json", &never_started(&poll)),
        ));
        assert_names(
            next(&settled["action"]),
            "resume-discovery",
            &["run_index=0"],
        );
        dir.call(json!({"kind":"resume-discovery","run_index":0}));
        let again = dir.poll();
        assert_eq!(again["probe"], first["probe"]);
        assert_eq!(again["cost"]["searches"]["used"], 2);
        assert_eq!(dir.finish(again)["state"], "complete");
    }
}

/// What a report on a search without an answer needs beside its outcome.
const REPORT: [&str; 6] = [
    "run_index=0",
    "probe_id",
    "evidence_file",
    "cancellation_report",
    "recorded_at",
    "evidence",
];
/// The report that the search of `reply` never started.
fn never_started(reply: &Value) -> Value {
    with(
        &reply["cancellation_report"],
        json!({"outcome":"not-started","recorded_at":cqlmatic::discovery::timestamp(),
            "evidence":"The sign-in had expired before the call"}),
    )
}

/// It is the answer to another call, and the first search may still run.
#[test]
fn a_refused_start_after_an_unclear_error_leaves_the_search_unsettled() {
    let dir = Temp::new();
    let stuck = stuck_run(&dir);
    let refused = tool_error("Failed to start NGSIEM search: Request failed", 403);
    let still = dir.answer(&stuck, &refused);
    assert_eq!(still["state"], "cleanup-pending", "{still}");
    assert_eq!(still["outstanding_probe_id"], stuck["outstanding_probe_id"]);
    assert_eq!(next(&still), next(&stuck));
    // The original result can still arrive.
    let settled = dir.answer(&still, &json!({"result":[{"events":10}]}));
    assert_eq!(settled["settled"], true, "{settled}");
    assert_eq!(settled["cost"]["searches"]["used"], 1);
    dir.call(json!({"kind":"resume-discovery","run_index":0}));
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
}

/// Moves a saved run an hour back, so that its time limit has passed.
fn let_the_time_run_out(state: &std::path::Path) {
    relay_clock::let_time_pass(state, 3600);
}

#[test]
fn a_reserved_search_is_not_offered_after_the_time_limit() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    let prepared = dir.call(prepare(DAY, 10));
    dir.poll();
    let run = prepared["status"]["discovery_runs"][0]["state_path"].clone();
    let_the_time_run_out(std::path::Path::new(run.as_str().unwrap()));
    let late = dir.poll();
    let step = next(&late);
    assert!(step.contains("do not run it"), "{step}");
    assert_names(step, "settle-cancelled-discovery", &REPORT);
    assert!(step.contains("not-started"), "{step}");
    let settled = dir.call(settle(
        &late,
        &dir.file("report.json", &never_started(&late)),
    ));
    let step = next(&settled["action"]);
    assert_eq!(step, next(&dir.poll()));
    assert_names(step, "resume-discovery", &["run_index=0", "max_seconds"]);
    dir.call(json!({"kind":"resume-discovery","run_index":0,"max_seconds":600}));
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
}

/// A run that was paused while its search was out.
fn cancelling_run(dir: &Temp) -> Value {
    dir.quick("sources-only", &["synthetic"]);
    let prepared = dir.call(prepare(DAY, 10));
    dir.poll();
    dir.call(json!({"kind":"pause-discovery","run_index":0}));
    prepared["status"]["discovery_runs"][0]["state_path"].clone()
}

#[test]
fn a_run_that_waits_for_its_last_search_names_both_ways_to_settle_it() {
    for never_ran in [false, true] {
        let dir = Temp::new();
        cancelling_run(&dir);
        let waiting = dir.poll();
        assert_eq!(waiting["state"], "cancel-requested", "{waiting}");
        let step = next(&waiting);
        assert_names(step, "answer", &["run_index=0", "saved original result"]);
        assert_names(step, "settle-cancelled-discovery", &REPORT);
        assert!(step.contains("not-started"), "{step}");
        assert_names(step, "resume-discovery", &["run_index=0"]);
        assert!(!step.contains("max_seconds"), "{step}");
        // A brief reply has no report, so the step says where it is.
        let brief = dir.brief(json!({"kind":"next-probe","run_index":0}))["action"].clone();
        assert_eq!(next(&brief), step);
        assert!(brief.get("cancellation_report").is_none(), "{brief}");
        assert!(step.contains("without --brief"), "{step}");

        let settled = if never_ran {
            let report = dir.file("report.json", &never_started(&waiting));
            dir.call(settle(&waiting, &report))["action"].clone()
        } else {
            dir.answer(&waiting, &json!({"result":[{"events":10}]}))
        };
        assert_names(next(&settled), "resume-discovery", &["run_index=0"]);
        assert_eq!(dir.poll()["state"], "paused");
        dir.call(json!({"kind":"resume-discovery","run_index":0}));
        assert_eq!(dir.finish(dir.poll())["state"], "complete");
    }
}

#[test]
fn a_pause_with_a_search_out_names_the_step_that_next_probe_names() {
    let dir = Temp::new();
    let run = cancelling_run(&dir);
    let pause = json!({"kind":"pause-discovery","run_index":0});
    for expired in [false, true] {
        if expired {
            let_the_time_run_out(std::path::Path::new(run.as_str().unwrap()));
        }
        let waiting = dir.poll();
        assert_eq!(waiting["state"], "cancel-requested", "{waiting}");
        let step = next(&waiting);
        assert_names(step, "next-probe", &["answer", "run_index=0"]);
        assert_eq!(step.contains("max_seconds"), expired, "{step}");
        for brief in [false, true] {
            let paused = dir.reply(pause.clone(), brief)["action"].clone();
            assert_eq!(next(&paused), step, "{paused}");
        }
    }
}

#[test]
fn a_run_that_waits_for_its_last_search_after_the_time_limit_asks_for_more_time() {
    let dir = Temp::new();
    let run = cancelling_run(&dir);
    let_the_time_run_out(std::path::Path::new(run.as_str().unwrap()));
    let waiting = dir.poll();
    assert_eq!(waiting["state"], "cancel-requested", "{waiting}");
    let step = next(&waiting);
    assert_names(step, "settle-cancelled-discovery", &REPORT);
    assert_names(step, "resume-discovery", &["run_index=0", "max_seconds"]);
    let report = dir.file("report.json", &never_started(&waiting));
    dir.call(settle(&waiting, &report));
    dir.call(json!({"kind":"resume-discovery","run_index":0,"max_seconds":600}));
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
}

#[test]
fn a_paused_run_behind_an_open_capability_check_names_that_check() {
    let dir = Temp::new();
    dir.quick("sources-and-fields", &["synthetic"]);
    assert_eq!(full_map(&dir, DAY, &[], rows)["state"], "complete");
    dir.call(prepare(HOUR, 60));
    dir.call(json!({"kind":"pause-discovery","run_index":1}));
    let session = json!({"execution_context_id":"synthetic-auth","session_id":"synthetic-session"});
    let host = dir.file("host.json", &host_evidence(1));
    let prepared = dir.call(with(
        &session,
        json!({"kind":"prepare-capabilities","case_ids":["array-union"],
            "host_evidence_file":host,"max_queries":2,"max_seconds":60}),
    ));
    dir.call(with(
        &session,
        json!({"kind":"dispatch-capability","case_id":"array-union",
            "run_id":prepared["action"]["capability"]["run_id"]}),
    ));
    for brief in [false, true] {
        let polled = dir.reply(json!({"kind":"next-probe","run_index":1}), brief);
        assert_eq!(polled["action"]["state"], "paused", "{polled}");
        let step = next(&polled["action"]);
        assert_names(step, "submit-capability", &["capability attempt"]);
    }
}

#[test]
fn a_settled_search_names_a_step_that_the_run_can_take() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    dir.call(prepare(DAY, 1));
    let stuck = dir.answer(&dir.poll(), &tool_error("Bad gateway", 502));
    let settled = dir.brief(settle(
        &stuck,
        &dir.file("report.json", &never_started(&stuck)),
    ));
    let step = next(&settled["action"]);
    assert_eq!(step, next(&dir.poll()));
    assert!(step.contains("larger max_queries"), "{step}");
    assert!(!step.contains("resume-discovery"), "{step}");
    dir.call(prepare(DAY, 10));
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
}

/// Reads the paused run `index` where `resume-discovery` refuses it, and follows the step.
fn step_of_a_run_that_cannot_resume(dir: &Temp, index: usize) -> String {
    let look = json!({"kind":"discovery-step","run_index":index,"answers":[]});
    for brief in [false, true] {
        let step = next(&dir.reply(look.clone(), brief)["action"]).to_owned();
        assert_names(&step, "next-probe", &[&format!("run_index={index}")]);
        assert!(!step.contains("resume-discovery"), "{step}");
    }
    let polled = dir.call(json!({"kind":"next-probe","run_index":index}));
    next(&polled["action"]).to_owned()
}

#[test]
fn an_earlier_run_is_not_resumed_where_that_is_refused() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    dir.call(prepare(DAY, 10));
    dir.answer(&dir.poll(), &hosted("rejected"));
    dir.call(prepare(HOUR, 10));
    let other = dir.poll();
    let step = step_of_a_run_that_cannot_resume(&dir, 0);
    assert!(step.contains("run_index=1"), "{step}");
    assert_eq!(dir.finish(other)["state"], "complete");
    let step = step_of_a_run_that_cannot_resume(&dir, 0);
    assert!(step.contains("Prepare discovery again"), "{step}");
    dir.call(prepare(DAY, 10));
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
}

#[test]
fn a_run_is_not_resumed_while_an_earlier_one_searches() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    for end in [DAY, HOUR] {
        dir.call(prepare(end, 10));
        dir.answer(&dir.poll(), &hosted("rejected"));
    }
    dir.call(json!({"kind":"resume-discovery","run_index":0}));
    let earlier = dir.call(json!({"kind":"next-probe","run_index":0}))["action"].clone();
    let step = step_of_a_run_that_cannot_resume(&dir, 1);
    assert!(step.contains("run_index=0"), "{step}");
    assert_eq!(dir.finish(earlier)["state"], "complete");
}

/// A run whose search tool answered with an error that proves nothing about the search.
fn stuck_run(dir: &Temp) -> Value {
    dir.quick("sources-only", &["synthetic"]);
    dir.call(prepare(DAY, 10));
    let stuck = dir.answer(&dir.poll(), &tool_error("Bad gateway", 502));
    assert_eq!(stuck["state"], "cleanup-pending", "{stuck}");
    stuck
}
fn settle(stuck: &Value, file: &std::path::Path) -> Value {
    json!({"kind":"settle-cancelled-discovery","run_index":0,
        "probe_id":stuck["outstanding_probe_id"],"evidence_file":file})
}
fn host_evidence(seconds: u64) -> Value {
    json!({"schema_version":1,"environment":environment(),"session_id":"synthetic-session",
        "verified_at":"2026-01-01T00:00:00Z","mechanism":"provider-enforced-search-lifetime",
        "max_search_seconds":seconds,"capability_reference":"Synthetic provider capability",
        "verification_evidence":"Synthetic check of the provider's search lifetime"})
}
fn with(base: &Value, more: Value) -> Value {
    let mut report = base.clone();
    for (key, value) in more.as_object().unwrap() {
        report[key] = value.clone();
    }
    report
}

#[test]
fn a_search_that_never_started_can_be_settled_with_evidence() {
    let dir = Temp::new();
    let stuck = stuck_run(&dir);
    let step = next(&stuck);
    assert_names(
        step,
        "settle-cancelled-discovery",
        &["run_index=0", "probe_id", "evidence_file"],
    );
    assert_names(step, "not-started", &["recorded_at", "evidence"]);
    let base = &stuck["cancellation_report"];
    let now = cqlmatic::discovery::timestamp();
    let good = with(
        base,
        json!({"outcome":"not-started","recorded_at":now,"evidence":"The host shows no search for it"}),
    );
    for (change, field) in [
        (json!({"evidence":" "}), "evidence"),
        (json!({"recorded_at":"2026-01-01T00:00:00Z"}), "recorded_at"),
        (json!({"recorded_at":"2999-01-01T00:00:00Z"}), "recorded_at"),
        (json!({"search_started_at":now}), "search_started_at"),
        (json!({"cleanup":"confirmed"}), "cleanup"),
        (json!({"outcome":"unknown"}), "outcome"),
        (json!({"query_sha256":"0".repeat(64)}), "query_sha256"),
    ] {
        let file = dir.file("report.json", &with(&good, change.clone()));
        let message = dir.refused(settle(&stuck, &file), false);
        assert!(message.contains(field), "{change}: {message}");
    }
    let mut incomplete = good.clone();
    incomplete.as_object_mut().unwrap().remove("evidence");
    let file = dir.file("report.json", &incomplete);
    let message = dir.refused(settle(&stuck, &file), false);
    assert!(message.contains("evidence"), "{message}");

    let file = dir.file("report.json", &good);
    let settled = dir.call(settle(&stuck, &file));
    assert_names(
        next(&settled["action"]),
        "resume-discovery",
        &["run_index=0"],
    );
    dir.call(json!({"kind":"resume-discovery","run_index":0}));
    let done = dir.finish(dir.poll());
    assert_eq!(done["state"], "complete", "{done}");
    assert_eq!(done["cost"]["searches"]["used"], 2);
}

#[test]
fn a_search_whose_lifetime_is_over_can_be_settled_with_evidence() {
    let dir = Temp::new();
    let stuck = stuck_run(&dir);
    let step = next(&stuck);
    assert_names(
        step,
        "lifetime-expired",
        &[
            "recorded_at",
            "evidence",
            "search_started_at",
            "host_evidence",
        ],
    );
    let started = cqlmatic::discovery::timestamp();
    let report = |more: Value| {
        with(
            &stuck["cancellation_report"],
            with(
                &json!({"outcome":"lifetime-expired","recorded_at":cqlmatic::discovery::timestamp(),
                    "evidence":"The provider stops a search after this time",
                    "search_started_at":started,"host_evidence":host_evidence(1)}),
                more,
            ),
        )
    };
    let mut elsewhere = host_evidence(1);
    elsewhere["environment"]["view"] = json!("another-view");
    for (change, word) in [
        (json!({"host_evidence":host_evidence(600)}), "lifetime"),
        (
            json!({"host_evidence":host_evidence(601)}),
            "max_search_seconds",
        ),
        (json!({"host_evidence":elsewhere}), "environment"),
        (json!({"host_evidence":null}), "host_evidence"),
        (json!({"search_started_at":null}), "search_started_at"),
        (
            json!({"search_started_at":"2026-01-01T00:00:00Z"}),
            "search_started_at",
        ),
    ] {
        let file = dir.file("report.json", &report(change.clone()));
        let message = dir.refused(settle(&stuck, &file), false);
        assert!(message.contains(word), "{change}: {message}");
    }
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let file = dir.file("report.json", &report(json!({})));
    let settled = dir.call(settle(&stuck, &file));
    assert_names(
        next(&settled["action"]),
        "resume-discovery",
        &["run_index=0"],
    );
    dir.call(prepare(HOUR, 10));
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
}

const TARGET: [&str; 4] = ["environment", "scope", "context", "expected_sources"];

/// A finished map of one type, and a census that shows a second one.
fn new_type(dir: &Temp) -> String {
    dir.quick("sources-only", &["synthetic"]);
    dir.call(prepare(HOUR, 10));
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
    dir.call(json!({"kind":"prepare-scout","environment":environment(),
        "start":"2026-01-01T00:00:00Z","end":DAY,"max_seconds":60}));
    let census = dir.file(
        "census.json",
        &json!({"result":[{"#type":"synthetic","events":10},{"#type":"arrived","events":10}]}),
    );
    dir.call(json!({"kind":"import-scout","result_file":census,
        "retrieved_at":"2026-01-02T00:05:00Z"}));
    let status = dir.status();
    let sources = status["sources"].as_array().unwrap();
    let found = sources
        .iter()
        .find(|s| s["selectors"]["type"] == "arrived")
        .unwrap_or_else(|| panic!("{status}"));
    let steps = found["next_actions"].to_string();
    assert_names(&steps, "confirm-target", &TARGET);
    assert!(steps.contains("every source"), "{steps}");
    found["source_id"].as_str().unwrap().to_owned()
}

#[test]
fn a_type_outside_the_target_is_added_with_confirm_target() {
    let dir = Temp::new();
    let id = new_type(&dir);
    let mut run = prepare(DAY, 10);
    run["source_ids"] = json!([id]);
    let refusal = dir.refused(run.clone(), false);
    assert_names(&refusal, "confirm-target", &TARGET);
    assert!(refusal.contains("every source"), "{refusal}");
    let brief = dir.refused(run.clone(), true);
    assert!(brief.contains("confirm-target"), "{brief}");
    assert!(brief.contains("every source"), "{brief}");
    // An ID that the inventory does not hold is still answered with the IDs that exist.
    let mut unknown = run.clone();
    unknown["source_ids"] = json!(["env:source:unknown"]);
    assert!(!dir.refused(unknown, false).contains("confirm-target"));

    dir.confirm(&["synthetic", "arrived"]);
    dir.call(run);
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
    let status = dir.status();
    for source in status["sources"].as_array().unwrap() {
        assert_eq!(source["measurements"], "done", "{source}");
    }
}

fn prepare_refresh(dir: &Temp) -> Value {
    let host = dir.file("host.json", &host_evidence(60));
    dir.call(
        json!({"kind":"prepare-refresh","session_id":"synthetic-session",
        "host_evidence_file":host}),
    )["action"]["attempt_id"]
        .clone()
}

#[test]
fn a_finished_refresh_names_its_import() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    let id = prepare_refresh(&dir);
    let sent = dir.call(json!({"kind":"dispatch-refresh","attempt_id":id,
        "session_id":"synthetic-session"}));
    assert_names(next(&sent["action"]), "settle-refresh", &["import-refresh"]);
    let result = dir.file(
        "census.json",
        &json!({"result":[{"#type":"arrived","events":1}]}),
    );
    let report = dir.file(
        "settlement.json",
        &json!({"schema_version":1,"attempt_id":id,"environment":environment(),
            "session_id":"synthetic-session","arguments":sent["action"]["arguments"],
            "termination":"completed","recorded_at":cqlmatic::discovery::timestamp(),
            "result_sha256":cqlmatic::sha256_hex(&fs::read(&result).unwrap()),
            "evidence":"Synthetic completion"}),
    );
    let settled =
        dir.brief(json!({"kind":"settle-refresh","attempt_id":id,"evidence_file":report}));
    let fields = ["attempt_id", "result_file", "retrieved_at"];
    assert_names(next(&settled["action"]), "import-refresh", &fields);
    // A later look says it as well, until the import is done.
    let look = |flag: &str| {
        let output = cli_support::command_in(&dir.0)
            .args(["status", "--json", flag, "--state"])
            .arg(dir.state())
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    assert_names(&look("--brief"), "import-refresh", &fields);
    // A later refresh does not hide it, whether it is prepared or ended without a result.
    let later = prepare_refresh(&dir);
    let named = |when: &str| {
        for flag in ["--brief", "--summary"] {
            let status = look(flag);
            assert_names(&status, "import-refresh", &fields);
            assert!(
                status.contains(&format!("attempt_id: {}.", id.as_str().unwrap())),
                "{when}: {status}"
            );
        }
    };
    named("prepared");
    let ended = end_refresh_without_result(&dir, &later);
    assert!(ended.get("next_action").is_none(), "{ended}");
    named("ended");
    let imported = dir.call(
        json!({"kind":"import-refresh","attempt_id":id,"result_file":result,
        "retrieved_at":cqlmatic::discovery::timestamp()}),
    );
    assert_eq!(imported["action"]["phase"], "imported");
    assert!(!look("--brief").contains("import-refresh"));
}

#[test]
fn a_refresh_without_a_result_names_no_import() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    let id = prepare_refresh(&dir);
    let settled = end_refresh_without_result(&dir, &id);
    assert!(settled.get("next_action").is_none(), "{settled}");
}
/// Settles the latest refresh as one that was never sent.
fn end_refresh_without_result(dir: &Temp, id: &Value) -> Value {
    let stored: Value = serde_json::from_slice(&fs::read(dir.state()).unwrap()).unwrap();
    let attempt = stored["refresh_attempts"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    let report = dir.file(
        "ended.json",
        &json!({"schema_version":1,"attempt_id":id,"environment":environment(),
            "session_id":"synthetic-session","arguments":attempt["arguments"],
            "termination":"not-started","recorded_at":cqlmatic::discovery::timestamp(),
            "evidence":"It was never sent"}),
    );
    dir.call(json!({"kind":"settle-refresh","attempt_id":id,"evidence_file":report}))["action"]
        .clone()
}

#[test]
fn refusals_name_the_action_that_settles_the_search() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    let scout = json!({"kind":"prepare-scout","environment":environment(),
        "start":"2026-01-01T00:00:00Z","end":DAY,"max_seconds":60});
    let id = prepare_refresh(&dir);
    dir.call(json!({"kind":"dispatch-refresh","attempt_id":id,"session_id":"synthetic-session"}));
    let host = dir.file("host.json", &host_evidence(60));
    let refresh = json!({"kind":"prepare-refresh","session_id":"synthetic-session",
        "host_evidence_file":host});
    let again = json!({"kind":"dispatch-refresh","attempt_id":id,"session_id":"synthetic-session"});
    for action in [scout.clone(), refresh.clone(), again, prepare(DAY, 10)] {
        let message = dir.refused(action.clone(), false);
        assert_names(&message, "settle-refresh", &["attempt_id", "evidence_file"]);
        assert!(!message.contains("econcile"), "{message}");
    }

    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    dir.call(prepare(DAY, 10));
    let waiting = dir.poll();
    for action in [scout, prepare(HOUR, 10)] {
        for brief in [false, true] {
            let message = dir.refused(action.clone(), brief);
            assert!(message.contains("next-probe"), "{message}");
            assert!(!message.contains("econcile"), "{message}");
        }
    }
    dir.answer(&waiting, &json!({"result":[{"events":10}]}));
    dir.call(prepare(HOUR, 10));
    let run = dir.status()["discovery_runs"][1]["state_path"].clone();
    let checkpoint = PathBuf::from(run.as_str().unwrap());
    let kept = checkpoint.with_extension("kept");
    fs::rename(&checkpoint, &kept).unwrap();
    let message = dir.refused(prepare(DAY, 10), false);
    assert!(message.contains("Restore"), "{message}");
    assert!(!message.contains("econcile"), "{message}");
    fs::rename(&kept, &checkpoint).unwrap();
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
}

/// `env discover --mcp` on its own checkpoint, without an inventory.
struct Standalone(Temp);
impl Standalone {
    fn run(&self, arguments: &[&str]) -> Value {
        let output = cli_support::command_in(&self.0.0)
            .args(["env", "discover", "--mcp", "--state"])
            .arg(self.0.0.join("relay.json"))
            .args(arguments)
            .output()
            .unwrap();
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            matches!(output.status.code(), Some(0 | 3))
                || output.status.code() == Some(2) && reply["status"] == "failed",
            "{arguments:?}: {output:?}"
        );
        reply
    }
    fn start(sources: usize) -> (Self, Value) {
        let sources: Vec<_> = (0..sources)
            .map(|index| json!({"type":format!("synthetic-{index:02}")}))
            .collect();
        Self::start_with(json!({"sources":sources}))
    }
    fn start_with(changes: Value) -> (Self, Value) {
        let dir = Temp::new();
        let request = json!({"schema_version":1,"environment":environment(),
            "start":"2026-01-01T00:00:00Z","end":HOUR,"sources":[{"type":"synthetic"}],
            "depth":"sources-only","max_queries":40,"max_seconds":300});
        let request = dir.file("discover.json", &with(&request, changes));
        let (pack, receipt) = (dir.0.join("pack.json"), dir.0.join("receipt.json"));
        let relay = Self(dir);
        let reply = relay.run(&[
            "--request",
            request.to_str().unwrap(),
            "--pack",
            pack.to_str().unwrap(),
            "--receipt",
            receipt.to_str().unwrap(),
        ]);
        (relay, reply)
    }
    fn answer(&self, probe: &Value, result: &Value) -> Value {
        let file = self.0.file("answer.json", result);
        let id = probe["probe_id"].as_str().unwrap();
        self.run(&["--answer", &format!("{id}={}", file.to_str().unwrap())])
    }
    /// Reserves the first ready search of `reply` and returns it.
    fn reserve(&self, reply: &Value) -> Value {
        let probe = reply["probes"][0].clone();
        self.run(&["--dispatch", probe["probe_id"].as_str().unwrap()]);
        probe
    }
    /// Reports that the reserved search of `reply` never started.
    fn settle(&self, reply: &Value) -> Value {
        let file = self.0.file("report.json", &never_started(reply));
        let id = reply["outstanding_probe"]["probe_id"].as_str().unwrap();
        self.run(&[
            "--settle-cancelled",
            &format!("{id}={}", file.to_str().unwrap()),
        ])
    }
}
/// How a standalone run is replaced by a new one.
const NEW_RUN: [&str; 2] = ["--state", "--receipt"];

#[test]
fn a_standalone_search_that_never_started_is_settled_and_counted() {
    for (max_queries, left) in [(4, true), (1, false)] {
        let (relay, first) = Standalone::start_with(json!({"max_queries":max_queries}));
        let probe = relay.reserve(&first);
        let stuck = relay.answer(&probe, &tool_error("Your sign-in has expired.", 401));
        assert_eq!(stuck["status"], "cleanup-pending", "{stuck}");
        let step = next(&stuck);
        assert!(!step.contains("once more"), "{step}");
        assert_names(step, "--settle-cancelled", &["not-started", "--resume"]);
        assert_names(step, "PROBE_ID=FILE", &REPORT[3..]);
        // The answer to a second call does not end the first one.
        let refused = tool_error("Failed to start NGSIEM search: Request failed", 403);
        let still = relay.answer(&probe, &refused);
        assert_eq!(still["status"], "cleanup-pending", "{still}");
        let settled = relay.settle(&still);
        if !left {
            assert_names(next(&settled), "max_queries", &NEW_RUN);
            assert!(!next(&settled).contains("--resume"), "{settled}");
            continue;
        }
        assert!(next(&settled).contains("--resume"), "{settled}");
        let again = relay.reserve(&relay.run(&["--resume"]));
        assert_eq!(again, probe);
        let done = relay.answer(&again, &json!({"result":[{"events":10}]}));
        assert_eq!(done["status"], "complete", "{done}");
        assert_eq!(done["cost"]["searches"]["used"], 2);
    }
}

#[test]
fn a_standalone_reserved_search_is_not_offered_after_the_time_limit() {
    let (relay, first) = Standalone::start(1);
    relay.reserve(&first);
    let_the_time_run_out(&relay.0.0.join("relay.json"));
    let late = relay.run(&[]);
    let step = next(&late);
    assert!(step.contains("do not run"), "{step}");
    assert_names(step, "--settle-cancelled", &["not-started", "--answer"]);
    assert_names(step, "PROBE_ID=FILE", &REPORT[3..]);
    assert_names(step, "--resume", &["--max-seconds"]);
    let settled = relay.settle(&late);
    assert_names(next(&settled), "--resume", &["--max-seconds"]);
    let again = relay.reserve(&relay.run(&["--resume", "--max-seconds", "60"]));
    let done = relay.answer(&again, &json!({"result":[{"events":10}]}));
    assert_eq!(done["status"], "complete", "{done}");
}

#[test]
fn a_standalone_timeout_over_the_last_minutes_names_their_length() {
    let (relay, mut reply) =
        Standalone::start_with(json!({"end":DAY,"depth":"full","max_queries":60}));
    loop {
        let probe = relay.reserve(&reply);
        let arguments = &probe["mcp"]["arguments"];
        if arguments["start"] == "2026-01-01T23:45:00Z" {
            reply = relay.answer(&probe, &hosted("timeout"));
            break;
        }
        let query = arguments["query_string"].as_str().unwrap();
        reply = relay.answer(&probe, &json!({"result":busy_rows(query)}));
    }
    let step = next(&reply);
    assert_names(step, "last 15 minutes", &NEW_RUN);
    assert!(step.contains("--resume"), "{step}");
}

#[test]
fn a_standalone_run_with_only_quiet_sources_names_another_window() {
    let (relay, mut reply) = Standalone::start(2);
    for _ in 0..2 {
        let probe = relay.reserve(&reply);
        reply = relay.answer(&probe, &json!({"result":[{"events":0}]}));
    }
    assert_eq!(reply["status"], "failed", "{reply}");
    assert_names(next(&reply), "window with events", &NEW_RUN);
    assert_eq!(next(&relay.run(&[])), next(&reply));
}

#[test]
fn a_standalone_relay_shows_its_reserved_search_until_it_is_settled() {
    let (relay, first) = Standalone::start(2);
    let probe = first["probes"][0].clone();
    let id = probe["probe_id"].as_str().unwrap();
    let reserved = relay.run(&["--dispatch", id]);
    let step = next(&reserved).to_owned();
    assert_names(
        &step,
        "--answer",
        &["PROBE_ID=FILE", "only if it never ran"],
    );
    for arguments in [&[][..], &["--cancel"], &[]] {
        let reply = relay.run(arguments);
        assert_eq!(reply["outstanding_probe"], probe, "{arguments:?}: {reply}");
        assert_eq!(reply["probes"], json!([]), "{reply}");
        assert_eq!(reply["cost"]["searches"]["used"], 1, "{reply}");
    }
    // An error that proves nothing keeps the same search on show.
    let stuck = relay.answer(&probe, &tool_error("Bad gateway", 502));
    assert_eq!(stuck["outstanding_probe"], probe, "{stuck}");

    let paused = relay.answer(&probe, &json!({"result":[{"events":10}]}));
    assert!(paused.get("outstanding_probe").is_none(), "{paused}");
    assert_eq!(paused["status"], "paused");
    assert!(next(&paused).contains("--resume"), "{paused}");
    let ready = relay.run(&["--resume"]);
    let last = ready["probes"][0].clone();
    relay.run(&["--dispatch", last["probe_id"].as_str().unwrap()]);
    let done = relay.answer(
        &last,
        &json!({"result":[{"events":10}],"trace_id":"second"}),
    );
    assert_eq!(done["status"], "complete", "{done}");
}

/// `--dispatch` and `--resume` refuse such a run, so the reply must not name them.
#[test]
fn a_run_of_an_inventory_points_back_to_it() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    dir.call(prepare(HOUR, 10));
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
    let prepared = dir.call(prepare(DAY, 10));
    let run = prepared["status"]["discovery_runs"][1]["state_path"].clone();
    let output = cli_support::command_in(&dir.0)
        .args(["env", "discover", "--mcp", "--state", run.as_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    let inventory = fs::canonicalize(dir.state()).unwrap();
    let inventory = inventory.to_str().unwrap();
    assert_names(
        next(&reply),
        "env inventory --json --state FILE --next-probe --run-index 1",
        &[inventory],
    );
    assert!(!next(&reply).contains("--dispatch"), "{reply}");
    let output = cli_support::command_in(&dir.0)
        .args(["env", "inventory", "--json", "--state", inventory])
        .args(["--next-probe", "--run-index", "1"])
        .output()
        .unwrap();
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(dir.finish(reply["action"].clone())["state"], "complete");
}

#[test]
fn a_standalone_relay_prints_at_most_five_ready_searches() {
    let (relay, first) = Standalone::start(12);
    let shown = first["probes"].as_array().unwrap();
    assert_eq!(shown.len(), 5);
    assert_eq!(first["cost"]["searches"]["ready"], 12);
    assert!(next(&first).contains("7 more"), "{first}");
    // The library still returns every one, in the same order.
    let all = cqlmatic::mcp::step(&relay.0.0.join("relay.json"), &[]).unwrap();
    assert_eq!(all.probes.len(), 12);
    assert_eq!(&all.probes[..5], shown);
    let hidden = all.probes[11].clone();
    let reserved = relay.run(&["--dispatch", hidden["probe_id"].as_str().unwrap()]);
    assert_eq!(reserved["outstanding_probe"], hidden);
    let mut reply = relay.answer(
        &hidden,
        &json!({"result":[{"events":10}],"trace_id":"hidden"}),
    );
    assert_eq!(reply["cost"]["searches"]["ready"], 11);
    for round in 0..11 {
        let probe = reply["probes"][0].clone();
        relay.run(&["--dispatch", probe["probe_id"].as_str().unwrap()]);
        reply = relay.answer(
            &probe,
            &json!({"result":[{"events":10}],"trace_id":format!("round-{round}")}),
        );
    }
    assert_eq!(reply["status"], "complete", "{reply}");
    assert!(reply.get("next_action").is_none(), "{reply}");
}

/// Maps the fields of the confirmed source and asks for `values`.
fn full_map(dir: &Temp, window: &str, values: &[&str], answer: impl Fn(&str) -> Value) -> Value {
    let mut run = prepare(window, 60);
    if !values.is_empty() {
        run["value_fields"] = json!(values);
    }
    answer_all(dir, run, answer)
}

fn answer_all(dir: &Temp, run: Value, answer: impl Fn(&str) -> Value) -> Value {
    dir.call(run);
    let mut reply = dir.poll();
    for _ in 0..40 {
        if reply["state"] != "probe" {
            return reply;
        }
        let query = reply["probe"]["arguments"]["query_string"]
            .as_str()
            .unwrap();
        reply = dir.answer(&reply, &json!({"result":answer(query)}));
    }
    panic!("the run did not end: {reply}");
}

#[test]
fn a_pending_value_sample_names_the_field_and_how_to_get_it() {
    let dir = Temp::new();
    dir.confirm(&["synthetic"]);
    let quiet = full_map(&dir, HOUR, &["user"], |_| json!([{"total":0}]));
    assert_eq!(quiet["state"], "failed", "{quiet}");
    let done = full_map(&dir, DAY, &[], rows);
    assert_eq!(done["state"], "complete", "{done}");
    let status = dir.status();
    let source = &status["sources"][0];
    assert_eq!(source["measurements"], "pending", "{source}");
    for text in [
        source["next_actions"].to_string(),
        status["next_actions"].to_string(),
    ] {
        assert_names(&text, "prepare-discovery", &["value_fields"]);
    }
    assert!(
        source["next_actions"].to_string().contains("user"),
        "{source}"
    );
    let residual = dir.call(json!({"kind":"prepare-native-residual",
        "source_id":source["source_id"],"max_fields":100,"start":"2026-01-01T00:00:00Z",
        "end":DAY,"max_queries":60,"max_seconds":60}));
    assert_names(
        next(&residual["action"]["residual"]),
        "prepare-discovery",
        &["value_fields", "user"],
    );
    assert_eq!(full_map(&dir, DAY, &["user"], rows)["state"], "complete");
    assert_eq!(dir.status()["sources"][0]["measurements"], "done");
}

#[test]
fn a_pending_value_sample_names_an_invisible_character_as_a_request_takes_it() {
    const NAME: &str = "user\u{a0}name";
    let answer = |query: &str| {
        let rows = rows(&query.replace(r"user\u00A0name", "user")).to_string();
        serde_json::from_str(&rows.replace("\"user\"", &json!(NAME).to_string())).unwrap()
    };
    let dir = Temp::new();
    dir.confirm(&["synthetic"]);
    full_map(&dir, HOUR, &[NAME], |_| json!([{"total":0}]));
    let done = full_map(&dir, DAY, &[], answer);
    assert_eq!(done["state"], "complete", "{done}");
    let status = dir.status();
    let steps = status["sources"][0]["next_actions"].as_array().unwrap();
    let step = steps.iter().filter_map(Value::as_str);
    let step = step.clone().find(|step| step.contains("value_fields"));
    let step = step.unwrap_or_else(|| panic!("{steps:?}"));
    let shown = step.split_once("values of ").unwrap().1;
    let shown = shown.split_once(" and got none").unwrap().0;
    let name: String = serde_json::from_str(shown).unwrap_or_else(|e| panic!("{shown}: {e}"));
    assert_eq!(name, NAME);
    assert!(shown.is_ascii(), "{shown}");
    assert_eq!(full_map(&dir, DAY, &[&name], answer)["state"], "complete");
    assert_eq!(dir.status()["sources"][0]["measurements"], "done");
}

#[test]
fn values_are_not_asked_for_in_a_mode_that_measures_none() {
    let dir = Temp::new();
    dir.confirm(&["synthetic"]);
    full_map(&dir, HOUR, &["user"], |_| json!([{"total":0}]));
    assert_eq!(full_map(&dir, DAY, &[], rows)["state"], "complete");
    dir.call(json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}));
    let status = dir.status();
    for text in [
        status["sources"][0]["next_actions"].to_string(),
        status["next_actions"].to_string(),
    ] {
        assert!(!text.contains("value_fields"), "{text}");
    }
    // The complete Full run counts for this mode too.
    assert_eq!(status["sources"][0]["measurements"], "done", "{status}");
}

#[test]
fn a_field_without_run_proof_names_the_way_that_needs_no_key() {
    let wide = |query: &str| {
        if query.contains("| fieldset()") {
            json!([{"field":"user"},{"field":"extra"}])
        } else if query.contains("select([\"extra\"") {
            json!([{"extra":"synthetic"}])
        } else {
            rows(query)
        }
    };
    let other = Temp::new();
    other.confirm(&["synthetic"]);
    assert_eq!(full_map(&other, HOUR, &[], wide)["state"], "complete");
    let pack = other.status()["active_pack"]["path"].clone();

    let dir = Temp::new();
    dir.confirm(&["synthetic"]);
    assert_eq!(full_map(&dir, HOUR, &[], rows)["state"], "complete");
    dir.call(json!({"kind":"import-pack","pack_file":pack,"mode":"update"}));
    let status = dir.status();
    let steps = status["sources"][0]["next_actions"].to_string();
    assert!(steps.contains("lacks matching run proof"), "{steps}");
    let fields = ["prepare-native-residual", "population_fields"];
    assert_names(&steps, "prepare-discovery", &fields);
    assert_names(
        &status["next_actions"].to_string(),
        "prepare-discovery",
        &fields,
    );
    let mut run = prepare(DAY, 60);
    run["population_fields"] = json!([{"source":{"type":"synthetic"},"fields":["extra"]}]);
    assert_eq!(answer_all(&dir, run, wide)["state"], "complete");
    let steps = dir.status()["sources"][0]["next_actions"].to_string();
    assert!(!steps.contains("lacks matching run proof"), "{steps}");
}

#[test]
fn a_run_with_only_quiet_sources_names_the_quiet_step() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    dir.call(prepare(HOUR, 10));
    let quiet = dir.answer(&dir.poll(), &json!({"result":[{"events":0}]}));
    assert_eq!(quiet["state"], "failed", "{quiet}");
    let step = next(&quiet);
    assert_names(
        step,
        "confirm-quiet-source",
        &["source_id", "reason", "reviewed_at", "window with events"],
    );
    assert_same_step_everywhere(&dir, step);
    let id = quiet["quiet_sources"][0]["source_id"].clone();
    dir.call(json!({"kind":"confirm-quiet-source","source_id":id,
        "reason":"The synthetic device is off","reviewed_at":"2026-01-02T00:00:00Z"}));
}

#[test]
fn an_empty_field_listing_names_its_source_and_the_way_to_map_the_others() {
    let dir = Temp::new();
    dir.quick("sources-and-fields", &["silent", "synthetic"]);
    let answer = |query: &str| {
        if query.contains("silent") && query.contains("| fieldset()") {
            json!([])
        } else {
            rows(query)
        }
    };
    let failed = full_map(&dir, DAY, &[], answer);
    assert_eq!(failed["state"], "failed", "{failed}");
    let step = next(&failed);
    let fields = ["source_ids", "another window with events"];
    assert_names(step, "discovery run", &fields);
    assert_names(step, "next-probe", &["without --brief", "source_id"]);
    assert_same_step_everywhere(&dir, step);

    let silent = dir.poll()["source_id"].clone();
    let status = dir.status();
    // Another run over the same sources would fail in the same way.
    let points_to = |index: usize| first_step_names_failure(&dir, index);
    assert!(points_to(0));
    // Without its checkpoint next-probe cannot answer for the run.
    let checkpoint = PathBuf::from(status["discovery_runs"][0]["state_path"].as_str().unwrap());
    let aside = checkpoint.with_extension("aside");
    fs::rename(&checkpoint, &aside).unwrap();
    assert!(!points_to(0));
    fs::rename(&aside, &checkpoint).unwrap();
    let sources = status["sources"].as_array().unwrap();
    let (named, others): (Vec<_>, Vec<_>) = sources
        .iter()
        .partition(|source| source["source_id"] == silent);
    assert_eq!(named[0]["selectors"]["type"], "silent", "{silent}");
    let mut run = prepare(DAY, 60);
    run["source_ids"] = json!([others[0]["source_id"]]);
    assert_eq!(answer_all(&dir, run, answer)["state"], "complete");
    // One of its sources is still open.
    assert!(points_to(0));
    let run_silent = |end: &str, answer: &dyn Fn(&str) -> Value| {
        let mut run = prepare(end, 60);
        run["source_ids"] = json!([silent]);
        answer_all(&dir, run, answer)["state"].clone()
    };
    assert_eq!(run_silent(DAY, &answer), "failed");
    assert!(points_to(2));
    assert_eq!(run_silent(HOUR, &rows), "complete");
    assert!(!points_to(2));
    for source in dir.status()["sources"].as_array().unwrap() {
        assert_eq!(source["measurements"], "done", "{source}");
    }
    assert_eq!(run_silent(DAY, &answer), "failed");
    assert!(points_to(4));
    dir.call(json!({"kind":"prune","dry_run":false,"include_failed":true}));
    assert!(!points_to(4));
}

/// Whether the first step of every status form asks for the reason of this failed run.
fn first_step_names_failure(dir: &Temp, index: usize) -> bool {
    let status = dir.status();
    let first = status["next_actions"][0].as_str().unwrap();
    let named = first.starts_with(&format!(
        "Discovery run_index {index} failed. Before another run, send next-probe"
    ));
    let steps = status["next_actions"].to_string();
    assert_eq!(
        steps.contains("failed. Before another run"),
        named,
        "{steps}"
    );
    for status in [&status, &dir.status_with(&["--json", "--brief"])] {
        assert_eq!(
            status["completion_detail"]["next_action"], first,
            "{status}"
        );
    }
    named
}

#[test]
fn a_failed_run_is_no_next_step_when_nothing_is_left_to_measure() {
    let dir = Temp::new();
    dir.quick("sources-and-fields", &["synthetic"]);
    let empty = |query: &str| {
        if query.contains("| fieldset()") {
            json!([])
        } else {
            rows(query)
        }
    };
    let failed = answer_all(&dir, prepare(DAY, 60), empty);
    assert_eq!(failed["state"], "failed", "{failed}");
    assert!(first_step_names_failure(&dir, 0));
    dir.call(json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}));
    assert_eq!(
        answer_all(&dir, prepare(DAY, 60), rows)["state"],
        "complete"
    );
    assert!(!first_step_names_failure(&dir, 0));
}

#[test]
fn brief_refusals_keep_the_reason_of_an_action_that_takes_no_answer() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    for (max_queries, max_seconds) in [(10001, 60), (10, 0), (10, 7200)] {
        let mut run = prepare(DAY, max_queries);
        run["max_seconds"] = json!(max_seconds);
        let message = dir.refused(run, true);
        for range in ["1..10000 queries", "1..3600 seconds"] {
            assert!(message.contains(range), "{message}");
        }
    }
    dir.call(prepare(HOUR, 10));
    assert_eq!(dir.finish(dir.poll())["state"], "complete");
    let status = dir.status();
    let quiet = json!({"kind":"confirm-quiet-source","source_id":status["sources"][0]["source_id"],
        "reason":"Synthetic","reviewed_at":"2026-01-02T00:00:00Z"});
    let import = json!({"kind":"import-quiet-run",
        "proof_file":status["discovery_runs"][0]["state_path"]});
    for (action, word) in [(quiet, "import-quiet-run"), (import, "import-pack")] {
        let message = dir.refused(action, true);
        assert!(message.contains(word), "{message}");
        assert!(!message.contains("probe"), "{message}");
    }
}

#[test]
fn a_second_answer_to_the_same_search_is_called_ignored() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic-a", "synthetic-b"]);
    dir.call(prepare(HOUR, 10));
    let first = dir.poll();
    let second = dir.answer(&first, &json!({"result":[{"events":10}]}));
    // The reply above is lost, so the same command is sent again.
    let missing = dir.call(json!({"kind":"next-probe","run_index":0,"answer":{
        "probe_id":first["outstanding_probe_id"],"result_file":dir.0.join("missing.json")}}));
    let other = dir.answer(&first, &json!({"result":[{"events":0}]}));
    let repeated = dir.answer(&first, &json!({"result":[{"events":10}]}));
    for reply in [&missing["action"], &other, &repeated] {
        let step = next(reply);
        let words = "This probe already has an answer; the submitted file was ignored.";
        assert!(step.starts_with(words), "{step}");
        assert!(!step.contains("not accepted"), "{step}");
    }
    assert_eq!(repeated["state"], "probe", "{repeated}");
    assert_eq!(repeated["probe"], second["probe"]);
    assert_eq!(repeated["dispatched"], false);
    assert_eq!(repeated["settled"], false);
    assert_eq!(dir.finish(repeated)["state"], "complete");
}
