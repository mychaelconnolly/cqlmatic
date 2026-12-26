//! A next step that the tool prints must lead out of the situation it is printed for. Each test
//! here meets a dead end, follows the printed step and goes on until the work is done.
#[path = "support/cli.rs"]
mod cli_support;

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
        let output = cli_support::command_in(&self.0)
            .args(["status", "--json", "--state"])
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
    if query.contains("groupBy([#event.dataset]") {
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
    } else if query.ends_with("count(as=events)") {
        json!([{"events":10}])
    } else if query.contains("groupBy([\"user\"]") {
        json!([{"user":"synthetic","events":10}])
    } else {
        json!([{"user":"synthetic"}])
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
        reply = dir.answer(&reply, &json!({"result":rows(query)}));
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
fn an_error_that_does_not_prove_a_refused_start_is_settled_by_the_same_search() {
    for error in [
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
        for word in ["correct its cause", "exact reserved search once more"] {
            assert!(step.contains(word), "{word}: {step}");
        }
        assert_same_step_everywhere(&dir, step);
        // The reply holds that search, so nothing has to be remembered from before.
        let poll = dir.poll();
        assert_eq!(poll["outstanding_probe"], first["probe"]);
        assert!(poll.get("probe").is_none(), "{poll}");
        assert_eq!(poll["dispatched"], false);
        assert_eq!(poll["cost"]["searches"]["used"], 1);

        let settled = dir.answer(&poll, &json!({"result":[{"events":10}]}));
        assert_eq!(settled["settled"], true, "{settled}");
        dir.call(json!({"kind":"resume-discovery","run_index":0}));
        assert_eq!(dir.finish(dir.poll())["state"], "complete");
    }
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
    let stored: Value = serde_json::from_slice(&fs::read(dir.state()).unwrap()).unwrap();
    let report = dir.file(
        "settlement.json",
        &json!({"schema_version":1,"attempt_id":id,"environment":environment(),
            "session_id":"synthetic-session","arguments":stored["refresh_attempts"][0]["arguments"],
            "termination":"not-started","recorded_at":cqlmatic::discovery::timestamp(),
            "evidence":"It was never sent"}),
    );
    let settled = dir.call(json!({"kind":"settle-refresh","attempt_id":id,"evidence_file":report}));
    assert!(settled["action"].get("next_action").is_none(), "{settled}");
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
        assert!(
            matches!(output.status.code(), Some(0 | 3)),
            "{arguments:?}: {output:?}"
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn start(sources: usize) -> (Self, Value) {
        let dir = Temp::new();
        let sources: Vec<_> = (0..sources)
            .map(|index| json!({"type":format!("synthetic-{index:02}")}))
            .collect();
        let request = dir.file(
            "discover.json",
            &json!({"schema_version":1,"environment":environment(),
                "start":"2026-01-01T00:00:00Z","end":HOUR,"sources":sources,
                "depth":"sources-only","max_queries":40,"max_seconds":300}),
        );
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
    assert!(next(&stuck).contains("once more"), "{stuck}");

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
    let prepared = dir.call(prepare(HOUR, 10));
    let run = prepared["status"]["discovery_runs"][0]["state_path"].clone();
    let output = cli_support::command_in(&dir.0)
        .args(["env", "discover", "--mcp", "--state", run.as_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_names(
        next(&reply),
        "next-probe",
        &["env inventory", "--state FILE"],
    );
    assert!(!next(&reply).contains("--dispatch"), "{reply}");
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
fn brief_refusals_keep_the_reason_of_an_action_that_takes_no_answer() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic"]);
    for (max_queries, max_seconds) in [(5000, 60), (10, 0), (10, 7200)] {
        let mut run = prepare(DAY, max_queries);
        run["max_seconds"] = json!(max_seconds);
        let message = dir.refused(run, true);
        for range in ["1..1000 queries", "1..3600 seconds"] {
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
fn an_answer_that_is_already_saved_is_not_called_refused() {
    let dir = Temp::new();
    dir.quick("sources-only", &["synthetic-a", "synthetic-b"]);
    dir.call(prepare(HOUR, 10));
    let first = dir.poll();
    let second = dir.answer(&first, &json!({"result":[{"events":10}]}));
    // The reply above is lost, so the same command is sent again.
    let repeated = dir.answer(&first, &json!({"result":[{"events":10}]}));
    let step = next(&repeated);
    assert!(step.contains("already saved"), "{step}");
    assert!(!step.contains("not accepted"), "{step}");
    assert_eq!(repeated["state"], "probe", "{repeated}");
    assert_eq!(repeated["probe"], second["probe"]);
    assert_eq!(repeated["dispatched"], false);
    assert_eq!(repeated["settled"], false);
    assert_eq!(dir.finish(repeated)["state"], "complete");
}
