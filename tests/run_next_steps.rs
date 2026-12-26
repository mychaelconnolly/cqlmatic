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
        let count = if query.contains("count(field=\"#") { 0 } else { 10 };
        for index in 0..query.matches(", as=c").count() {
            row[format!("c{index}")] = json!(count);
        }
        json!([row])
    } else if query.ends_with("count(as=events)") {
        json!([{"events":10}])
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
