//! A relayed run and time: the clock, breaks and the time limit.
#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/relay_clock.rs"]
mod relay_clock;

use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Output};

/// An inventory with one relayed run, driven through the built program.
struct Relay {
    profile: cli_support::IsolatedProfile,
    checkpoint: PathBuf,
}

impl Relay {
    fn new(sources: usize, max_seconds: u64) -> Self {
        Self::with(sources, prepare(max_seconds))
    }

    fn with(sources: usize, request: Value) -> Self {
        let mut relay = Self {
            profile: cli_support::IsolatedProfile::new("relay-time"),
            checkpoint: PathBuf::new(),
        };
        let sources: Vec<_> = (0..sources)
            .map(|n| json!({"type": format!("synthetic-{n}")}))
            .collect();
        relay
            .call(json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}));
        relay.call(json!({"kind":"confirm-target",
            "environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"},
            "scope":"selected-sources","context":"Synthetic discovery target",
            "expected_sources":sources}));
        let prepared = relay.call(request);
        relay.checkpoint = prepared["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap()
            .into();
        relay
    }

    fn run(&self, action: &Value, flags: &[&str]) -> Output {
        let request = self.profile.path().join("request.json");
        fs::write(
            &request,
            json!({"schema_version":1,"action":action}).to_string(),
        )
        .unwrap();
        self.profile
            .command()
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.profile.path().join("workflow/state.json"))
            .arg("--request")
            .arg(request)
            .args(flags)
            .output()
            .unwrap()
    }

    fn call(&self, action: Value) -> Value {
        let output = self.run(&action, &[]);
        assert!(output.status.success(), "{action}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn next(&self) -> Value {
        self.call(json!({"kind":"next-probe"}))["action"].clone()
    }

    /// Hand back a count of ten events for this search.
    fn answer(&self, reply: &Value) -> Value {
        let file = self.profile.path().join("answer.json");
        fs::write(&file, r#"{"result":[{"events":10}]}"#).unwrap();
        self.call(json!({"kind":"next-probe","answer":{
            "probe_id":reply["probe"]["probe_id"],"result_file":file}}))["action"]
            .clone()
    }

    /// Hand back this body for this search with discovery-step.
    fn step(&self, reply: &Value, body: &Value) -> Value {
        let file = self.profile.path().join("step.json");
        fs::write(&file, body.to_string()).unwrap();
        self.call(json!({"kind":"discovery-step","answers":[{
            "probe_id":reply["probe"]["probe_id"],"result_file":file}]}))["action"]
            .clone()
    }

    fn poll(&self) -> Value {
        self.call(json!({"kind":"discovery-step","answers":[]}))["action"].clone()
    }

    fn pause(&self) -> Value {
        self.call(json!({"kind":"pause-discovery"}))["action"]["relay"].clone()
    }

    fn resume(&self, max_seconds: u64) -> Value {
        self.call(json!({"kind":"resume-discovery","max_seconds":max_seconds}))["action"].clone()
    }

    /// The error of a request that is refused. It must leave the saved run alone.
    fn refused(&self, action: Value) -> Value {
        let before = fs::read(&self.checkpoint).unwrap();
        let output = self.run(&action, &[]);
        assert_eq!(output.status.code(), Some(2), "{action}: {output:?}");
        assert_eq!(fs::read(&self.checkpoint).unwrap(), before, "{action}");
        serde_json::from_slice(&output.stderr).unwrap()
    }

    /// Answer every search that is still open. Returns the last reply.
    fn finish(&self) -> Value {
        let mut reply = self.next();
        while reply["state"] == "probe" {
            reply = self.answer(&reply);
        }
        reply
    }

    fn answers(&self) -> usize {
        self.saved()["answers"].as_object().unwrap().len()
    }

    fn saved(&self) -> Value {
        serde_json::from_slice(&fs::read(&self.checkpoint).unwrap()).unwrap()
    }

    fn let_time_pass(&self, seconds: i64) {
        relay_clock::let_time_pass(&self.checkpoint, seconds);
    }
}

const MORE_TIME: &str = "Submit resume-discovery with run_index=0 and max_seconds, 1 to 3600, to give this run more time. It keeps its answers.";
const HOURS: i64 = 9 * 3600;

/// The reply says that the time is over, how much was used, what is saved and what to do next.
fn assert_out_of_time(action: &Value, answers: &str) {
    assert_time_limit(action, answers);
    assert_eq!(action["next_action"], MORE_TIME, "{action}");
}

/// The same without what to do next.
fn assert_time_limit(action: &Value, answers: &str) {
    let relay = &action["relay"];
    let (state, diagnostics) = if relay.is_object() {
        (&relay["status"], &relay["diagnostics"])
    } else {
        (&action["state"], &action["diagnostics"])
    };
    assert_eq!(state, "paused", "{action}");
    let notice = diagnostics
        .as_array()
        .unwrap()
        .iter()
        .rfind(|d| d["code"] == "MCP_DEADLINE")
        .unwrap_or_else(|| panic!("{action}"));
    let message = notice["message"].as_str().unwrap();
    assert!(
        message.starts_with("Discovery time limit reached: "),
        "{message}"
    );
    assert!(message.contains(answers), "{message}");
}

fn timeout() -> Value {
    serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap()
}

fn prepare(max_seconds: u64) -> Value {
    json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z",
        "max_queries":12,"max_seconds":max_seconds})
}

#[test]
fn a_relayed_run_goes_on_after_the_clock_was_set_back() {
    let relay = Relay::new(3, 120);
    let first = relay.next();
    relay.let_time_pass(-3600);
    let second = relay.answer(&first);
    assert_eq!(second["cost"]["searches"]["used"], 2, "{second}");
    relay.let_time_pass(-3600);
    let paused = relay.call(json!({"kind":"pause-discovery"}))["action"]["relay"].clone();
    assert_eq!(paused["status"], "cancel-requested", "{paused}");
    assert_eq!(relay.answer(&second)["state"], "paused");
    relay.let_time_pass(-3600);
    relay.call(json!({"kind":"resume-discovery"}));
    let third = relay.next();
    assert_eq!(relay.answer(&third)["state"], "complete");
}

#[test]
fn an_old_report_does_not_settle_the_next_attempt_after_the_clock_was_set_back() {
    let relay = Relay::new(2, 3600);
    relay.let_time_pass(-3600);
    let settle = |report: &Value| {
        let file = relay.profile.path().join("report.json");
        fs::write(&file, report.to_string()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        json!({"kind":"settle-cancelled-discovery","probe_id":report["probe_id"],
            "evidence_file":file})
    };
    let reserve = || {
        relay.next();
        let mut report = relay.next()["cancellation_report"].clone();
        report["outcome"] = json!("cancelled");
        report["cleanup"] = json!("confirmed");
        report["caller_assertion"] = json!("exact-host-attempt-terminal-cleanup");
        report
    };
    let first = reserve();
    relay.call(settle(&first));
    relay.call(json!({"kind":"resume-discovery"}));
    let second = reserve();
    assert_eq!(first["probe_id"], second["probe_id"]);
    let error = relay.refused(settle(&first));
    assert_eq!(error["code"], "MCP_CLEANUP_EVIDENCE", "{error}");
    relay.call(settle(&second));
}

#[test]
fn an_answer_that_comes_after_the_time_limit_is_kept() {
    let relay = Relay::new(3, 120);
    let first = relay.next();
    let second = relay.answer(&first);
    relay.let_time_pass(HOURS);
    let late = relay.answer(&second);
    assert_out_of_time(&late, "All 2 answers are saved.");
    let message = late["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains("324"), "{message}");
    assert!(message.contains(" of 120 seconds used."), "{message}");
    assert_eq!(late["settled"], true);
    assert_eq!(relay.answers(), 2);

    // No later call hands out a search or ends the run.
    for reply in [relay.next(), relay.poll(), relay.next()] {
        assert_out_of_time(&reply, "All 2 answers are saved.");
        assert_eq!(relay.saved()["session"]["attempts"][2], Value::Null);
    }
    let error = relay.refused(json!({"kind":"resume-discovery"}));
    assert_eq!(error["code"], "MCP_DEADLINE");
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("All 2 answers are saved."), "{message}");
    assert!(message.ends_with(MORE_TIME), "{message}");

    // More time goes on with the third search.
    let resumed = relay.resume(60);
    assert_eq!(resumed["relay"]["status"], "needs-probes", "{resumed}");
    assert_eq!(resumed["relay"]["answered"], 2);
    let done = relay.finish();
    assert_eq!(done["state"], "complete", "{done}");
    assert_eq!(done["cost"]["searches"]["used"], 3);
}

#[test]
fn a_pause_beside_an_outstanding_search_keeps_its_late_answer() {
    let relay = Relay::new(3, 120);
    let first = relay.next();
    assert_eq!(relay.pause()["status"], "cancel-requested");
    relay.let_time_pass(HOURS);
    let late = relay.answer(&first);
    assert_out_of_time(&late, "1 answer is saved.");
    relay.resume(3600);
    let done = relay.finish();
    assert_eq!(done["state"], "complete", "{done}");
    assert_eq!(done["cost"]["searches"]["used"], 3);
}

#[test]
fn no_search_is_handed_out_after_the_time_limit() {
    let relay = Relay::new(3, 120);
    relay.let_time_pass(HOURS);
    assert_out_of_time(&relay.next(), "No answer is saved yet.");
    assert_eq!(relay.saved()["session"]["attempts"], json!([]));

    // The new time has a limit too, and can be given again.
    relay.resume(60);
    let first = relay.next();
    assert_eq!(first["state"], "probe", "{first}");
    relay.let_time_pass(61);
    let late = relay.answer(&first);
    assert_out_of_time(&late, "1 answer is saved.");
    let message = late["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains(" of 60 seconds used."), "{message}");
    // A break does not count against the time that follows it.
    relay.let_time_pass(HOURS);
    relay.resume(60);
    relay.let_time_pass(50);
    assert_eq!(relay.next()["state"], "probe");
}

#[test]
fn the_last_answer_completes_the_run_after_the_time_limit() {
    for paused in [false, true] {
        let relay = Relay::new(2, 120);
        let first = relay.next();
        let last = relay.answer(&first);
        if paused {
            relay.pause();
        }
        relay.let_time_pass(HOURS);
        let mut done = relay.answer(&last);
        if paused {
            // Nothing is left to search, so the run needs no more time.
            assert_eq!(done["state"], "paused", "{done}");
            assert_eq!(done["diagnostics"], Value::Null, "{done}");
            assert!(
                done["next_action"]
                    .as_str()
                    .unwrap()
                    .contains("Submit resume-discovery with run_index=0 to"),
                "{done}"
            );
            relay.call(json!({"kind":"resume-discovery"}));
            done = relay.next();
        }
        assert_eq!(done["state"], "complete", "{done}");
        assert_eq!(done["cost"]["searches"]["used"], 2);
    }
}

#[test]
fn a_last_zero_ends_the_run_before_more_time_or_searches_are_asked_for() {
    for (max_queries, paused) in [(3, false), (3, true), (1, true)] {
        let mut request = prepare(120);
        request["max_queries"] = json!(max_queries);
        let relay = Relay::with(1, request);
        let only = relay.next();
        if paused {
            relay.pause();
        }
        relay.let_time_pass(HOURS);
        let file = relay.profile.path().join("zero.json");
        fs::write(&file, r#"{"result":[{"events":0}]}"#).unwrap();
        let ended = relay.call(json!({"kind":"next-probe","answer":{
            "probe_id":only["probe"]["probe_id"],"result_file":file}}))["action"]
            .clone();
        assert_eq!(ended["settled"], true, "{ended}");
        assert_eq!(ended["state"], "failed", "{ended}");
        let diagnostics = ended["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1, "{ended}");
        assert_eq!(
            diagnostics[0]["message"],
            "Every selected source had zero events in the window."
        );
    }
}

#[test]
fn a_search_that_failed_after_the_time_limit_pauses_the_run() {
    let relay = Relay::new(3, 120);
    let first = relay.next();
    let second = relay.answer(&first);
    relay.let_time_pass(HOURS);
    let ended = relay.step(&second, &timeout());
    assert_time_limit(&ended, "1 answer is saved.");
    assert_eq!(
        ended["next_action"],
        "The last search of run_index=0 timed out. Submit prepare-discovery with a shorter window: start, end and max_seconds, plus the source_ids and field options of this run. Keep the user's max_queries if they set one. Otherwise omit it to size the new run automatically. To try the same search once more first, submit resume-discovery with run_index=0 and max_seconds, 1 to 3600."
    );
    let codes: Vec<_> = ended["relay"]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap())
        .collect();
    assert_eq!(
        codes,
        ["MCP_DEADLINE", "DISCOVERY_ATTEMPT_ENDED", "MCP_DEADLINE"]
    );
    relay.resume(120);
    let done = relay.finish();
    assert_eq!(done["state"], "complete", "{done}");
    // The search that timed out stays charged and was made again.
    assert_eq!(done["cost"]["searches"]["used"], 4);
}

#[test]
fn more_time_gives_no_more_searches() {
    let mut request = prepare(120);
    request["max_queries"] = json!(3);
    let relay = Relay::with(3, request);
    let first = relay.next();
    // The search that timed out stays charged, so one source has no search left.
    relay.step(&first, &timeout());
    relay.resume(120);
    let second = relay.next();
    let third = relay.answer(&second);
    relay.let_time_pass(HOURS);
    let ended = relay.answer(&third);
    assert_eq!(ended["state"], "failed", "{ended}");
    assert_eq!(
        ended["diagnostics"][0]["message"],
        "Discovery search budget exhausted."
    );
    let resumed = relay.resume(3600);
    assert_eq!(resumed["relay"]["status"], "failed", "{resumed}");
}

#[test]
fn more_time_is_1_to_3600_seconds_and_waits_for_the_outstanding_search() {
    let relay = Relay::new(3, 120);
    let first = relay.next();
    let error = relay.refused(json!({"kind":"resume-discovery","max_seconds":60}));
    assert_eq!(error["code"], "DISCOVERY_CLEANUP_PENDING", "{error}");
    relay.let_time_pass(HOURS);
    relay.answer(&first);
    for seconds in [0, 3601] {
        let error = relay.refused(json!({"kind":"resume-discovery","max_seconds":seconds}));
        let message = error["message"].as_str().unwrap();
        assert!(message.contains("1 to 3600"), "{message}");
    }
    relay.resume(3600);
    assert_eq!(relay.finish()["state"], "complete");
}

#[test]
fn brief_output_tells_the_time_limit_of_the_run_from_a_search_that_timed_out() {
    let relay = Relay::new(3, 120);
    let first = relay.poll()["relay"]["probes"][0]["probe_id"].clone();
    relay.let_time_pass(HOURS);
    let brief = |action: Value| {
        let output = relay.run(&action, &["--brief"]);
        assert_eq!(output.status.code(), Some(2), "{action}: {output:?}");
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], "MCP_DEADLINE", "{error}");
        let message = error["message"].as_str().unwrap().to_owned();
        assert!(
            message.starts_with("Discovery time limit reached: "),
            "{message}"
        );
        assert!(message.ends_with(MORE_TIME), "{message}");
    };
    brief(json!({"kind":"dispatch-discovery","probe_id":first}));
    relay.next();
    brief(json!({"kind":"resume-discovery"}));

    // The wording for a search that timed out stays.
    relay.resume(120);
    let search = relay.next();
    let file = relay.profile.path().join("timeout.json");
    fs::write(&file, timeout().to_string()).unwrap();
    let output = relay.run(
        &json!({"kind":"discovery-step","answers":[{
            "probe_id":search["probe"]["probe_id"],"result_file":file}]}),
        &["--brief"],
    );
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        reply["action"]["diagnostics"][0]["message"], "The search response reports a timeout.",
        "{reply}"
    );
}

#[test]
fn an_open_search_comes_before_more_time() {
    let relay = Relay::new(1, 120);
    let only = relay.next();
    relay.let_time_pass(HOURS);
    let late = relay.next();
    assert_eq!(late["outstanding_probe_id"], only["probe"]["probe_id"]);
    assert_eq!(
        late["next_action"],
        "The time limit of run_index=0 has passed, so its reserved probe is not handed out again. If the search ran, submit its saved original result as answer with run_index=0. If it never started, do not run it now. Save cancellation_report with outcome \"not-started\", recorded_at and evidence, and submit settle-cancelled-discovery with probe_id, evidence_file and run_index=0. The answers are kept. If searches are left after that, submit resume-discovery with run_index=0 and max_seconds, 1 to 3600, to give this run more time."
    );
    // It was the last search, so the run ends without more time.
    assert_eq!(relay.answer(&only)["state"], "complete");
}

#[test]
fn status_names_the_run_that_needs_more_time() {
    let relay = Relay::new(2, 120);
    let first = relay.next();
    let steps = || {
        let output = relay
            .profile
            .command()
            .args(["status", "--json", "--summary", "--state"])
            .arg(relay.profile.path().join("workflow/state.json"))
            .output()
            .unwrap();
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        status["next_actions"][0].as_str().unwrap().to_owned()
    };
    relay.let_time_pass(HOURS);
    relay.answer(&first);
    assert_eq!(
        steps(),
        "Expected sources need measurements. Discovery run_index 0 is paused at its time limit. Submit resume-discovery with run_index=0 and max_seconds, 1 to 3600, to give this run more time, or use prepare-discovery for other sources. Then relay with next-probe."
    );
    relay.resume(120);
    relay.pause();
    // A run with time left goes on without more.
    assert_eq!(
        steps(),
        "Expected sources need measurements. Resume a paused run with resume-discovery or use prepare-discovery, then relay with next-probe."
    );
}

#[test]
fn an_identical_new_run_is_refused_while_the_paused_run_can_go_on() {
    let relay = Relay::new(3, 120);
    let first = relay.next();
    relay.let_time_pass(HOURS);
    relay.answer(&first);
    let error = relay.refused(prepare(120));
    let message = error["message"].as_str().unwrap();
    assert!(
        message.contains("resume-discovery with run_index 0 and max_seconds, 1 to 3600,"),
        "{message}"
    );
}

#[test]
fn preparing_a_run_says_when_its_searches_do_not_fit_into_its_time() {
    // Three searches take 60 seconds at 20 seconds each.
    for (max_seconds, fits) in [(60, true), (59, false)] {
        let relay = Relay::new(3, 120);
        let mut request = prepare(max_seconds);
        request["max_queries"] = json!(13);
        relay.call(json!({"kind":"pause-discovery"}));
        for flags in [&[][..], &["--brief"]] {
            let output = relay.run(&request, flags);
            assert!(output.status.success(), "{output:?}");
            let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
            let action = &reply["action"];
            let notices = if flags.is_empty() {
                &action["relay"]["diagnostics"]
            } else {
                &action["diagnostics"]
            };
            let notice = json!([{"code":"DISCOVERY_TIME_ESTIMATE","severity":"warning","message":
                "This run takes up to 3 searches. At 15 to 20 seconds each that is about 45 to 60 seconds, and max_seconds allows 59. When the time is over, the run pauses, keeps its answers and waits for more time."}]);
            if fits {
                assert!(
                    notices.as_array().is_none_or(|notices| notices.is_empty()),
                    "{reply}"
                );
            } else {
                assert_eq!(notices, &notice, "{reply}");
            }
            // The next request must differ from this one, which is not finished.
            relay.call(json!({"kind":"pause-discovery"}));
            request["max_queries"] = json!(14);
        }
    }
}

#[test]
fn preparing_a_run_says_when_it_may_need_more_searches_than_its_limit() {
    let relay = Relay::new(2, 3600);
    relay.call(json!({"kind":"pause-discovery"}));
    relay.call(
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-and-fields"}),
    );
    // These two sources take at most 24 searches each.
    for (limit, flags) in [
        (46, &[][..]),
        (47, &["--brief"]),
        (48, &[]),
        (49, &["--brief"]),
    ] {
        let mut request = prepare(3600);
        request["max_queries"] = json!(limit);
        let output = relay.run(&request, flags);
        assert!(output.status.success(), "{output:?}");
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        let action = &reply["action"];
        let notices = if flags.is_empty() {
            &action["relay"]["diagnostics"]
        } else {
            &action["diagnostics"]
        };
        if limit < 48 {
            let message = format!(
                "This run may need up to 48 searches, and max_queries allows {limit}. If it needs more, the run fails and cannot resume. It sends only the searches that it needs. To narrow the selection, pause the run before its first search and prepare it again with fewer sources. Keep any limit the user set."
            );
            assert_eq!(
                notices,
                &json!([{"code":"DISCOVERY_SEARCH_ESTIMATE","severity":"warning","message":message}]),
                "{reply}"
            );
        } else {
            assert!(
                notices.as_array().is_none_or(|notices| notices.is_empty()),
                "{reply}"
            );
        }
        // The next run needs this one to be paused, as the message says.
        relay.call(json!({"kind":"pause-discovery"}));
    }
    // Estimates can exceed the former ceiling or even the current one.
    let mut request = prepare(3600);
    request["max_queries"] = json!(1000);
    let relay = Relay::with(42, request.clone());
    relay.call(json!({"kind":"pause-discovery"}));
    relay.call(
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-and-fields"}),
    );
    request["max_queries"] = json!(999);
    let reply = relay.call(request);
    let notice = &reply["action"]["relay"]["diagnostics"][0];
    let message = notice["message"].as_str().unwrap();
    assert!(message.contains("up to 1008 searches"), "{message}");
    assert!(
        message.contains("pause the run before its first search")
            && message.ends_with("Keep any limit the user set."),
        "{message}"
    );
    relay.call(json!({"kind":"pause-discovery"}));
    relay.call(json!({"kind":"set-discovery-mode","mode":"full"}));
    let mut large = prepare(3600);
    large["max_queries"] = json!(10000);
    large["value_fields"] = json!((0..30).map(|i| format!("v{i}")).collect::<Vec<_>>());
    let reply = relay.call(large);
    let message = reply["action"]["relay"]["diagnostics"][0]["message"]
        .as_str()
        .unwrap();
    assert!(
        message.ends_with("prepare it again with fewer sources. Keep any limit the user set."),
        "{message}"
    );
}

#[test]
fn the_cost_shows_the_time_used_and_left() {
    let relay = Relay::new(3, 120);
    let first = relay.next();
    relay.let_time_pass(45);
    let time = |action: &Value, allowed: u64, used: u64| {
        let cost = if action["relay"].is_object() {
            &action["relay"]["cost"]
        } else {
            &action["cost"]
        };
        let time = &cost["time"];
        assert_eq!(time["limit_seconds"], allowed, "{cost}");
        let spent = time["used_seconds"]
            .as_u64()
            .unwrap_or_else(|| panic!("{cost}"));
        // The commands of this test take some seconds too.
        assert!((used..used + 30).contains(&spent), "{cost}");
        assert_eq!(
            time["left_seconds"],
            allowed.saturating_sub(spent),
            "{cost}"
        );
    };
    time(&relay.next(), 120, 45);
    time(&relay.poll(), 120, 45);
    let brief = relay.run(&json!({"kind":"next-probe"}), &["--brief"]);
    let brief: Value = serde_json::from_slice(&brief.stdout).unwrap();
    time(&brief["action"], 120, 45);
    let brief = relay.run(&json!({"kind":"discovery-step","answers":[]}), &["--brief"]);
    let brief: Value = serde_json::from_slice(&brief.stdout).unwrap();
    time(&brief["action"], 120, 45);

    relay.let_time_pass(HOURS);
    time(&relay.answer(&first), 120, 9 * 3600 + 45);
    // The time of a paused run stands still, and a resume starts to count again.
    relay.let_time_pass(HOURS);
    time(&relay.next(), 120, 9 * 3600 + 45);
    time(&relay.resume(60), 60, 0);
}

#[test]
fn a_pause_beside_an_outstanding_search_says_that_the_time_goes_on() {
    let relay = Relay::new(3, 120);
    relay.next();
    let paused = relay.pause();
    let expected = "The run's time goes on until you submit the answer of this search. The answer is kept after the time limit too.";
    let brief = relay.run(&json!({"kind":"pause-discovery"}), &["--brief"]);
    let brief: Value = serde_json::from_slice(&brief.stdout).unwrap();
    for diagnostics in [
        &paused["diagnostics"],
        &brief["action"]["diagnostics"],
        &relay.next()["diagnostics"],
    ] {
        assert_eq!(diagnostics[0]["code"], "DISCOVERY_CANCEL_REQUESTED");
        let message = diagnostics[0]["message"].as_str().unwrap();
        assert!(message.contains(expected), "{message}");
    }
}

/// The exit code and the reply or the error of one `env discover --mcp` command.
fn standalone(profile: &cli_support::IsolatedProfile, arguments: &[&str]) -> (i32, Value) {
    let output = profile
        .command()
        .current_dir(profile.path())
        .args(["env", "discover", "--mcp", "--state", "relay.json"])
        .args(arguments)
        .output()
        .unwrap();
    let text = [output.stdout.as_slice(), &output.stderr].concat();
    let reply =
        serde_json::from_slice(&text).unwrap_or_else(|_| panic!("{arguments:?}: {output:?}"));
    (output.status.code().unwrap(), reply)
}

#[test]
fn a_standalone_relay_follows_the_same_time_limit() {
    let profile = cli_support::IsolatedProfile::new("relay-time-standalone");
    let path = |name: &str| profile.path().join(name);
    fs::write(
        path("request.json"),
        json!({"schema_version":1,
            "environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"},
            "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z",
            "sources":[{"type":"synthetic-0"},{"type":"synthetic-1"}],
            "depth":"sources-only","max_queries":12,"max_seconds":120})
        .to_string(),
    )
    .unwrap();
    fs::write(path("answer.json"), r#"{"result":[{"events":10}]}"#).unwrap();
    let run = |arguments: &[&str]| standalone(&profile, arguments);
    let files = ["--pack", "pack.json", "--receipt", "receipt.json"];
    let (_, ready) = run(&[&["--request", "request.json"][..], &files].concat());
    let id = ready["probes"][0]["probe_id"].as_str().unwrap().to_owned();
    run(&["--dispatch", &id]);
    let relay = Relay {
        checkpoint: path("relay.json"),
        profile,
    };
    relay.let_time_pass(HOURS);
    let run = |arguments: &[&str]| standalone(&relay.profile, arguments);
    // The open search comes before more time.
    let (code, open) = run(&[]);
    assert_eq!((code, &open["status"]), (3, &json!("needs-probes")));
    let message = open["diagnostics"][0]["message"].as_str().unwrap();
    assert!(
        message.ends_with(&format!(
            " No answer is saved yet. Search {id} is still open. If it ran, submit its result with --answer {id}=FILE. If it never started, do not run it now. Report that with --settle-cancelled {id}=FILE. If searches are left after that, run cqlmatic env discover --mcp --state FILE --resume --max-seconds SECONDS with 1 to 3600 seconds to give the run more time."
        )),
        "{message}"
    );
    let (code, late) = run(&["--answer", &format!("{id}=answer.json")]);
    assert_eq!((code, &late["status"]), (3, &json!("paused")), "{late}");
    let message = late["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains("1 answer is saved."), "{message}");
    assert!(
        message.contains("--resume --max-seconds SECONDS"),
        "{message}"
    );
    let (code, error) = run(&["--resume"]);
    assert_eq!((code, &error["code"]), (2, &json!("MCP_DEADLINE")));
    let (code, resumed) = run(&["--resume", "--max-seconds", "60"]);
    assert_eq!((code, &resumed["answered"]), (3, &json!(1)), "{resumed}");
    let id = resumed["probes"][0]["probe_id"].as_str().unwrap();
    run(&["--dispatch", id]);
    let (code, done) = run(&["--answer", &format!("{id}=answer.json")]);
    assert_eq!((code, &done["status"]), (0, &json!("complete")), "{done}");
}
