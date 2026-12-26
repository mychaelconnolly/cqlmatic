#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Cloud, EnvironmentId},
    environment::{Pack, PackData},
    storage::Writer,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

const SERVER: &str = "synthetic-server";
const OLD: &str = "#repo=synthetic_repo #type=old-parser | head(5)";
const NEW: &str = "#repo=synthetic_repo #type=new-parser | head(5)";

/// A profile whose path has a space and letters outside ASCII.
struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic switch Größe {}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(fs::canonicalize(path).map(plain).unwrap())
    }

    fn default_state(&self) -> PathBuf {
        ["data", "cqlmatic", "inventory", "state.json"]
            .iter()
            .fold(self.0.clone(), |path, part| path.join(part))
    }

    /// The file that holds the choice, beside the default state file.
    fn choice(&self) -> PathBuf {
        self.default_state()
            .with_file_name("state.json.replaced-by")
    }

    fn new_state(&self) -> PathBuf {
        self.0.join("neue Übersicht").join("zustand é.json")
    }

    /// `data` is the folder of this home that holds application data.
    fn isolate<'a>(&self, command: &'a mut Command, data: &str) -> &'a mut Command {
        cli_support::isolate(command, &self.0)
            .current_dir(&self.0)
            .env("LOCALAPPDATA", self.0.join(data))
            .env("XDG_DATA_HOME", self.0.join(data))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
    }

    fn run(&self, args: &[&str]) -> Output {
        self.send(args, "")
    }

    fn send(&self, args: &[&str], input: &str) -> Output {
        self.send_in("data", args, input)
    }

    fn send_in(&self, data: &str, args: &[&str], input: &str) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
        self.isolate(&mut command, data).args(args);
        pipe(&mut command, input)
    }

    fn json(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{args:?}: {output:?}"))
    }

    fn act_with(&self, state: Option<&Path>, action: Value, flags: &[&str]) -> Output {
        let mut args = vec!["env", "inventory", "--request", "-"];
        args.extend(flags);
        if let Some(state) = state {
            args.extend(["--state", state.to_str().unwrap()]);
        }
        self.send(
            &args,
            &json!({"schema_version":1,"action":action}).to_string(),
        )
    }

    fn act(&self, state: Option<&Path>, action: Value) -> Value {
        let output = self.act_with(state, action, &["--json"]);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn refused(&self, state: Option<&Path>, action: Value) -> String {
        refusal(&self.act_with(state, action, &["--json"]))
    }

    fn confirm(&self, state: Option<&Path>, view: &str, types: &[&str]) {
        self.act(state, confirm(environment(view), types));
    }

    /// An inventory with a confirmed target and an active map of `types`.
    fn build(&self, state: Option<&Path>, view: &str, types: &[&str]) {
        self.build_for(state, environment(view), types);
    }

    fn build_for(&self, state: Option<&Path>, environment: EnvironmentId, types: &[&str]) {
        self.act(state, confirm(environment.clone(), types));
        let pack = self.0.join(format!("{}.pack.json", types.join("-")));
        Writer::acquire(&pack)
            .unwrap()
            .commit(&map(environment, types))
            .unwrap();
        self.act(
            state,
            json!({"kind":"import-pack","mode":"update","pack_file":pack}),
        );
    }

    fn install_hooks(&self) {
        let output = self.run(&[
            "env",
            "capture",
            "--client",
            "claude-code",
            "--server",
            SERVER,
            "--install",
        ]);
        assert!(output.status.success(), "{output:?}");
    }

    fn settings(&self) -> Vec<u8> {
        fs::read(self.0.join(".claude/settings.json")).unwrap()
    }

    /// Runs the installed command for `event` as the client does.
    fn hook(&self, event: &str, payload: Value) -> Output {
        self.hook_in("data", event, payload)
    }

    fn hook_in(&self, data: &str, event: &str, payload: Value) -> Output {
        let settings: Value = serde_json::from_slice(&self.settings()).unwrap();
        let command = settings["hooks"][event][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        #[cfg(unix)]
        let mut shell = {
            let mut shell = Command::new("/bin/sh");
            shell.args(["-c", command]);
            shell
        };
        #[cfg(windows)]
        let mut shell = {
            let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
            let mut shell =
                Command::new(root.join("System32/WindowsPowerShell/v1.0/powershell.exe"));
            shell
                .args(["-NoProfile", "-NonInteractive", "-Command"])
                .arg("& ([ScriptBlock]::Create($env:CQLMATIC_TEST_HOOK))")
                .env("CQLMATIC_TEST_HOOK", command);
            shell
        };
        pipe(self.isolate(&mut shell, data), &payload.to_string())
    }

    fn guard(&self, query: &str) -> Output {
        self.hook("PreToolUse", search("PreToolUse", query))
    }

    /// The hook check for the default state file, with the application data in `data`.
    fn check_hooks(&self, data: &str, flags: &[&str]) -> String {
        let default = self.default_state();
        let mut args = vec!["env", "capture", "--client", "claude-code"];
        args.extend(["--server", SERVER, "--state", default.to_str().unwrap()]);
        args.push("--check");
        args.extend(flags);
        String::from_utf8(self.send_in(data, &args, "").stdout).unwrap()
    }

    /// What each command that reads the default inventory answers.
    fn answers(&self) -> Vec<(String, Output)> {
        let default = self.default_state();
        let default = default.to_str().unwrap();
        let assess = self.0.join("assess.json");
        fs::write(
            &assess,
            json!({"schema_version":1,
                "query":"#repo=synthetic_repo #type=new-parser | groupBy([user], limit=10)",
                "result":{"result":[{"user":"example","_count":1}]}})
            .to_string(),
        )
        .unwrap();
        let generate = self.0.join("generate.json");
        fs::write(
            &generate,
            json!({"schema_version":1,"input":{"mode":"plan","plan":{
                "source":{"repo":"synthetic_repo","type":"new-parser"},
                "filters":[{"op":"exists","field":"user"}]}}})
            .to_string(),
        )
        .unwrap();
        let mut answers: Vec<_> = [
            vec!["status"],
            vec!["status", "--json"],
            vec!["status", "--json", "--summary"],
            vec!["status", "--json", "--brief"],
            vec!["status", "--json", "--state", default],
            vec!["status", "--connections"],
            vec!["env", "inventory", "--json"],
            vec!["env", "inventory", "--json", "--summary"],
            vec!["env", "inventory", "--json", "--brief"],
            vec!["env", "inspect", "--summary"],
            vec!["check", OLD, "--json"],
            vec!["check", NEW, "--json"],
            vec!["check", NEW, "--json", "--inventory-state", default],
            vec![
                "generate",
                "--json",
                "--request",
                generate.to_str().unwrap(),
            ],
            vec!["assess", "--json", "--request", assess.to_str().unwrap()],
        ]
        .iter()
        .map(|args| (args.join(" "), self.run(args)))
        .collect();
        for query in [OLD, NEW] {
            answers.push((format!("guard {query}"), self.guard(query)));
        }
        answers
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `canonicalize` returns a verbatim path on Windows, which people do not type.
fn plain(path: PathBuf) -> PathBuf {
    path.to_str()
        .and_then(|text| text.strip_prefix(r"\\?\"))
        .map(PathBuf::from)
        .unwrap_or(path)
}

fn pipe(command: &mut Command, input: &str) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that needs no input may already have finished.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn refusal(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    diagnostic["message"].as_str().unwrap().to_owned()
}

fn environment(view: &str) -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: view.into(),
    }
}

fn confirm(environment: EnvironmentId, types: &[&str]) -> Value {
    json!({"kind":"confirm-target","environment":environment,"scope":"selected-sources",
        "context":"Synthetic target","expected_sources":types.iter()
            .map(|type_| json!({"repo":"synthetic_repo","type":type_})).collect::<Vec<_>>()})
}

fn map(environment: EnvironmentId, types: &[&str]) -> Pack {
    let date = "2026-12-01T00:00:00Z";
    Pack::new(
        environment,
        date.into(),
        PackData {
            sources: types
                .iter()
                .map(|type_| {
                    json!({"id":format!("env:source:{type_}"),"kind":"source","name":type_,
                    "selectors":{"repo":"synthetic_repo","type":type_},
                    "inventory_status":"observed-only","evidence":{"observed":true},
                    "provenance_ids":["prov:sample"]})
                })
                .collect(),
            fields: types
                .iter()
                .map(|type_| {
                    json!({"id":format!("env:field:{type_}:user"),
                    "source_id":format!("env:source:{type_}"),"path":"user","data_type":"string",
                    "is_tag":false,"evidence_kind":"observed",
                    "coverage":{"observed":true,"rate":0.5},"provenance_ids":["prov:sample"]})
                })
                .collect(),
            provenance: vec![json!({"id":"prov:sample","source_type":"ngsiem-api",
                "canonical_source":"Synthetic source measurement","retrieved_at":date,
                "redaction_status":"none","coverage_status":"complete"})],
            ..PackData::default()
        },
    )
    .unwrap()
}

fn search(event: &str, query: &str) -> Value {
    json!({"hook_event_name":event,"tool_name":format!("mcp__{SERVER}__falcon_search_ngsiem"),
        "tool_input":{"repository":"search-all","query_string":query,
            "start":"2026-12-10T00:00:00Z","end":"2026-12-10T01:00:00Z"},
        "tool_response":json!({"result":[{"user":"example"}],
            "trace_id":"00000000-0000-0000-0000-000000000000"}).to_string()})
}

/// A capture of `NEW` into `state` that goes on until the writer is dropped.
fn running_capture(state: &Path) -> Writer {
    let marker = PathBuf::from(format!("{}.capture-feedback", state.display()))
        .join("in-flight/synthetic-live-marker.json");
    let writer = Writer::acquire(&marker).unwrap();
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    writer
        .commit_bytes(
            json!({"schema_version":1,"id":"synthetic-live-marker","pid":std::process::id(),
                "started_at":cqlmatic::discovery::timestamp(),
                "started_epoch_ms":started.as_millis() as u64,"locked":true,
                "repository":"search-all","query_sha256":cqlmatic::sha256_hex(NEW.as_bytes()),
                "sources":[{"repo":"synthetic_repo","type":"new-parser","event":null}],
                "is_probe":false,"state_updated_at":"2026-01-01T00:00:00Z",
                "state_captured_count":0})
            .to_string()
            .as_bytes(),
            8_192,
        )
        .unwrap();
    writer
}

/// Runs a check beside a running capture, and `change` while the check waits. On a busy machine the
/// check can stop waiting first. It says so, and after `undo` the attempt is repeated.
fn check_during_a_capture(
    home: &Home,
    state: &Path,
    args: &[&str],
    change: impl Fn(),
    undo: impl Fn(),
) -> Value {
    for attempt in 1.. {
        let capture = running_capture(state);
        let checked = std::thread::scope(|scope| {
            let check = scope.spawn(|| home.json(args));
            std::thread::sleep(std::time::Duration::from_millis(400));
            change();
            drop(capture);
            check.join().unwrap()
        });
        if attempt == 5 || !checked.to_string().contains("CQL_CAPTURE_PENDING") {
            return checked;
        }
        undo();
    }
    unreachable!("the last attempt returns its answer")
}

fn make_default() -> Value {
    json!({"kind":"make-default"})
}

fn restore_default() -> Value {
    json!({"kind":"restore-default"})
}

fn assert_same(before: &[(String, Output)], after: &[(String, Output)]) {
    for ((name, before), (_, after)) in before.iter().zip(after) {
        assert_eq!(before.status, after.status, "{name}");
        assert_eq!(
            String::from_utf8_lossy(&before.stdout),
            String::from_utf8_lossy(&after.stdout),
            "{name}"
        );
        assert_eq!(before.stderr, after.stderr, "{name}");
    }
}

#[test]
fn one_switch_moves_every_reader_and_one_switch_back_restores_the_old_answers() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.install_hooks();
    let settings = home.settings();
    // The first check of an unmapped source records it as pending work.
    home.answers();
    let before = home.answers();
    let old_file = fs::read(&default).unwrap();
    let answer = |answers: &[(String, Output)], name: &str| {
        let (_, output) = answers.iter().find(|(found, _)| found == name).unwrap();
        String::from_utf8(output.stdout.clone()).unwrap()
    };
    assert!(answer(&before, &format!("guard {OLD}")).is_empty());
    assert!(answer(&before, &format!("guard {NEW}")).contains("CQL_UNMAPPED_SOURCE"));

    // Building beside the live map changes no answer of the live one.
    home.build(Some(&new), "search-all", &["old-parser", "new-parser"]);
    assert_same(&before, &home.answers());

    let reply = home.act(Some(&new), make_default());
    assert_eq!(reply["state"], json!(new), "{reply}");
    assert_eq!(reply["action"]["changed"], true, "{reply}");
    assert_eq!(reply["action"]["previous"], json!(default), "{reply}");

    let after = home.answers();
    let chosen = json!({"state":new,"replaces":default});
    for name in [
        "status --json",
        "status --json --summary",
        &format!("status --json --state {}", default.display()),
        "env inventory --json",
        "env inventory --json --summary",
    ] {
        let status: Value = serde_json::from_str(&answer(&after, name)).unwrap();
        assert_eq!(status["default_inventory"], chosen, "{name}: {status}");
        let sources = status["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 2, "{name}: {status}");
        // The installed hook serves the chosen inventory, so its note still counts.
        assert_eq!(
            status["capture"]["hooks_configured"], true,
            "{name}: {status}"
        );
    }
    for name in ["status --json --brief", "env inventory --json --brief"] {
        let status: Value = serde_json::from_str(&answer(&after, name)).unwrap();
        assert_eq!(status["default_inventory"], "chosen", "{name}: {status}");
        assert_eq!(status["counts"]["sources"], 2, "{name}: {status}");
    }
    let text = answer(&after, "status");
    assert!(
        text.starts_with("Default inventory: ")
            && text.lines().next().unwrap().contains("zustand é.json"),
        "{text}"
    );
    let inspected: Value = serde_json::from_str(&answer(&after, "env inspect --summary")).unwrap();
    assert!(inspected.to_string().contains("new-parser"), "{inspected}");
    for name in [
        format!("check {NEW} --json"),
        format!("check {NEW} --json --inventory-state {}", default.display()),
        format!("check {OLD} --json"),
    ] {
        let checked: Value = serde_json::from_str(&answer(&after, &name)).unwrap();
        assert_eq!(checked["outcome"], "ready", "{name}: {checked}");
        assert_eq!(
            checked["grounding"]["pack_id"],
            map(environment("search-all"), &["old-parser", "new-parser"]).content_digest,
            "{name}: {checked}"
        );
    }
    for (name, code) in [
        ("generate", "CQL_UNMAPPED_SOURCE"),
        ("assess", "RESULT_KEY_COVERAGE"),
    ] {
        let of = |answers: &[(String, Output)]| {
            let (_, output) = answers.iter().find(|(n, _)| n.starts_with(name)).unwrap();
            String::from_utf8(output.stdout.clone())
                .unwrap()
                .contains(code)
        };
        assert_ne!(of(&before), of(&after), "{name}");
    }
    assert!(answer(&after, &format!("guard {OLD}")).is_empty());
    assert!(answer(&after, &format!("guard {NEW}")).is_empty());

    // The hook that was installed for the default inventory records into the chosen one.
    let hooked = home.hook("PostToolUse", search("PostToolUse", NEW));
    assert!(
        hooked.status.success() && hooked.stdout.is_empty(),
        "{hooked:?}"
    );
    let saved: Value = serde_json::from_slice(&fs::read(&new).unwrap()).unwrap();
    assert_eq!(
        saved["captured_observations"].as_array().unwrap().len(),
        1,
        "{saved}"
    );
    let tally = PathBuf::from(format!("{}.captures/tally.json", new.display()));
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(tally).unwrap()).unwrap()["recorded"],
        1
    );
    let events = home.0.join("events.jsonl");
    fs::write(
        &events,
        "{\"schema_version\":1,\"format\":\"cqlmatic-guard-events-v1\"}\n",
    )
    .unwrap();
    let guarded = home.json(&[
        "env",
        "capture",
        "--client",
        "claude-code",
        "--server",
        SERVER,
        "--state",
        default.to_str().unwrap(),
        "--guard-events",
        events.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        guarded["capture"]["state_tally"]["recorded"], 1,
        "{guarded}"
    );
    assert_eq!(
        guarded["capture"]["state_hooks"]["server"], SERVER,
        "{guarded}"
    );
    let checked = home.json(&[
        "env",
        "capture",
        "--client",
        "claude-code",
        "--server",
        SERVER,
        "--check",
        "--json",
    ]);
    assert_eq!(checked["guard"], "ok", "{checked}");
    assert_eq!(checked["map"], "ready", "{checked}");
    assert_eq!(checked["state_path"], json!(new), "{checked}");
    // Installing again while the choice is active keeps the hooks as they are.
    home.install_hooks();
    assert_eq!(home.settings(), settings);
    assert_eq!(fs::read(&default).unwrap(), old_file);

    let reply = home.act(None, restore_default());
    assert_eq!(reply["state"], json!(default), "{reply}");
    assert_eq!(reply["action"]["changed"], true, "{reply}");
    assert_eq!(reply["action"]["previous"], json!(new), "{reply}");
    assert_same(&before, &home.answers());
    assert_eq!(fs::read(&default).unwrap(), old_file);
    assert_eq!(home.settings(), settings);
    assert!(new.is_file());
}

#[test]
fn an_unfinished_map_can_be_chosen_and_the_reply_says_what_is_open() {
    let home = Home::new();
    let new = home.new_state();
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    let reply = home.act(Some(&new), make_default());
    let open = &reply["action"]["still_open"];
    assert_eq!(
        open["expected_sources"]["interpretation_review"], 1,
        "{reply}"
    );
    assert!(open["next_action"].is_string(), "{reply}");
    assert_eq!(reply["action"]["executes_searches"], false, "{reply}");

    // A brief reply keeps the counts of the open work.
    home.act(None, restore_default());
    let brief = home.act_with(Some(&new), make_default(), &["--json", "--brief"]);
    let brief: Value = serde_json::from_slice(&brief.stdout).unwrap();
    assert_eq!(
        brief["action"]["still_open"],
        json!({"expected_sources":open["expected_sources"]}),
        "{brief}"
    );

    // Sending it again changes nothing and says so.
    let again = home.act(Some(&new), make_default());
    assert_eq!(again["action"]["changed"], false, "{again}");
    let brief = home.act_with(Some(&new), make_default(), &["--json", "--brief"]);
    let brief: Value = serde_json::from_slice(&brief.stdout).unwrap();
    assert_eq!(brief["action"]["outcome"], "already-current", "{brief}");
    assert_eq!(brief["status"]["default_inventory"], "chosen", "{brief}");

    // At the default location the action names the chosen inventory and the way back.
    let here = home.act(None, make_default());
    assert_eq!(here["state"], json!(new), "{here}");
    assert_eq!(here["action"]["changed"], false, "{here}");
    assert!(
        here["action"]["message"]
            .as_str()
            .unwrap()
            .contains("restore-default"),
        "{here}"
    );
}

/// Starts a run in the inventory at the default location. With `search`, its first search waits.
fn open_run(home: &Home, max_seconds: u32, search: bool) -> Value {
    home.act(
        None,
        json!({"kind":"prepare-discovery","start":"2026-12-10T00:00:00Z",
            "end":"2026-12-11T00:00:00Z","max_queries":60,"max_seconds":max_seconds}),
    );
    if !search {
        return Value::Null;
    }
    home.act(None, json!({"kind":"next-probe"}))["action"]["probe"].clone()
}

#[test]
fn a_switch_waits_for_a_search_whose_answer_would_reach_the_wrong_inventory() {
    let home = Home::new();
    let new = home.new_state();
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    let probe = open_run(&home, 900, true);
    let id = probe["probe_id"].as_str().unwrap();
    let message = home.refused(Some(&new), make_default());
    for part in [
        "run_index 0",
        id,
        "next-probe",
        "settle-cancelled-discovery",
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert!(!home.choice().exists());

    // No events for the one source end the run.
    let answer = home.0.join("answer.json");
    fs::write(&answer, r#"{"result":[{"total":0}]}"#).unwrap();
    let ended = home.act(
        None,
        json!({"kind":"next-probe","run_index":0,
            "answer":{"probe_id":id,"result_file":answer}}),
    );
    assert_eq!(ended["action"]["state"], "failed", "{ended}");
    let reply = home.act(Some(&new), make_default());
    assert_eq!(reply["action"]["changed"], true, "{reply}");
    let message = reply["action"]["message"].as_str().unwrap();
    assert!(!message.contains("run_index"), "{message}");
}

#[test]
fn a_switch_finds_the_waiting_search_behind_a_run_that_cannot_be_read() {
    let home = Home::new();
    let new = home.new_state();
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    let paused = home.act(
        None,
        json!({"kind":"prepare-discovery","start":"2026-12-08T00:00:00Z",
            "end":"2026-12-09T00:00:00Z","max_queries":60,"max_seconds":900}),
    );
    home.act(None, json!({"kind":"pause-discovery","run_index":0}));
    let probe = open_run(&home, 900, true);
    let checkpoint = &paused["status"]["discovery_runs"][0]["state_path"];
    fs::remove_file(checkpoint.as_str().unwrap()).unwrap();
    let message = home.refused(Some(&new), make_default());
    for part in ["run_index 1", probe["probe_id"].as_str().unwrap()] {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert!(!home.choice().exists());
}

#[test]
fn a_switch_names_an_open_run_and_does_not_wait_for_a_search_past_its_time_limit() {
    let home = Home::new();
    let new = home.new_state();
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    open_run(&home, 900, false);
    let reply = home.act(Some(&new), make_default());
    let message = reply["action"]["message"].as_str().unwrap();
    assert!(
        message.contains("discovery run_index 0 is not finished"),
        "{message}"
    );

    let home = Home::new();
    let new = home.new_state();
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    assert!(open_run(&home, 5, true)["probe_id"].is_string());
    let mut waited = 0;
    while !home
        .act_with(Some(&new), make_default(), &["--json"])
        .status
        .success()
    {
        waited += 1;
        assert!(waited < 60, "the time limit of the run never passes");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

#[test]
fn a_new_inventory_can_be_chosen_without_an_old_one_and_after_another_choice() {
    let home = Home::new();
    let (default, new, newer) = (
        home.default_state(),
        home.new_state(),
        home.0.join("newer").join("state.json"),
    );
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.build(Some(&newer), "search-all", &["old-parser"]);
    let reply = home.act(Some(&new), make_default());
    assert_eq!(reply["action"]["previous"], Value::Null, "{reply}");
    let reply = home.act(Some(&newer), make_default());
    assert_eq!(reply["action"]["previous"], json!(new), "{reply}");
    // The way back to the inventory chosen before differs from the one to the default location.
    let message = reply["action"]["message"].as_str().unwrap();
    for expected in [
        format!("make-default with --state {}.", new.display()),
        format!(
            "To use the inventory at {} again, send the inventory action restore-default",
            default.display()
        ),
    ] {
        assert!(message.contains(&expected), "{message}");
    }
    let status = home.json(&["status", "--json"]);
    assert_eq!(
        status["default_inventory"],
        json!({"state":newer,"replaces":default}),
        "{status}"
    );
    // The inventory that is no longer chosen is an ordinary one again.
    let status = home.json(&["status", "--json", "--state", new.to_str().unwrap()]);
    assert_eq!(status["default_inventory"], Value::Null, "{status}");
    // Switching back goes to the default location, which holds no inventory here.
    let reply = home.act(None, restore_default());
    assert_eq!(reply["status"]["blank_canvas"], true, "{reply}");
    let again = home.act(None, restore_default());
    assert_eq!(again["action"]["changed"], false, "{again}");
    assert!(!default.exists());
}

#[test]
fn the_switch_is_refused_until_the_new_inventory_can_replace_the_old_one() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.install_hooks();
    home.answers();
    let before = home.answers();

    let message = home.refused(Some(&new), make_default());
    assert!(
        message.contains("does not exist") && message.contains("zustand é.json"),
        "{message}"
    );
    home.act(Some(&new), json!({"kind":"init"}));
    let message = home.refused(Some(&new), make_default());
    assert!(message.contains("confirmed target"), "{message}");
    home.confirm(Some(&new), "search-all", &["new-parser"]);
    let message = home.refused(Some(&new), make_default());
    assert!(message.contains("active pack"), "{message}");

    let other = home.0.join("other/state.json");
    home.build(Some(&other), "another-view", &["another-parser"]);
    let present = environment("search-all");
    let (another_tenant, another_cloud) = (home.0.join("tenant.json"), home.0.join("cloud.json"));
    home.build_for(
        Some(&another_tenant),
        EnvironmentId {
            tenant: "1".repeat(32),
            ..present.clone()
        },
        &["another-parser"],
    );
    home.build_for(
        Some(&another_cloud),
        EnvironmentId {
            cloud: Cloud::Us2,
            ..present
        },
        &["another-parser"],
    );
    for (state, differs) in [
        (&other, "another-view"),
        (&another_tenant, "11111111"),
        (&another_cloud, "us2"),
    ] {
        let message = home.refused(Some(state), make_default());
        assert!(
            message.contains(differs) && message.contains("search-all"),
            "{message}"
        );
    }

    // An inventory whose map is gone would leave every reader without one.
    let broken = home.0.join("broken/state.json");
    home.build(Some(&broken), "search-all", &["broken-parser"]);
    let saved: Value = serde_json::from_slice(&fs::read(&broken).unwrap()).unwrap();
    fs::remove_file(saved["active_pack"]["path"].as_str().unwrap()).unwrap();
    home.refused(Some(&broken), make_default());
    fs::write(&broken, "{").unwrap();
    home.refused(Some(&broken), make_default());

    // Only the default inventory can be switched back.
    let message = home.refused(Some(&other), restore_default());
    assert!(message.contains("--state"), "{message}");
    assert_same(&before, &home.answers());

    // An old inventory that cannot be read cannot confirm that both name one environment.
    home.build(Some(&new), "search-all", &["new-parser"]);
    let old_file = fs::read(&default).unwrap();
    fs::write(&default, "{").unwrap();
    let message = home.refused(Some(&new), make_default());
    assert!(message.contains(default.to_str().unwrap()), "{message}");
    fs::write(&default, old_file).unwrap();
    assert_same(&before, &home.answers());
}

#[test]
fn a_missing_or_damaged_choice_is_named_with_the_way_back_and_nothing_falls_back() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.install_hooks();
    home.answers();
    let before = home.answers();
    home.build(Some(&new), "search-all", &["old-parser", "new-parser"]);
    home.act(Some(&new), make_default());
    let old_file = fs::read(&default).unwrap();
    let choice = home.choice();
    let saved_choice = fs::read(&choice).unwrap();
    let moved = new.with_extension("moved");

    for damage in ["missing", "damaged", "choice"] {
        let named = match damage {
            "missing" => {
                fs::rename(&new, &moved).unwrap();
                &new
            }
            "damaged" => {
                fs::write(&new, "{").unwrap();
                &new
            }
            _ => {
                fs::write(&choice, "{").unwrap();
                &choice
            }
        };
        let named = named.to_str().unwrap();
        let explained = |what: &str, message: &str| {
            assert!(
                message.contains(named) && message.contains("restore-default"),
                "{damage}, {what}: {message}"
            );
        };
        for args in [
            vec!["status", "--json"],
            vec!["status", "--json", "--summary"],
            vec!["env", "inventory", "--json"],
            vec!["env", "inventory", "--json", "--next-probe"],
            vec!["env", "inspect", "--summary"],
            vec![
                "env",
                "discover",
                "--request",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/examples/discover.request.json"
                ),
                "--inventory-state",
                default.to_str().unwrap(),
                "--mcp",
                "--state",
                "relay.json",
                "--pack",
                "relay.pack.json",
                "--receipt",
                "relay.receipt.json",
            ],
        ] {
            explained(&args.join(" "), &refusal(&home.run(&args)));
        }
        for action in [
            json!({"kind":"init"}),
            confirm(environment("search-all"), &["old-parser"]),
            make_default(),
        ] {
            explained(&action.to_string(), &home.refused(None, action.clone()));
        }
        for args in [vec!["check", OLD, "--json"], vec!["check", OLD]] {
            let output = home.run(&args);
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
            assert!(text.contains("restore-default"), "{damage}: {text}");
        }
        let assess = home.0.join("assess.json");
        let output = home.run(&["assess", "--json", "--request", assess.to_str().unwrap()]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");

        // Brief errors keep to fixed text without a path.
        let output = home.run(&["status", "--json", "--brief"]);
        let message = refusal(&output);
        let reason = match damage {
            "damaged" => "Inventory input did not match the required JSON schema.",
            _ => "The chosen default inventory cannot be used.",
        };
        assert!(message.starts_with(reason), "{message}");
        assert!(!message.contains(named), "{message}");
        let pack = home.0.join("old-parser-new-parser.pack.json");
        for source in [vec![], vec!["--pack", pack.to_str().unwrap()]] {
            let checked = |flags: &[&str]| {
                let args = [&["check", OLD, "--json"], source.as_slice(), flags].concat();
                let checked = home.json(&args);
                let messages: Vec<_> = checked["diagnostics"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|diagnostic| diagnostic["message"].as_str())
                    .collect();
                messages.join("\n")
            };
            explained("check", &checked(&[]));
            let brief = checked(&["--brief"]);
            assert!(
                brief.contains("restore-default")
                    && !brief.contains("cqlmatic switch")
                    && !brief.contains("zustand"),
                "{damage}: {brief}"
            );
        }

        // A valid explicit pack can take the place of a damaged inventory, chosen or not.
        for (command, request) in [("generate", "generate.json"), ("assess", "assess.json")] {
            let request = home.0.join(request);
            let output = home.run(&[
                command,
                "--json",
                "--request",
                request.to_str().unwrap(),
                "--pack",
                pack.to_str().unwrap(),
            ]);
            let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
            let code = match damage {
                "damaged" => "CQL_QUICK_INVENTORY_IGNORED",
                _ => "INVENTORY_DEFAULT",
            };
            assert!(text.contains(code), "{damage}, {command}: {text}");
        }

        // Status of the connections and the hook check name the problem and the way back too.
        let connections = home.run(&["status", "--connections"]);
        let connections = String::from_utf8(connections.stdout).unwrap();
        explained("connections", &connections);
        explained("hook check", &home.check_hooks("data", &[]));
        let checked: Value = serde_json::from_str(&home.check_hooks("data", &["--json"])).unwrap();
        explained("hook check", checked["map_reason"].as_str().unwrap_or(""));

        // The guard behaves as it does for a map it cannot read.
        let guarded = home.guard(NEW);
        let guarded = String::from_utf8(guarded.stdout).unwrap();
        assert!(
            guarded.contains("could not load the configured inventory map")
                && !guarded.contains("permissionDecision"),
            "{damage}: {guarded}"
        );
        let checked = home.json(&[
            "env",
            "capture",
            "--client",
            "claude-code",
            "--server",
            SERVER,
            "--check",
            "--json",
        ]);
        assert_eq!(checked["guard"], "ok", "{damage}: {checked}");
        assert_eq!(checked["map"], "unreadable", "{damage}: {checked}");
        home.hook("PostToolUse", search("PostToolUse", OLD));

        // Nothing was written, neither into the old inventory nor at the missing path.
        assert_eq!(fs::read(&default).unwrap(), old_file, "{damage}");
        assert_eq!(new.exists(), damage != "missing", "{damage}");

        let reply = home.act(None, restore_default());
        assert_eq!(reply["state"], json!(default), "{reply}");
        assert_same(&before, &home.answers());

        if moved.exists() {
            fs::copy(&moved, &new).unwrap();
        }
        fs::write(&choice, &saved_choice).unwrap();
        assert_eq!(home.run(&["status", "--json"]).status.code(), Some(0));
    }
}

#[test]
fn the_path_of_a_missing_chosen_inventory_is_not_used_for_another_one() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.install_hooks();
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    // The finished map is moved away, and its path is wanted for a map of another tenant.
    fs::rename(&new, new.with_extension("moved")).unwrap();
    let another_tenant = EnvironmentId {
        tenant: "1".repeat(32),
        ..environment("search-all")
    };
    let named = new.to_str().unwrap();
    let explained = |what: &str, message: &str| {
        assert!(
            message.contains(named) && message.contains("restore-default"),
            "{what}: {message}"
        );
    };
    for action in [
        json!({"kind":"init"}),
        json!({"kind":"prepare-scout","environment":another_tenant,
            "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"}),
        confirm(another_tenant.clone(), &["new-parser"]),
        make_default(),
    ] {
        explained(
            &action.to_string(),
            &home.refused(Some(&new), action.clone()),
        );
        assert!(!new.exists(), "{action}");
    }
    for args in [
        vec!["status", "--json", "--state", named],
        vec!["env", "inventory", "--json", "--state", named],
    ] {
        explained(&args.join(" "), &refusal(&home.run(&args)));
    }
    let checked = home.json(&["check", NEW, "--json", "--inventory-state", named]);
    assert_eq!(checked["outcome"], "needs-context", "{checked}");
    explained(
        "check",
        &checked["diagnostics"].to_string().replace(r"\\", r"\"),
    );

    // Every other path stays free, also one in the same folder.
    for other in [
        new.with_file_name("other.json"),
        home.0.join("other").join("state.json"),
    ] {
        home.act(Some(&other), json!({"kind":"init"}));
        assert!(other.exists());
    }

    // After the way back the path is free, and searches are recorded in the earlier inventory.
    let reply = home.act(Some(&new), restore_default());
    assert_eq!(reply["action"]["changed"], true, "{reply}");
    home.act(Some(&new), json!({"kind":"init"}));
    home.act(Some(&new), confirm(another_tenant, &["new-parser"]));
    let (started, earlier) = (fs::read(&new).unwrap(), fs::read(&default).unwrap());
    home.hook("PostToolUse", search("PostToolUse", NEW));
    assert_eq!(fs::read(&new).unwrap(), started);
    assert_ne!(fs::read(&default).unwrap(), earlier);
}

#[test]
fn a_missing_chosen_inventory_is_recognized_in_other_letters() {
    let home = Home::new();
    let new = home.new_state();
    home.build(Some(&new), "search-all", &["new-parser"]);
    let folder = new.parent().unwrap().to_owned();
    let other_file = folder.join("ZUSTAND É.json");
    if !other_file.exists() {
        return; // This file system tells the two spellings apart.
    }
    home.act(Some(&new), make_default());
    let moved = home.0.join("moved");
    let refused = |state: &Path, action: Value| {
        let message = home.refused(Some(state), action.clone());
        assert!(
            message.contains("does not exist") && message.contains("restore-default"),
            "{} {action}: {message}",
            state.display()
        );
        assert!(!new.exists(), "{} {action}", state.display());
    };

    fs::rename(&new, &moved).unwrap();
    refused(&other_file, json!({"kind":"init"}));
    let status = home.run(&["status", "--json", "--state", other_file.to_str().unwrap()]);
    assert!(refusal(&status).contains("restore-default"), "{status:?}");
    let back = home.act(Some(&other_file), restore_default());
    assert_eq!(back["action"]["changed"], true, "{back}");

    fs::rename(&moved, &new).unwrap();
    home.act(Some(&new), make_default());
    fs::rename(&folder, &moved).unwrap();
    let other_folder = home.0.join("NEUE ÜBERSICHT").join(new.file_name().unwrap());
    refused(&other_folder, json!({"kind":"init"}));
    refused(
        &other_folder,
        confirm(environment("search-all"), &["new-parser"]),
    );
}

#[test]
fn switching_back_works_when_neither_inventory_can_be_read() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    fs::remove_file(&new).unwrap();
    fs::write(&default, "{").unwrap();
    let message = home.refused(None, restore_default());
    assert!(
        message.contains(default.to_str().unwrap()) && message.contains("reads"),
        "{message}"
    );
    assert!(!home.choice().exists());
}

#[test]
fn actions_at_the_default_location_change_the_chosen_inventory() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    let old_file = fs::read(&default).unwrap();
    for state in [None, Some(default.as_path())] {
        let message = home.refused(state, json!({"kind":"init"}));
        assert!(
            message.contains("already exists")
                && message.contains(new.to_str().unwrap())
                && message.contains("restore-default"),
            "{message}"
        );
    }
    let reply = home.act(
        Some(&default),
        json!({"kind":"set-refresh-settings","automatic":false,"lookback":"7d"}),
    );
    assert_eq!(reply["state"], json!(new), "{reply}");
    assert_eq!(
        reply["status"]["default_inventory"],
        json!({"state":new,"replaces":default}),
        "{reply}"
    );
    // A check of an unmapped field records its suggestion where the map came from.
    home.run(&["check", "#type=new-parser usr=* | head(5)", "--json"]);
    let saved: Value = serde_json::from_slice(&fs::read(&new).unwrap()).unwrap();
    assert_eq!(saved["refresh_settings"]["lookback"], "7d", "{saved}");
    assert_eq!(saved["unverified_leads"][0]["field"], "usr", "{saved}");
    // A check waits for a capture that is being saved into the chosen inventory only.
    for (state, waits) in [(&default, false), (&new, true)] {
        let _capture = running_capture(state);
        let checked = home.json(&["check", NEW, "--json"]);
        assert_eq!(
            checked.to_string().contains("CQL_CAPTURE_PENDING"),
            waits,
            "{checked}"
        );
    }

    let pruned = home.act(None, json!({"kind":"prune","dry_run":true}));
    assert_eq!(pruned["state"], json!(new), "{pruned}");
    assert_eq!(fs::read(&default).unwrap(), old_file);
}

#[test]
fn an_interrupted_switch_leaves_the_earlier_choice_in_effect() {
    let home = Home::new();
    let (default, new, newer) = (
        home.default_state(),
        home.new_state(),
        home.0.join("newer").join("state.json"),
    );
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.build(Some(&newer), "search-all", &["newer-parser"]);
    home.install_hooks();
    let choice = home.choice();
    let reads = |expected: Option<&Path>| {
        let status = home.json(&["status", "--json"]);
        assert_eq!(
            status["default_inventory"]["state"].as_str().map(Path::new),
            expected,
            "{status}"
        );
    };

    // Stopped after part of the new choice was written and before it replaced the old one.
    fs::write(default.with_file_name(".cqlmatic-1-0.tmp"), "{\"format\":").unwrap();
    reads(None);
    home.act(Some(&new), make_default());
    fs::write(default.with_file_name(".cqlmatic-1-1.tmp"), "{\"format\":").unwrap();
    reads(Some(&new));

    // Another switch is running.
    let writer = Writer::acquire(&choice).unwrap();
    home.refused(Some(&newer), make_default());
    home.refused(None, restore_default());
    reads(Some(&new));
    drop(writer);

    // Whoever reads during a switch sees the old or the new choice, never neither.
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for state in [&newer, &new].into_iter().cycle().take(20) {
                home.act(Some(state), make_default());
            }
            done.store(true, Ordering::Relaxed);
        });
        let mut reads = 0;
        while !done.load(Ordering::Relaxed) || reads == 0 {
            let status = home.json(&["status", "--json", "--summary"]);
            let read = &status["sources"][0]["selectors"]["type"];
            let named = match read.as_str() {
                Some("new-parser") => &new,
                Some("newer-parser") => &newer,
                _ => panic!("{status}"),
            };
            // The report names the inventory it was read from.
            assert_eq!(
                status["default_inventory"]["state"],
                json!(named),
                "{status}"
            );
            assert_eq!(status["capture"]["hooks_configured"], true, "{status}");
            reads += 1;
        }
    });
}

#[cfg(unix)]
#[test]
fn a_switch_that_cannot_be_saved_changes_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new();
    let (default, new, newer) = (
        home.default_state(),
        home.new_state(),
        home.0.join("newer").join("state.json"),
    );
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.build(Some(&newer), "search-all", &["newer-parser"]);
    home.act(Some(&new), make_default());
    let folder = default.parent().unwrap();
    fs::set_permissions(folder, fs::Permissions::from_mode(0o500)).unwrap();
    let switched = home.act_with(Some(&newer), make_default(), &["--json"]);
    let back = home.act_with(None, restore_default(), &["--json"]);
    let status = home.json(&["status", "--json"]);
    fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    if switched.status.success() {
        return; // The account may write everywhere.
    }
    refusal(&switched);
    refusal(&back);
    assert_eq!(status["default_inventory"]["state"], json!(new), "{status}");
}

#[test]
fn the_choice_follows_other_spellings_of_both_paths() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    // A relative path is saved as an absolute one.
    let relative = new.strip_prefix(&home.0).unwrap();
    home.act(Some(relative), make_default());
    let types = |state: &str| {
        let output = home.run(&["status", "--json", "--state", state]);
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        status["sources"][0]["selectors"]["type"].clone()
    };
    let status = home.json(&["status", "--json"]);
    assert_eq!(status["default_inventory"]["state"], json!(new), "{status}");

    let dotted = default
        .parent()
        .unwrap()
        .join("..")
        .join("inventory/state.json");
    assert_eq!(types(dotted.to_str().unwrap()), "new-parser");
    #[cfg(unix)]
    {
        let link = home.0.join("link");
        std::os::unix::fs::symlink(default.parent().unwrap(), &link).unwrap();
        assert_eq!(
            types(link.join("state.json").to_str().unwrap()),
            "new-parser"
        );
    }

    let folder = default.parent().unwrap();
    let upper = folder.with_file_name("INVENTORY").join("STATE.JSON");
    if !upper.exists() {
        return; // This file system tells the two spellings apart.
    }
    assert_eq!(types(upper.to_str().unwrap()), "new-parser");
    let other_case = PathBuf::from(
        new.to_str()
            .unwrap()
            .replace("neue Übersicht", "NEUE Übersicht"),
    );
    let again = home.act(Some(&other_case), make_default());
    assert_eq!(again["action"]["changed"], false, "{again}");
    let status = home.json(&["status", "--json", "--state", other_case.to_str().unwrap()]);
    assert_eq!(status["default_inventory"]["state"], json!(other_case));
    let back = home.act(Some(&upper), restore_default());
    assert_eq!(back["action"]["changed"], true, "{back}");
    assert_eq!(types(default.to_str().unwrap()), "old-parser");
}

#[test]
fn installed_hooks_follow_the_choice_in_every_environment() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.install_hooks();
    home.build(Some(&new), "search-all", &["old-parser", "new-parser"]);
    home.act(Some(&new), make_default());

    // The client may start the hooks with other data folders than the terminal has.
    let guarded = home.hook_in("elsewhere", "PreToolUse", search("PreToolUse", NEW));
    assert!(
        guarded.status.success() && guarded.stdout.is_empty(),
        "{guarded:?}"
    );
    home.hook_in("elsewhere", "PostToolUse", search("PostToolUse", NEW));
    for (state, captures) in [(&default, 0), (&new, 1)] {
        let saved: Value = serde_json::from_slice(&fs::read(state).unwrap()).unwrap();
        let found = saved["captured_observations"]
            .as_array()
            .map_or(0, |found| found.len());
        assert_eq!(found, captures, "{saved}");
    }
    let checked: Value = serde_json::from_str(&home.check_hooks("elsewhere", &["--json"])).unwrap();
    assert_eq!(checked["guard"], "ok", "{checked}");
    assert_eq!(checked["map"], "ready", "{checked}");
    assert_eq!(checked["state_path"], json!(new), "{checked}");

    // There the way back names the state file, and it works as printed.
    fs::remove_file(&new).unwrap();
    let default = default.to_str().unwrap();
    let status = home.send_in("elsewhere", &["status", "--json", "--state", default], "");
    let message = refusal(&status);
    let back = format!("restore-default with --state {default}");
    assert!(message.contains(&back), "{message}");
    let restored = home.send_in(
        "elsewhere",
        &[
            "env",
            "inventory",
            "--json",
            "--request",
            "-",
            "--state",
            default,
        ],
        &json!({"schema_version":1,"action":restore_default()}).to_string(),
    );
    assert!(restored.status.success(), "{restored:?}");
    let status = home.json(&["status", "--json"]);
    assert_eq!(
        status["sources"][0]["selectors"]["type"], "old-parser",
        "{status}"
    );
}

#[test]
fn an_inventory_beside_the_default_one_is_not_taken_for_the_choice() {
    let home = Home::new();
    let default = home.default_state();
    let beside = default.with_file_name("default-inventory.json");
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&beside), "search-all", &["new-parser"]);
    let saved = fs::read(&beside).unwrap();
    let read = || home.json(&["status", "--json"])["sources"][0]["selectors"]["type"].clone();
    assert_eq!(read(), "old-parser");
    home.act(Some(&beside), make_default());
    assert_eq!(read(), "new-parser");
    home.act(None, restore_default());
    assert_eq!(read(), "old-parser");
    assert_eq!(fs::read(&beside).unwrap(), saved);
}

#[test]
fn a_copied_folder_is_used_as_given() {
    let home = Home::new();
    let new = home.new_state();
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    copy_folder(&home.0.join("data"), &home.0.join("copy"));
    let copied = home.0.join("copy/cqlmatic/inventory/state.json");
    let read = |data: &str, state: Option<&Path>| {
        let mut args = vec!["status", "--json"];
        if let Some(state) = state {
            args.extend(["--state", state.to_str().unwrap()]);
        }
        let output = home.send_in(data, &args, "");
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        (
            status["sources"][0]["selectors"]["type"].clone(),
            status["default_inventory"]["state"].clone(),
        )
    };
    for (data, state) in [("data", Some(copied.as_path())), ("copy", None)] {
        assert_eq!(
            read(data, state),
            (json!("old-parser"), Value::Null),
            "{data}"
        );
    }
    assert_eq!(read("data", None), (json!("new-parser"), json!(new)));

    // Taking the copied choice away leaves the original one.
    home.act(Some(&copied), restore_default());
    assert!(
        !home
            .0
            .join("copy/cqlmatic/inventory/state.json.replaced-by")
            .exists()
    );
    assert_eq!(read("data", None), (json!("new-parser"), json!(new)));
}

#[test]
fn an_inventory_scouted_for_another_tenant_is_not_replaced() {
    let home = Home::new();
    let new = home.new_state();
    let plan = home.act(
        None,
        json!({"kind":"prepare-scout","environment":environment("search-all"),
            "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"}),
    );
    let result = home.0.join("scout.json");
    fs::write(
        &result,
        json!({"result":[{"#repo":"synthetic_repo","#type":"old-parser","events":5}]}).to_string(),
    )
    .unwrap();
    home.act(
        None,
        json!({"kind":"import-scout","result_file":result,
            "arguments":plan["action"]["arguments"],"retrieved_at":"2026-01-02T00:00:00Z"}),
    );
    home.build_for(
        Some(&new),
        EnvironmentId {
            tenant: "1".repeat(32),
            ..environment("search-all")
        },
        &["new-parser"],
    );
    let message = home.refused(Some(&new), make_default());
    assert!(
        message.contains(&"1".repeat(32)) && message.contains(&"0".repeat(32)),
        "{message}"
    );
    assert!(!home.choice().exists());

    let same = home.0.join("same/state.json");
    home.build(Some(&same), "search-all", &["new-parser"]);
    let reply = home.act(Some(&same), make_default());
    assert_eq!(reply["action"]["changed"], true, "{reply}");
}

#[test]
fn connection_status_reads_the_chosen_inventory() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    for (state, failure) in [
        (&default, Value::Null),
        (
            &new,
            json!({"code":"TEST","severity":"error","message":"Synthetic failure"}),
        ),
    ] {
        let mut saved: Value = serde_json::from_slice(&fs::read(state).unwrap()).unwrap();
        saved["parser_runs"] = json!([{"started_at":"2026-12-01T00:00:00Z","max_pages":1,
            "max_parsers":1,"max_seconds":5,"pages_completed":1,"parsers_completed":0,
            "elapsed_seconds":0.1,"failure":failure}]);
        fs::write(state, saved.to_string()).unwrap();
    }
    let named = default.to_str().unwrap();
    let read = |expected: &str| {
        for args in [
            vec!["status", "--connections"],
            vec!["status", "--connections", "--state", named],
        ] {
            let output = home.run(&args);
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains(expected), "{args:?}: {text}");
        }
    };
    read("Last parser read succeeded");
    home.act(Some(&new), make_default());
    read("Last parser read failed");
    home.act(None, restore_default());
    read("Last parser read succeeded");
}

#[test]
fn the_choice_follows_other_spellings_without_an_earlier_inventory() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    assert!(!default.exists());
    let folder = default.parent().unwrap();
    let mut spellings = vec![folder.join("..").join("inventory/state.json")];
    #[cfg(unix)]
    {
        let link = home.0.join("link");
        std::os::unix::fs::symlink(folder, &link).unwrap();
        spellings.push(link.join("state.json"));
    }
    let upper = folder.with_file_name("INVENTORY");
    if upper.exists() {
        spellings.push(upper.join("STATE.JSON"));
    }
    for state in spellings {
        let status = home.json(&["status", "--json", "--state", state.to_str().unwrap()]);
        assert_eq!(
            status["default_inventory"],
            json!({"state":new,"replaces":default}),
            "{status}"
        );
        home.refused(Some(&state), json!({"kind":"init"}));
    }
    assert!(!default.exists());
}

#[test]
fn switching_back_keeps_a_file_that_is_not_a_choice() {
    let home = Home::new();
    let default = home.default_state();
    let choice = home.choice();
    home.build(None, "search-all", &["old-parser"]);
    // An inventory that somebody gave the name of the choice, and later a damaged choice.
    home.build(Some(&choice), "search-all", &["new-parser"]);
    for name in [
        "state.json.replaced-by.unreadable",
        "state.json.replaced-by.unreadable-2",
        "state.json.replaced-by.unreadable-3",
    ] {
        let written = fs::read(&choice).unwrap();
        let message = refusal(&home.run(&["status", "--json"]));
        assert!(message.contains("restore-default"), "{message}");
        let reply = home.act(None, restore_default());
        assert_eq!(reply["action"]["changed"], true, "{reply}");
        let kept = default.with_file_name(name);
        assert_eq!(fs::read(&kept).unwrap(), written, "{name}");
        let message = reply["action"]["message"].as_str().unwrap();
        assert!(message.contains(kept.to_str().unwrap()), "{message}");
        assert!(!choice.exists());
        let status = home.json(&["status", "--json"]);
        assert_eq!(
            status["sources"][0]["selectors"]["type"], "old-parser",
            "{status}"
        );
        fs::write(&choice, format!("{{ damaged after {name}")).unwrap();
    }
    // The file is named too when the inventory at the default location has a problem.
    fs::write(&default, "{").unwrap();
    let message = home.refused(None, restore_default());
    assert!(message.contains("unreadable-4"), "{message}");
}

/// Windows reports this inventory as missing, which another test covers.
#[cfg(unix)]
#[test]
fn brief_output_shows_no_path_of_an_inventory_that_cannot_be_reached() {
    let home = Home::new();
    let new = home.new_state();
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    // A file has taken the place of the folder.
    let folder = new.parent().unwrap();
    fs::rename(folder, home.0.join("moved")).unwrap();
    fs::write(folder, "").unwrap();

    let named = new.to_str().unwrap();
    for state in [vec![], vec!["--inventory-state", named]] {
        let read = |flags: &[&str]| {
            let args = [&["check", "count()", "--json"], state.as_slice(), flags].concat();
            home.json(&args)["diagnostics"].to_string()
        };
        let brief = read(&["--brief"]);
        assert!(
            !brief.contains("zustand") && !brief.contains("cqlmatic switch"),
            "{brief}"
        );
        assert!(
            brief.contains("inaccessible") && brief.contains("restore-default"),
            "{brief}"
        );
        let full = read(&[]);
        assert!(
            full.contains("zustand é.json") && full.contains("restore-default"),
            "{full}"
        );
    }
    let message = refusal(&home.run(&["status", "--json"]));
    assert!(
        message.contains(named) && message.contains("restore-default"),
        "{message}"
    );
    let message = refusal(&home.run(&["status", "--json", "--brief"]));
    assert!(!message.contains("zustand"), "{message}");

    // The same holds for an inventory that is not chosen.
    home.act(None, restore_default());
    let checked = home.json(&[
        "check",
        "count()",
        "--json",
        "--brief",
        "--inventory-state",
        named,
    ]);
    let brief = checked["diagnostics"].to_string();
    assert!(
        brief.contains("inaccessible") && !brief.contains("zustand"),
        "{brief}"
    );
}

#[test]
fn a_damaged_chosen_file_is_named_in_every_environment() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.install_hooks();
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    fs::write(&new, "{").unwrap();

    let state = default.to_str().unwrap();
    let request = home.0.join("next.json");
    fs::write(
        &request,
        json!({"schema_version":1,"action":{"kind":"init"}}).to_string(),
    )
    .unwrap();
    let request = request.to_str().unwrap();
    // JSON doubles the backslashes of a path, and on Windows it escapes letters outside ASCII.
    let names = |text: &str, part: &str| {
        let mut json = String::new();
        for unit in part.encode_utf16() {
            match char::from_u32(unit.into()) {
                Some('\\') => json.push_str("\\\\"),
                Some(c) if c.is_ascii() => json.push(c),
                _ => json.push_str(&format!("\\u{unit:04x}")),
            }
        }
        text.contains(part) || text.contains(&json)
    };
    for data in ["data", "elsewhere"] {
        let back = match data {
            "data" => "restore-default without --state".to_owned(),
            _ => format!("restore-default with --state {state}"),
        };
        for args in [
            vec!["status", "--json", "--state", state],
            vec!["status", "--connections", "--state", state],
            vec!["env", "inventory", "--json", "--state", state],
            vec![
                "env",
                "inventory",
                "--json",
                "--state",
                state,
                "--request",
                request,
            ],
            vec!["env", "inspect", "--summary", "--state", state],
            vec!["check", NEW, "--inventory-state", state],
        ] {
            let output = home.send_in(data, &args, "");
            let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
            assert!(
                names(&text, new.to_str().unwrap()) && names(&text, &back),
                "{data}, {args:?}: {text}"
            );
        }
        for flags in [&[][..], &["--json"]] {
            let text = home.check_hooks(data, flags);
            assert!(
                names(&text, new.to_str().unwrap()) && names(&text, &back),
                "{data}: {text}"
            );
        }
        // The agent that the guard answers gets no path.
        let guarded = home.hook_in(data, "PreToolUse", search("PreToolUse", NEW));
        let guarded = String::from_utf8(guarded.stdout).unwrap();
        assert!(
            guarded.contains("could not load the configured inventory map")
                && !guarded.contains("zustand"),
            "{data}: {guarded}"
        );
    }
}

#[test]
fn the_hook_check_gives_a_reason_only_for_a_map_it_cannot_read() {
    let home = Home::new();
    let default = home.default_state();
    home.install_hooks();
    for (map, reason) in [("none", false), ("ready", false), ("unreadable", true)] {
        match map {
            "ready" => home.build(None, "search-all", &["old-parser"]),
            "unreadable" => fs::write(&default, "{").unwrap(),
            _ => {}
        }
        let checked: Value = serde_json::from_str(&home.check_hooks("data", &["--json"])).unwrap();
        assert_eq!(checked["map"], map, "{checked}");
        assert_eq!(checked.get("map_reason").is_some(), reason, "{checked}");
    }
}

#[cfg(unix)]
#[test]
fn the_pass_through_records_into_the_chosen_inventory() {
    let home = Home::new();
    let (default, new) = (home.default_state(), home.new_state());
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    let old_file = fs::read(&default).unwrap();
    let searched = search("PostToolUse", NEW);
    let input = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"falcon_search_ngsiem","arguments":searched["tool_input"]}}),
        json!({"jsonrpc":"2.0","id":1,"result":{
            "content":[{"type":"text","text":searched["tool_response"]}],"isError":false}})
    );
    for (count, state) in [vec![], vec!["--state", default.to_str().unwrap()]]
        .into_iter()
        .enumerate()
    {
        let args = [&["env", "pass-through"], state.as_slice(), &["--", "cat"]].concat();
        let output = home.send(&args, &input);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), input);
        let tally = PathBuf::from(format!("{}.captures/tally.json", new.display()));
        let tally: Value = serde_json::from_slice(&fs::read(tally).unwrap()).unwrap();
        assert_eq!(tally["recorded"], count + 1, "{tally}");
        assert_eq!(fs::read(&default).unwrap(), old_file);
    }
}

#[test]
fn a_check_reads_the_chosen_inventory_after_a_running_capture_is_saved() {
    let home = Home::new();
    let new = home.new_state();
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    let saved = fs::read(&new).unwrap();
    // Whoever reads before the capture is saved finds no usable file, and does not wait later.
    let cut = || fs::write(&new, "{").unwrap();
    cut();
    let checked = check_during_a_capture(
        &home,
        &new,
        &["check", NEW, "--json"],
        || fs::write(&new, &saved).unwrap(),
        cut,
    );
    assert_eq!(checked["outcome"], "ready", "{checked}");
    assert_eq!(
        checked["grounding"]["pack_id"],
        map(environment("search-all"), &["new-parser"]).content_digest,
        "{checked}"
    );
}

#[test]
fn a_check_that_waited_names_a_chosen_inventory_that_is_gone() {
    let home = Home::new();
    let new = home.new_state();
    home.build(None, "search-all", &["old-parser"]);
    home.build(Some(&new), "search-all", &["new-parser"]);
    home.act(Some(&new), make_default());
    let moved = new.with_extension("moved");
    let pack = home.0.join("new-parser.pack.json");
    for source in [
        vec![],
        vec!["--pack", pack.to_str().unwrap()],
        vec!["--inventory-state", new.to_str().unwrap()],
    ] {
        let args = [&["check", NEW, "--json"], source.as_slice()].concat();
        let checked = check_during_a_capture(
            &home,
            &new,
            &args,
            || fs::rename(&new, &moved).unwrap(),
            || fs::rename(&moved, &new).unwrap(),
        );
        assert_eq!(checked["outcome"], "needs-context", "{args:?}: {checked}");
        let diagnostics = checked["diagnostics"].to_string();
        assert!(
            diagnostics.contains("INVENTORY_DEFAULT") && diagnostics.contains("restore-default"),
            "{args:?}: {diagnostics}"
        );
        fs::rename(&moved, &new).unwrap();
    }
}

fn copy_folder(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_folder(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}
