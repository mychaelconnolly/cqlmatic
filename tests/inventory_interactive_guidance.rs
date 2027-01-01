#![cfg(unix)]

#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/relay_clock.rs"]
mod relay_clock;
#[path = "support/terminal.rs"]
mod terminal_input;

use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Terminal(PathBuf);
impl Terminal {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cqlmatic-guidance-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn run(&self, input: &str) -> (i32, String) {
        self.run_with(&[], input)
    }
    fn run_with(&self, flags: &[&str], input: &str) -> (i32, String) {
        let script = r#"
import os, pty, select, subprocess, sys, time
master, slave = pty.openpty()
proc = subprocess.Popen([sys.argv[1], 'env', 'inventory', '--state', sys.argv[2], *sys.argv[4:]], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
buf = b''
os.write(master, sys.argv[3].encode())
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    ready, _, _ = select.select([master], [], [], .1)
    if ready:
        try: chunk = os.read(master, 65536)
        except OSError: break
        if not chunk: break
        buf += chunk
    if proc.poll() is not None and not ready: break
if proc.poll() is None: proc.kill()
rc = proc.wait(timeout=5)
os.close(master)
sys.stdout.buffer.write(buf)
sys.exit(rc)
"#;
        let output = cli_support::binary_in("python3", &self.0)
            .args(["-c", script])
            .arg(env!("CARGO_BIN_EXE_cqlmatic"))
            .arg(self.0.join("state.json"))
            .arg(input)
            .args(flags)
            .output()
            .unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }
    fn action(&self, action: Value) -> Value {
        let request = self.0.join("request.json");
        fs::write(
            &request,
            serde_json::to_vec(&json!({"schema_version":1,"action":action})).unwrap(),
        )
        .unwrap();
        let out = cli_support::command_in(&self.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.0.join("state.json"))
            .arg("--request")
            .arg(request)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.0.join("state.json")).unwrap()).unwrap()
    }
    fn confirm(&self) {
        self.action(json!({"kind":"confirm-target","environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"},"scope":"selected-sources","context":"Synthetic source intent","expected_sources":[{"repo":"alpha","type":"logs"}]}));
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn key_setup_requires_a_private_terminal() {
    let terminal = Terminal::new();
    for args in [vec![], vec!["--json"], vec!["--request", "-"]] {
        let out = cli_support::command_in(&terminal.0)
            .args(["env", "inventory", "--setup-key", "--state"])
            .arg(terminal.0.join("state.json"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        if args.is_empty() {
            assert!(String::from_utf8_lossy(&out.stderr).contains("your own terminal"));
        }
        assert!(out.stdout.is_empty());
        assert_eq!(fs::read_dir(&terminal.0).unwrap().count(), 0);
    }
}

#[test]
fn private_key_entry_hides_input_restores_echo_and_preserves_files_and_inventory() {
    let terminal = Terminal::new();
    let script = r#"
import os, pathlib, pty, select, subprocess, sys, termios, time
root = pathlib.Path(sys.argv[2])
state = root / 'state.json'
key = root / 'cqlmatic' / 'credentials' / 'parsers.credentials.json'
client, secret = (os.urandom(16).hex().encode() for _ in range(2))

def enter(test):
    master, slave = pty.openpty()
    original = termios.tcgetattr(slave)
    proc = subprocess.Popen([sys.argv[1], 'env', 'inventory', '--state', state]
        + ([] if test == 'menu' else ['--setup-key']), stdin=slave, stdout=slave, stderr=slave)
    log = bytearray()
    def answer(prompt, value, private=True):
        start = len(log)
        deadline = time.monotonic() + 5
        while prompt not in log[start:]:
            assert time.monotonic() < deadline and proc.poll() is None, prompt
            if select.select([master], [], [], .1)[0]:
                log.extend(os.read(master, 65536))
        if private:
            assert not (termios.tcgetattr(slave)[3] & termios.ECHO)
        os.write(master, value)
    try:
        if test == 'menu':
            answer(b'Choose:', b'3\n', False)
            answer(b'Choose:', b'1\n', False)
        answer(b'Choose:', b'3\n' if test == 'decline' else b'2\n', False)
        if test not in ('decline','menu'):
            answer(b'Read now?', b'yes\n', False)
            answer(b'Client ID:', client + b'\n')
            if test in ('cancel', 'eof', 'blank'):
                answer(b'Client secret:', {'cancel':b'\x03','eof':b'\x04','blank':b'\n'}[test])
            else:
                answer(b'Client secret:', secret + b'\n')
                answer(b'Base URL', b'https://invalid.example/\n')
                answer(b'Base URL', b'https://api.eu-1.crowdstrike.com\n')
                answer(b'Base URL', b'\n')
        code = proc.wait(timeout=5)
        while select.select([master], [], [], 0)[0]:
            log.extend(os.read(master, 65536))
        assert client not in log and secret not in log and b'invalid.example' not in log
        assert '✅'.encode() not in log
        # macOS marks PENDIN until the next canonical read. Check the next prompt too.
        assert termios.tcgetattr(slave)[3] & termios.ECHO
        os.write(master, b'next\n')
        assert select.select([slave], [], [], 1)[0] and os.read(slave, 32) == b'next\n'
        assert termios.tcgetattr(slave) == original
        assert code == (0 if test in ('decline', 'menu') else 2), test
        assert b'Save on this device' in log and b'Use once' in log
        assert b'Key saved' not in log and b'unencrypted' not in log
        if test == 'wrong-cloud':
            assert b'different cloud' in log and b'account fingerprint' in log
        if test == 'menu':
            assert b'Choose your sources first' in log and b'Client ID' not in log
            assert b'confirm the target' in log and b'env inventory --setup-key' in log
            assert b'member CID' in log and b'Use an existing key file' in log
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(master)
        os.close(slave)

if not state.exists():
    enter('decline')
    enter('menu')
    assert not state.exists() and not key.exists()
else:
    before = state.read_bytes()
    for test in ('cancel', 'eof', 'blank', 'wrong-cloud'):
        enter(test)
        assert state.read_bytes() == before and not key.exists()
        for item in root.rglob('*'):
            if item.is_file():
                data = item.read_bytes()
                assert client not in data and secret not in data
"#;
    let run = || {
        let result = cli_support::binary_in("python3", &terminal.0)
            .args(["-c", script])
            .arg(env!("CARGO_BIN_EXE_cqlmatic"))
            .arg(&terminal.0)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    run();
    // A different API-client fingerprint rejects the synthetic key before any network call.
    terminal.action(json!({"kind":"confirm-target","environment":{"cloud":"us1","tenant":format!("api-client:{}", "0".repeat(64)),"view":"search-all"},"scope":"selected-sources","context":"Synthetic target","expected_sources":[{"repo":"alpha","type":"logs"}]}));
    run();
}

#[test]
fn key_setup_uses_the_inventory_chosen_in_place_of_the_named_one() {
    let terminal = Terminal::new();
    terminal.confirm();
    let (state, chosen) = (
        terminal.0.join("state.json"),
        terminal.0.join("chosen.json"),
    );
    fs::rename(&state, &chosen).unwrap();
    fs::write(
        terminal.0.join("state.json.replaced-by"),
        json!({"format":"cqlmatic-default-inventory","schema_version":1,
            "replaces":state,"state":chosen})
        .to_string(),
    )
    .unwrap();
    // Only the chosen inventory has a target, so only that one can read parsers.
    let (code, text) = terminal.run_with(&["--setup-key"], "2\nno\n");
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("Read now?"), "{text}");
}

#[test]
fn saved_key_requests_are_explicit_and_one_time_input_is_terminal_only() {
    let action = json!({"kind":"fetch-parsers-with-saved-key","max_pages":1,"max_parsers":2,"max_seconds":3});
    let parse = |value| serde_json::from_value::<cqlmatic::inventory::InventoryAction>(value);
    let parsed = parse(action.clone()).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), action);
    for kind in ["fetch-parsers", "fetch-parsers-once"] {
        let mut invalid = action.clone();
        invalid["kind"] = json!(kind);
        assert!(parse(invalid).is_err());
    }
    for name in ["credentials_file", "client_secret", "client_id", "base_url"] {
        let mut invalid = action.clone();
        invalid[name] = json!("invalid");
        assert!(parse(invalid).is_err());
    }
    let terminal = Terminal::new();
    terminal.confirm();
    let before = terminal.state();
    for input in ["parsers\nsaved\nno\n", "3\n1\n2\nlimits\n1\n2\n3\nno\n"] {
        let (code, text) = terminal.run(input);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("Read now?") && !text.contains("Client ID:"),
            "{text}"
        );
        assert_eq!(terminal.state(), before);
    }
}

#[test]
fn first_menu_fits_a_small_terminal_and_keeps_setup_on_demand() {
    let terminal = Terminal::new();
    let (code, text) = terminal.run("q\n");
    assert_eq!(code, 0, "{text}");
    for required in [
        "Full",
        "CrowdStrike MCP server",
        "CrowdStrike API",
        "search-all",
        "Quick",
        "Prepare first search",
        "Change mode",
        "Parser setup",
        "More options",
        "Help",
        "Quit",
    ] {
        assert!(text.contains(required), "Missing {required}: {text}");
    }
    assert!(!text.contains('✅'), "{text}");
    assert!(text.lines().count() <= 14, "{text}");
    assert!(text.lines().all(|line| line.len() <= 80), "{text}");
    assert!(
        !text.contains("client_secret") && !text.contains("refresh phase"),
        "{text}"
    );
    let (code, text) = terminal.run("3\n1\nb\nq\n");
    assert_eq!(code, 0, "{text}");
    for required in [
        "NGSIEM Parsers: READ",
        "Save on this device",
        "Use once",
        "Later",
        "Nothing saved.",
        "https://docs.cqlmatic.dev/setup/",
    ] {
        assert!(text.contains(required), "Missing {required}: {text}");
    }
    assert!(!terminal.0.join("state.json").exists());
}

#[test]
fn numbers_back_and_retry_do_not_change_mode_until_a_choice_is_saved() {
    let terminal = Terminal::new();
    let (code, text) = terminal.run("9\n4\nb\n2\n1\nb\nb\nq\n");
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("Try again") && text.contains("Full status"),
        "{text}"
    );
    assert!(!terminal.0.join("state.json").exists());
    assert!(text.contains("See which sources have data."), "{text}");
    let full_choice = "  2  Full    All sources you can see. Needs search-all permission.";
    assert!(
        text.lines()
            .any(|line| line == full_choice && line.len() <= 80),
        "{text}"
    );
    assert!(
        text.contains("Also see a sample of fields from each source."),
        "{text}"
    );

    for (input, mode, confirmation) in [
        ("2\n1\n1\n", "quick", "Quick saved"),
        ("2\n2\n", "full", "Full saved"),
    ] {
        let (code, text) = terminal.run(input);
        assert_eq!(code, 0, "{text}");
        assert_eq!(terminal.state()["discovery_mode"], mode);
        assert!(text.contains(confirmation), "{text}");
        for hidden in [
            "client_secret",
            "executes_searches",
            "refresh phase",
            "Inventory refresh:",
        ] {
            assert!(!text.contains(hidden), "{text}");
        }
    }
}

#[test]
fn help_and_full_status_are_explicit_choices() {
    let terminal = Terminal::new();
    let (code, text) = terminal.run("?\nq\n");
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("https://docs.cqlmatic.dev/inventory/"),
        "{text}"
    );
    assert!(!text.contains("client_secret"), "{text}");
    let (code, text) = terminal.run("4\n5\n");
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("Environment inventory: blank canvas"),
        "{text}"
    );
}

#[test]
fn ctrl_c_leaves_public_inventory_questions_without_writing() {
    let terminal = Terminal::new();
    for (args, steps) in [
        (
            &["env", "inventory"][..],
            &[("Choose:", "scout\n"), ("Falcon cloud", "\x03")][..],
        ),
        (
            &["env", "inventory", "--setup-key"][..],
            &[("Choose:", "\x03")][..],
        ),
        (&["setup"][..], &[("> ", "k\n"), ("Choose:", "\x03")][..]),
    ] {
        let mut command = cli_support::command_in(&terminal.0);
        command
            .args(args)
            .arg("--state")
            .arg(terminal.0.join("state.json"));
        let (code, text) = terminal_input::play(&command, steps);
        assert_eq!(code, if args[0] == "setup" { 1 } else { 2 }, "{text}");
        assert!(text.contains("Cancelled"), "{text}");
        assert!(!terminal.0.join("state.json").exists());
    }
}

#[test]
fn scout_retries_individual_answers_before_asking_permission() {
    let terminal = Terminal::new();
    let cid = "0".repeat(32);
    let (code, text) = terminal.run(&format!(
        "scout\n8\nUS-1\nbad-cid\n{cid}\nteam\nyesterday\n2026-01-01T00:00:00Z\n2025-12-31T00:00:00Z\n2026-01-01T01:00:00Z\n601\n60\nyes\n"
    ));
    assert_eq!(code, 0, "{text}");
    for label in [
        "Falcon cloud [",
        "Falcon CID (",
        "Start (UTC",
        "End (UTC",
        "Host time limit",
    ] {
        assert_eq!(text.matches(label).count(), 2, "{text}");
    }
    assert_eq!(text.matches("Do you have permission").count(), 1, "{text}");
    let arguments = &terminal.state()["scout_plan"]["arguments"];
    assert_eq!(arguments["start"], "2026-01-01T00:00:00Z");
    assert_eq!(arguments["end"], "2026-01-01T01:00:00Z");
}

#[test]
fn inventory_request_retries_a_missing_path_and_accepts_copy_as_path() {
    let terminal = Terminal::new();
    let request = terminal.0.join("saved inventory request.json");
    fs::copy("examples/inventory/init.request.json", &request).unwrap();
    let (code, text) = terminal.run(&format!(
        "request\nmissing.json\n\"{}\"\n",
        request.display()
    ));
    assert_eq!(code, 0, "{text}");
    assert_eq!(text.matches("Inventory request file:").count(), 2, "{text}");
    assert!(text.contains("missing.json"), "{text}");
    assert!(terminal.0.join("state.json").exists());
}

#[test]
fn invalid_cid_fails_before_view_and_window_prompts() {
    let terminal = Terminal::new();
    let (code, text) = terminal.run("scout\nus1\nnot-a-cid\n\x04");
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("32 hexadecimal"), "{text}");
    assert_eq!(text.matches("Falcon CID (").count(), 2, "{text}");
    assert!(!text.contains(r#""severity":"error""#), "{text}");
    assert!(!text.contains("Start (UTC"), "{text}");
    assert!(!text.contains("View for later searches"), "{text}");
}

#[test]
fn guides_and_pending_refresh_need_no_credentials() {
    let terminal = Terminal::new();
    for (input, expected) in [
        ("guide\n", "Getting started"),
        ("parsers\nfetch\n", "Choose your sources first"),
        ("refresh\nrun\nguide\nlater\n", "refresh_host_evidence"),
        ("settings\nmanual-refresh\nlater\n", "Host proof file"),
        ("probe\nguide\n", "Run each approved search once"),
    ] {
        let (code, text) = terminal.run(input);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains(expected), "{text}");
    }
    assert!(!terminal.0.join("state.json").exists());
}

#[test]
fn expected_adds_repo_type_and_type_only_without_dropping_selection() {
    let terminal = Terminal::new();
    terminal.confirm();
    let (code, text) = terminal.run("expected\nyes\nbeta\nnew\n\ntype-only\nrepo-only\n\n\n\n");
    assert_eq!(code, 0, "{text}");
    let state = terminal.state();
    let sources = state["sources"].as_array().unwrap();
    for selectors in [
        json!({"repo":"alpha","type":"logs"}),
        json!({"repo":"beta","type":"new"}),
        json!({"type":"type-only"}),
        json!({"repo":"repo-only"}),
    ] {
        assert!(
            sources
                .iter()
                .any(|source| source["expected"] == true && source["selectors"] == selectors),
            "{state}"
        );
    }
    assert!(
        sources
            .iter()
            .all(|source| source["scouted_events"].is_null())
    );
}

#[test]
fn first_inventory_uses_numbers_from_search_through_source_selection() {
    let terminal = Terminal::new();
    let (code, text) = terminal.run(&format!(
        "1\n1\n{}\nteam\n2026-01-01T00:00:00Z\n2026-01-01T01:00:00Z\n60\nyes\n",
        "0".repeat(32)
    ));
    assert_eq!(code, 0, "{text}");
    let args = &terminal.state()["scout_plan"]["arguments"];
    assert_eq!(args["repository"], "search-all");
    assert!(
        text.contains(&args.to_string()) && text.contains("1 search, 60 seconds"),
        "{text}"
    );
    assert!(!text.contains("query_sha256"), "{text}");
    let census = terminal.0.join("census.json");
    fs::write(&census, r##"{"result":[{"#repo":"alpha","#type":"logs","events":2},{"#repo":"beta","#type":"logs","events":3}]}"##).unwrap();
    let (code, text) = terminal.run(&format!("1\n{}\n2026-01-02T00:00:00Z\n", census.display()));
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("Import search results"), "{text}");
    let second = terminal.state()["sources"][1]["selectors"]["repo"].clone();
    let (code, text) = terminal.run("1\nyes\n1\n2\nSearch for logs\n");
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("Choose sources") && text.contains("Source numbers"),
        "{text}"
    );
    assert!(
        !text.contains("Scope {") && !text.contains("Some("),
        "{text}"
    );
    let state = terminal.state();
    let selected: Vec<_> = state["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["expected"] == true)
        .collect();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0]["selectors"]["repo"], second);
    let (code, text) = terminal.run("1\n");
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("View progress") && text.contains("Selected sources: 1"),
        "{text}"
    );
    assert!(!text.contains("Recorded inventory refresh phase"), "{text}");
}

#[test]
fn saved_scout_and_parser_inventory_are_reachable_without_network() {
    let terminal = Terminal::new();
    terminal.action(json!({"kind":"prepare-scout","environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"},"start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z"}));
    let census = terminal.0.join("census.json");
    fs::write(
        &census,
        r##"{"result":[{"#repo":"alpha","#type":"logs","events":2}]}"##,
    )
    .unwrap();
    let (code, text) = terminal.run(&format!(
        "import-scout\n{}\n2026-01-02T00:00:00Z\n",
        census.display()
    ));
    assert_eq!(code, 0, "{text}");
    assert_eq!(terminal.state()["scouting"].as_array().unwrap().len(), 1);
    let page = terminal.0.join("catalog page.json");
    let detail = terminal.0.join("parser detail.json");
    fs::write(
        &page,
        r#"{"resources":["unused"],"meta":{"pagination":{"offset":0,"total":1}}}"#,
    )
    .unwrap();
    fs::write(
        &detail,
        r#"{"resources":[{"id":"unused","script":"field := 1"}]}"#,
    )
    .unwrap();
    let (code, text) = terminal.run(&format!(
        "parsers\nimport\n\"{}\"\n10000\n0\n0\n100\n\nunused\n~/{name}\n\nbad-time\n2026-01-02T00:00:00Z\n",
        page.display(),
        name = detail
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace(' ', "\\ ")
    ));
    assert_eq!(code, 0, "{text}");
    assert_eq!(text.matches("Time received").count(), 2, "{text}");
    assert_eq!(text.matches("Page offset").count(), 2, "{text}");
    assert_eq!(text.matches("Page limit").count(), 2, "{text}");
    let (code, menu) = terminal.run("q\n");
    assert_eq!(code, 0, "{menu}");
    assert!(
        menu.contains("CrowdStrike API") && !menu.contains("✅ CrowdStrike API"),
        "{menu}"
    );
    let (code, text) = terminal.run("exclude-parser\nunused\nUnused by selected sources\n");
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("Unused by selected sources")
            || terminal.state()["parser_exclusions"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
        "{text}"
    );
    let before = fs::read(terminal.0.join("state.json")).unwrap();
    let unused_key = terminal.0.join("unused-credential-path");
    fs::write(&unused_key, "not a credential").unwrap();
    for input in [
        "parsers\nimport\n\n".to_owned(),
        format!("parsers\nfetch\n{}\nno\n", unused_key.display()),
        format!(
            "parsers\nimport\n{}\n0\n100\n\nunused\n{}\n\nno\n",
            page.display(),
            detail.display()
        ),
    ] {
        let (code, text) = terminal.run(&input);
        assert_eq!(code, 0, "{text}");
        assert_eq!(before, fs::read(terminal.0.join("state.json")).unwrap());
    }
}

#[test]
fn full_discovery_sizes_budget_then_shows_it_before_reserving_a_probe() {
    let terminal = Terminal::new();
    terminal.confirm();
    let (code, text) = terminal.run(
        "discover\n\n2026-01-01T00:00:00Z\n2026-01-01T01:00:00Z\n300\ndetail\n\nmeasurement\n",
    );
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("Search limit ["), "{text}");
    let state = terminal.state();
    let run = &state["discovery_runs"][0];
    let relay_path = std::path::Path::new(run["state_path"].as_str().unwrap());
    let checkpoint = cqlmatic::mcp::inspect_state(relay_path).unwrap();
    let searches = cqlmatic::discovery::expected_searches(&checkpoint.request).unwrap();
    let limit = searches.high;
    assert_eq!(run["max_queries"], limit);
    assert_eq!(checkpoint.request.value_fields, ["detail"]);
    assert_eq!(
        checkpoint.request.population_fields[0].fields,
        ["measurement"]
    );
    assert!(
        text.contains(&format!("Estimated upper count: {limit} searches")),
        "{text}"
    );
    assert!(text.contains("max_seconds allows 300"), "{text}");
    assert!(text.contains("No search ran."), "{text}");
    let (code, text) = terminal.run("probe\nreserve\n\nno\n");
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains("Permission needed. No search reserved"),
        "{text}"
    );
    let checkpoint = cqlmatic::mcp::inspect_state(relay_path).unwrap();
    assert_eq!(cqlmatic::mcp::cost(&checkpoint, 0).searches.used, 0);
    let (code, text) = terminal.run("probe\nreserve\n\nyes\n");
    assert_eq!(code, 0, "{text}");
    let before = text
        .split_once("Do you have permission for this target")
        .unwrap()
        .0;
    for required in [
        "Run 0   CID ",
        "View: search-all",
        "2026-01-01T00:00:00Z",
        &format!("{limit} searches and 300 seconds"),
    ] {
        assert!(before.contains(required), "{text}");
    }
    assert!(
        text.contains("probe_id") && text.contains("query_string"),
        "{text}"
    );
    let reply: Value = text
        .lines()
        .rev()
        .find_map(|line| {
            line.find('{')
                .and_then(|offset| serde_json::from_str(&line[offset..]).ok())
        })
        .unwrap();
    let id = reply["probe"]["probe_id"].as_str().unwrap();
    let answer = terminal.0.join("answer.json");
    fs::write(&answer, r#"{"result":[{"total":100}]}"#).unwrap();
    let (code, text) = terminal.run(&format!(
        "probe\nanswer\n\n{id}\n{}\nyes\n",
        answer.display()
    ));
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("\"settled\":true"), "{text}");
    assert!(text.contains("query_string"), "{text}");
}

#[test]
fn the_permission_question_shows_the_time_limit_that_holds_now() {
    let terminal = Terminal::new();
    terminal.confirm();
    let prepared = terminal.action(json!({"kind":"prepare-discovery",
        "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z",
        "max_queries":100,"max_seconds":300}));
    let checkpoint = prepared["status"]["discovery_runs"][0]["state_path"]
        .as_str()
        .unwrap();
    let limit = || {
        let (_, text) = terminal.run("probe\nreserve\n\nno\n");
        let line = text.lines().find(|line| line.starts_with("Limit: "));
        line.unwrap_or_else(|| panic!("{text}")).trim().to_owned()
    };
    relay_clock::let_time_pass(checkpoint.as_ref(), 400);
    assert_eq!(
        limit(),
        "Limit: 100 searches and 300 seconds, 0 seconds left"
    );
    terminal.action(json!({"kind":"next-probe"}));
    terminal.action(json!({"kind":"resume-discovery","max_seconds":3600}));
    relay_clock::let_time_pass(checkpoint.as_ref(), 1000);
    let renewed = limit();
    let left = renewed
        .strip_prefix("Limit: 100 searches and 3600 seconds, ")
        .and_then(|rest| rest.strip_suffix(" seconds left"))
        .unwrap_or_else(|| panic!("{renewed}"));
    // The commands of this test take some seconds too.
    let left: u64 = left.parse().unwrap();
    assert!((2570..=2600).contains(&left), "{renewed}");
}

#[test]
fn full_mode_selection_and_named_view_show_setup_and_require_wider_authorization() {
    let terminal = Terminal::new();
    let (code, text) = terminal.run("settings\ndiscovery-mode\nfull\n");
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("NGSIEM Parsers: READ"), "{text}");
    assert!(!text.contains("Manual refresh and optional"), "{text}");
    let before = fs::read(terminal.0.join("state.json")).unwrap();
    let (code, text) = terminal.run(&format!(
        "scout\nus1\n{}\nrestricted\n2026-01-01T00:00:00Z\n2026-01-01T01:00:00Z\n60\nno\n",
        "0".repeat(32)
    ));
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains("Search: search-all   Saved view: restricted")
            && text.contains("Do you have permission for this search-all request?")
            && text.contains("1 search, 60 seconds"),
        "{text}"
    );
    assert_eq!(before, fs::read(terminal.0.join("state.json")).unwrap());
}

#[test]
fn quick_discovery_sizes_budget_for_each_depth_without_a_count_prompt() {
    let mut limits = Vec::new();
    for depth in ["sources-only", "sources-and-fields"] {
        let terminal = Terminal::new();
        terminal.confirm();
        terminal.action(json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":depth}));
        let (code, text) =
            terminal.run("discover\n2026-01-01T00:00:00Z\n2026-01-01T01:00:00Z\n\n120\n");
        assert_eq!(code, 0, "{text}");
        assert!(!text.contains("Search limit ["), "{text}");
        let state = terminal.state();
        let run = &state["discovery_runs"][0];
        let limit = run["max_queries"].as_u64().unwrap();
        assert!(
            text.contains(&format!("This run allows up to {limit}.")),
            "{text}"
        );
        limits.push(limit);
    }
    assert_eq!(limits[0], 1);
    assert!(limits[1] > limits[0]);
}

#[test]
fn expected_requires_scope_for_a_new_named_target_and_confirm_guides_empty_sources() {
    let terminal = Terminal::new();
    terminal.action(json!({"kind":"prepare-scout","environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"restricted"},"start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z"}));
    let before = fs::read(terminal.0.join("state.json")).unwrap();
    let (code, text) = terminal.run("expected\nyes\n\n");
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains("Choose 1 for selected sources or 2 for all sources"),
        "{text}"
    );
    assert_eq!(before, fs::read(terminal.0.join("state.json")).unwrap());
    let (code, text) = terminal.run("confirm\n");
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("Add a source"), "{text}");
}

#[test]
fn unachievable_query_minimum_returns_to_selection_without_preparing() {
    let terminal = Terminal::new();
    let expected: Vec<_> = (0..100)
        .map(|index| json!({"repo":format!("source-{index}")}))
        .collect();
    terminal.action(json!({"kind":"confirm-target","environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"},"scope":"selected-sources","context":"Synthetic bounded selection","expected_sources":expected}));
    let before = fs::read(terminal.0.join("state.json")).unwrap();
    let values = (0..100)
        .map(|index| format!("value{index}"))
        .collect::<Vec<_>>()
        .join(",");
    let (code, text) = terminal.run(&format!(
        "discover\n\n2026-01-01T00:00:00Z\n2026-01-01T01:00:00Z\n300\n{values}\n\n\n"
    ));
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains("exceed the 10000-query ceiling. Select fewer sources or population fields."),
        "{text}"
    );
    assert_eq!(before, fs::read(terminal.0.join("state.json")).unwrap());
}

#[test]
fn quick_on_an_authorized_view_can_record_a_quiet_source_before_switching_to_full() {
    let terminal = Terminal::new();
    let (code, text) = terminal.run("settings\ndiscovery-mode\nquick\nsources-only\n");
    assert_eq!(code, 0, "{text}");
    let (code, text) = terminal.run(&format!(
        "scout\nus1\n{}\nchosen-view\nteam\n2026-01-01T00:00:00Z\n2026-01-01T01:00:00Z\n60\n",
        "0".repeat(32)
    ));
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        terminal.state()["scout_plan"]["arguments"]["repository"],
        "team"
    );
    let response = terminal.0.join("quiet.json");
    fs::write(&response, r#"{"result":[]}"#).unwrap();
    let (code, text) = terminal.run(&format!(
        "import-scout\n{}\n2026-01-02T00:00:00Z\n",
        response.display()
    ));
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("Add a source"), "{text}");
    let (code, text) = terminal.run("expected\nyes\nknown\n\n\n\nAuthorized selected source\n");
    assert_eq!(code, 0, "{text}");
    let saved = terminal.state();
    assert_eq!(saved["target"]["environment"]["view"], "team");
    assert_eq!(saved["target"]["scope"], "selected-sources");
    assert_eq!(saved["sources"][0]["selectors"]["repo"], "known");
    assert_eq!(saved["sources"][0]["expected"], true);
    assert!(saved["sources"][0]["scouted_events"].is_null());
    let (code, text) = terminal.run("settings\ndiscovery-mode\nfull\n");
    assert_eq!(code, 0, "{text}");
    let (before, after) = text.split_once("Full saved").unwrap();
    assert!(
        before.contains("NGSIEM Parsers: READ") && before.contains("search-all"),
        "{text}"
    );
    assert!(
        after.contains("Parser setup") && !after.contains("client_secret"),
        "{text}"
    );
    let switched = terminal.state();
    assert_eq!(switched["discovery_mode"], "full");
    for key in ["target", "sources", "scouting"] {
        assert_eq!(switched[key], saved[key], "{key}");
    }
}
