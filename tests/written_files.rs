#[path = "support/cli.rs"]
mod cli_support;

use cli_support::{IsolatedProfile, run_with_input};
use cqlmatic::environment::{Pack, PackData};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Output,
};

const MAP: &str = "cqlmatic/inventory";
const STATE: &str = "cqlmatic/inventory/state.json";
const INVENTORY: &str = "env inventory";
const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-01T01:00:00Z";

#[derive(PartialEq, Eq)]
enum Entry {
    Directory,
    File(Vec<u8>),
    Link(PathBuf),
}

fn snapshot(root: &Path, dir: &Path, entries: &mut BTreeMap<PathBuf, Entry>) {
    for child in fs::read_dir(dir).unwrap() {
        let child = child.unwrap();
        let path = child.path();
        let kind = child.file_type().unwrap();
        let entry = if kind.is_symlink() {
            Entry::Link(fs::read_link(&path).unwrap())
        } else if kind.is_dir() {
            snapshot(root, &path, entries);
            Entry::Directory
        } else {
            assert!(kind.is_file(), "unexpected file type at {path:?}");
            Entry::File(fs::read(&path).unwrap())
        };
        entries.insert(path.strip_prefix(root).unwrap().into(), entry);
    }
}

// A wildcard in a listed output name stands for a digest or a timestamp and digest.
fn allowed(path: &Path, rule: &str) -> bool {
    if path == Path::new(rule) {
        return true;
    }
    let Some((prefix, suffix)) = rule.split_once('*') else {
        return false;
    };
    let path = path.to_string_lossy().replace('\\', "/");
    let Some(name) = path
        .strip_prefix(prefix)
        .and_then(|p| p.strip_suffix(suffix))
    else {
        return false;
    };
    let hex = |s: &str, len| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    name.split_once('-').map_or_else(
        || hex(name, 64),
        |(stamp, digest)| {
            (16..=26).contains(&stamp.len())
                && stamp.ends_with('Z')
                && stamp
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b"TZ.".contains(&b))
                && hex(digest, 12)
        },
    )
}

struct Home(IsolatedProfile);

impl Home {
    fn new() -> Self {
        let home = Self(IsolatedProfile::new("written-files"));
        for dir in [
            MAP,
            "cqlmatic/setup",
            "scratch",
            "bin",
            ".copilot",
            ".claude",
        ] {
            fs::create_dir_all(home.path(dir)).unwrap();
        }
        let inventory = cqlmatic::inventory::InventoryState::new(START).unwrap();
        home.write(
            "other-inventory/state.json",
            &serde_json::to_vec(&inventory).unwrap(),
        );
        home.write(
            "work/inventory-copy.json",
            &serde_json::to_vec(&inventory).unwrap(),
        );
        home.write("work/notes.txt", b"one\r\ntwo\r\n");
        home.write("empty", b"");
        home.write(".codex/config.toml", b"# Keep this comment\r\n[mcp_servers.example_other]\r\nurl = \"https://example.invalid/mcp\"\r\n");
        #[cfg(unix)]
        std::os::unix::fs::symlink("work/notes.txt", home.path("note-link")).unwrap();
        home
    }

    fn path(&self, path: &str) -> PathBuf {
        self.0.path().join(path)
    }

    fn write(&self, path: &str, bytes: &[u8]) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn json(&self, path: &str, value: Value) {
        self.write(path, &serde_json::to_vec(&value).unwrap());
    }

    fn run(&self, args: &[&str], stdin: Option<&str>, exit: i32, allowed_paths: &[&str]) -> Output {
        let tree = || {
            let root = self.0.path();
            let mut entries = BTreeMap::new();
            snapshot(root, root, &mut entries);
            entries
        };
        let before = tree();
        let mut cmd = self.0.command();
        cmd.current_dir(self.path("work"))
            .env("PATH", self.path("bin"))
            .args(args);
        for key in ["TMPDIR", "TMP", "TEMP"] {
            cmd.env(key, self.path("scratch"));
        }
        #[cfg(windows)]
        cmd.env("ProgramFiles", self.0.path());
        let out = match stdin {
            Some(body) => run_with_input(&mut cmd, body.as_bytes()),
            None => cmd.output().unwrap(),
        };
        let after = tree();
        let paths: BTreeSet<_> = before.keys().chain(after.keys()).collect();
        let changes: Vec<_> = paths
            .into_iter()
            .filter(|p| before.get(*p) != after.get(*p))
            .collect();
        let unexpected: Vec<_> = changes
            .iter()
            .filter(|p| !allowed_paths.iter().any(|rule| allowed(p, rule)))
            .collect();
        assert!(
            unexpected.is_empty() && out.status.code() == Some(exit),
            "{args:?} {stdin:?}: expected exit {exit}, got {}, changed unexpected paths {unexpected:?}\n{}{}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            allowed_paths.is_empty() || !changes.is_empty(),
            "{args:?} did not exercise a write"
        );
        out
    }

    fn call(&self, cmd: &str, stdin: Option<&str>, exit: i32, paths: &str) -> Output {
        self.run(
            &cmd.split_whitespace().collect::<Vec<_>>(),
            stdin,
            exit,
            &paths.split_whitespace().collect::<Vec<_>>(),
        )
    }

    fn act(&self, cmd: &str, action: Value, exit: i32, paths: &str) -> Value {
        let body = json!({"schema_version":1,"action":action}).to_string();
        let out = self.call(
            &format!("{cmd} --json --request -"),
            Some(&body),
            exit,
            paths,
        );
        serde_json::from_slice(if exit == 2 { &out.stderr } else { &out.stdout }).unwrap()
    }
}

fn environment() -> Value {
    json!({"cloud":"us1","tenant":"00000000000000000000000000000000","view":"search-all"})
}

// A command changes only the files it was told to write and CQLmatic's own files: its state
// folder and the lock beside a file it writes. A command that refuses leaves every other
// file as it was.
#[test]
fn commands_respect_their_write_boundaries() {
    let home = Home::new();
    home.write("work/query.cql", b"count()\r\n");
    home.write("work/result.json", br#"{"result":[{"_count":"19"}]}"#);
    home.write("work/damaged.json", b"{");
    home.json("work/discover.json", json!({"schema_version":1,"environment":environment(),
        "start":START,"end":END,"sources":[{"repo":"example_repo"}],"max_queries":20,"max_seconds":90}));
    let pack = Pack::new(
        serde_json::from_value(environment()).unwrap(),
        START.into(),
        PackData::default(),
    )
    .unwrap();
    home.json("work/input-pack.json", json!(pack));
    home.json(
        "work/identity.json",
        json!({"client_id":"example-id","client_secret":"example-value"}),
    );
    #[cfg(unix)]
    restrict(&home.path("work/identity.json"), 0o600);

    home.write("work/exists.json", b"existing output bytes\n");
    #[rustfmt::skip]
    let cases = [
        ("status --json", 0, ""),
        ("status --request missing.json", 2, ""),
        ("status --connections", 0, ""),
        ("assess --query-file query.cql --result result.json", 0, ""),
        ("assess --query-file query.cql --result damaged.json", 2, ""),
        ("env identity --cloud us1 --view search-all --credentials-file identity.json", 0, ""),
        ("env identity --cloud us1 --view search-all --credentials-file missing.json", 2, ""),
        ("env import --from input-pack.json --out output-pack.json", 0, "work/output-pack.json work/.output-pack.json.lock"),
        ("env import --from damaged.json --out missing-output.json", 2, ""),
        ("env import --from input-pack.json --out exists.json", 2, "work/.exists.json.lock"),
        ("env import --from input-pack.json --check", 0, ""),
        ("env import --from input-pack.json --repair-out reviewed", 0, "work/reviewed work/reviewed/pack.json work/reviewed/repair-manifest.json work/.reviewed.lock"),
        ("env import --from damaged.json --repair-out reviewed-new", 2, ""),
        ("env inspect input-pack.json --summary", 0, ""),
        ("catalog --profile", 0, ""),
        ("env discover --request discover.json", 0, ""),
        ("env discover --request damaged.json", 2, ""),
        ("env discover --mcp --request discover.json --state relay.json --pack relay-pack.json --receipt receipt.json", 3, "work/relay.json work/.relay.json.lock work/.relay-pack.json.lock work/.receipt.json.lock"),
        ("env discover --mcp --request damaged.json --state bad-relay.json --pack bad-pack.json --receipt bad-receipt.json", 2, ""),
        ("env discover --mcp --request discover.json --state predecessor-relay.json --pack damaged.json --receipt predecessor-receipt.json", 2, "work/.predecessor-relay.json.lock work/.damaged.json.lock work/.predecessor-receipt.json.lock"),
        ("env discover --mcp --state relay.json --cancel", 3, "work/relay.json"),
        ("env discover --mcp --state relay.json --resume", 3, "work/relay.json"),
        ("env discover --mcp --state relay.json --answer bad", 2, ""),
    ];
    assert_eq!(cases.iter().filter(|(_, exit, _)| *exit == 2).count(), 10);
    for (cmd, exit, paths) in cases {
        home.call(cmd, None, exit, paths);
    }
    home.write("work/output-pack.json", b"{");
    home.call(
        "env import --from input-pack.json --out output-pack.json --replace",
        None,
        0,
        "work/output-pack.json",
    );
    inventory(&home);
    capture_and_skill(&home);
}

fn inventory(home: &Home) {
    let act = |action, paths: &str| home.act(INVENTORY, action, 0, paths);
    let discovery = json!({"kind":"prepare-discovery","start":START,"end":END,"max_queries":4,"max_seconds":60});
    home.act(
        INVENTORY,
        discovery.clone(),
        2,
        &format!("{MAP}/.state.json.lock"),
    );
    act(json!({"kind":"init"}), STATE);
    for action in [
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}),
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources",
            "context":"Example target","expected_sources":[{"repo":"example_repo"}]}),
        json!({"kind":"set-refresh-settings","automatic":false,"lookback":"30d"}),
    ] {
        act(action, STATE);
    }
    let intent = "count events where delta_id equals \"sample\"";
    home.run(
        &["generate", "--intent", intent, "--repo", "generated_repo"],
        None,
        0,
        &[STATE],
    );
    #[rustfmt::skip]
    let queries = [
        ("generate --jsonl", Some(r#"{"schema_version":1,"input":{"mode":"english","text":"count events where beta_id equals \"x\"","source":{"repo":"generated_repo"}},"context":{}}"#), 0, STATE),
        ("generate --json --request damaged.json", None, 2, ""),
        ("check --jsonl --inventory-state ../cqlmatic/inventory/state.json", Some(r##"{"schema_version":1,"query":"#repo=example_repo | gamma_id=\"x\" | head(2)","context":{}}"##), 0, STATE),
        ("check -", Some("#repo=example_repo | count("), 1, ""),
        ("check --file missing.cql", None, 2, ""),
        ("check --require-observed -", Some("#repo=example_repo | unfamiliar_id=\"x\" | head(2)"), 1, STATE),
    ];
    for (cmd, input, exit, paths) in queries {
        home.call(cmd, input, exit, paths);
    }
    home.write(
        "work/query.cql",
        b"#repo=example_repo | alpha_id=\"sample\" | head(2)\r\n",
    );
    home.call("check --json --file query.cql", None, 0, STATE);

    let state = std::path::absolute(home.path(STATE)).unwrap();
    let hash = cqlmatic::sha256_hex(state.to_string_lossy().as_bytes());
    let run = format!("{MAP}/inventory-{}-discovery-1", &hash[..12]);
    let relay = format!("{STATE} {run}/relay-state.json");
    let prepare = format!(
        "{relay} {run} {run}/.relay-state.json.lock {run}/.pack.json.lock {run}/.receipt.json.lock"
    );
    act(discovery, &prepare);
    for kind in ["pause-discovery", "resume-discovery"] {
        act(json!({"kind":kind}), &relay);
    }
    let step = act(json!({"kind":"next-probe"}), &relay);
    let probe = step["action"]["probe"]["probe_id"].as_str().unwrap();
    home.json("work/answer.json", json!({"result":[{"events":17}]}));
    let answer = |file| json!({"kind":"next-probe","answer":{"probe_id":probe,"result_file":file}});
    let wrong = act(
        json!({"kind":"next-probe","answer":{"probe_id":"p-unknown","result_file":"answer.json"}}),
        STATE,
    );
    assert_eq!(
        wrong["action"]["diagnostics"][0]["code"],
        "MCP_UNKNOWN_PROBE"
    );
    home.act(INVENTORY, answer("missing.json"), 2, "");
    let result = act(
        answer("answer.json"),
        &format!("{relay} {run}/pack.json {run}/receipt.json"),
    );
    assert_eq!(result["action"]["state"], "complete");

    let abandoned = format!("{MAP}/inventory-{}-import-2", &hash[..12]);
    let partial = format!("{abandoned}/pack.json");
    home.write(&partial, b"{");
    act(json!({"kind":"prune","dry_run":true}), "");
    let result = act(
        json!({"kind":"prune","dry_run":false}),
        &format!("{abandoned} {partial}"),
    );
    assert_eq!(result["action"]["removed_count"], 1);
    for kind in [
        "init",
        "prepare-discovery",
        "next-probe",
        "pause-discovery",
        "resume-discovery",
        "prune",
        "set-discovery-mode",
        "set-refresh-settings",
    ] {
        home.act(
            INVENTORY,
            json!({"kind":kind,"example_unknown_field":true}),
            2,
            "",
        );
    }
}

fn capture_and_skill(home: &Home) {
    let skill = "work/skills/cqlmatic-companion";
    let guides = "CONTRACTS ENVIRONMENT INVENTORY MCP-COMPANION QUERY-REFERENCE RESULT-ASSESSMENT SETUP TROUBLESHOOTING";
    let mut paths = format!("work/skills {skill} {skill}/SKILL.md {skill}/references");
    for guide in guides.split_whitespace() {
        paths.push_str(&format!(" {skill}/references/{guide}.md"));
    }
    home.call("skill install --dir skills", None, 0, &paths);
    home.call("skill install --dir skills", None, 0, "");
    let blocked = "work/blocked-skill/cqlmatic-companion";
    fs::create_dir_all(home.path(&format!("{blocked}/references/CONTRACTS.md"))).unwrap();
    home.write("work/blocked-skill/notes.txt", b"user notes");
    home.call(
        "skill install --dir blocked-skill",
        None,
        2,
        &format!("{blocked}/SKILL.md"),
    );
    home.call("skill install --dir notes.txt", None, 2, "");

    let capture = "env capture --client claude-code --server example_server";
    let captures = format!("{MAP}/state.json.captures");
    let feedback = format!("{MAP}/state.json.capture-feedback");
    home.json(
        ".claude/settings.json",
        json!({"hooks":{},"example_other":true}),
    );
    let install = format!("{capture} --install --program cqlmatic");
    home.call(&format!("{install} --dry-run"), None, 0, "");
    home.call(&install, None, 0, &format!(".claude/settings.json .claude/.settings.json.cqlmatic.lock {captures} {captures}/hooks.json {captures}/.hooks.json.lock"));
    home.call(
        &format!("{capture} --install --hooks example_wrong"),
        None,
        2,
        "",
    );
    // Damaged input and failed searches update the tally without recording a result.
    let now = time::OffsetDateTime::now_utc();
    let at = |hours| {
        (now - time::Duration::hours(hours))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let arguments = json!({"repository":"search-all","query_string":"#repo=example_repo | head(2)",
        "start":at(2),"end":at(1)});
    let rows = |field: &str| json!({"result":[{(field):"sample"}]}).to_string();
    let payload = json!({"hook_event_name":"PostToolUse","tool_name":"mcp__example_server__falcon_search_ngsiem",
        "tool_input":arguments,"tool_response":rows("alpha_id")});
    let paths = format!(
        "{STATE} {MAP}/query-observations {MAP}/query-observations/*.json {MAP}/query-observations/.*.json.lock \
        {feedback} {feedback}/in-flight {feedback}/meta.json {feedback}/.meta.json.lock \
        {captures} {captures}/*.cql {captures}/*.json {captures}/tally.json {captures}/.tally.json.lock"
    );
    home.call(capture, Some(&payload.to_string()), 0, &paths);

    home.call("env pass-through -- example-missing-server", None, 2, "");
    #[cfg(unix)]
    let server = ["/bin/cat"];
    #[cfg(windows)]
    let powershell = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    #[cfg(windows)]
    let server = [
        powershell.to_str().unwrap(),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "[Console]::Out.Write([Console]::In.ReadToEnd())",
    ];
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"falcon_search_ngsiem","arguments":arguments}});
    let reply = json!({"jsonrpc":"2.0","id":1,"result":{"isError":false,"content":[{"type":"text","text":rows("another_id")}]}});
    let input = format!("{call}\n{reply}\n");
    let args = [["env", "pass-through", "--"].as_slice(), &server].concat();
    let paths: Vec<_> = paths.split_whitespace().collect();
    assert_eq!(
        home.run(&args, Some(&input), 0, &paths).stdout,
        input.as_bytes()
    );
    let receipt: Value =
        serde_json::from_slice(&fs::read(home.path(&format!("{captures}/tally.json"))).unwrap())
            .unwrap();
    assert_eq!(receipt["recorded"], 2, "{receipt}");
    home.call(
        capture,
        Some("{"),
        0,
        &format!("{feedback}/meta.json {captures}/tally.json"),
    );
}

// Setup changes only its own state, the selected client configuration, and its lock.
// A refusal leaves every other file as it was.
#[test]
fn setup_respects_its_write_boundaries() {
    let home = Home::new();
    let state = "cqlmatic/setup/state.json cqlmatic/setup/.state.json.lock";
    let setup = |action, exit, paths| home.act("setup", action, exit, paths);
    home.call("setup --json", None, 1, "");
    setup(json!({"type":"preview","operation":"configure"}), 2, state);
    let manual = json!({"mode":"manual","client_id":"example-id","callback_url":"http://127.0.0.1:1234/callback"});
    let code = if cfg!(target_os = "macos") {
        "Library/Application Support/Code/User/mcp.json"
    } else {
        "Code/User/mcp.json"
    };
    for (client, program, config) in [
        ("copilot-cli", "", ".copilot/mcp-config.json"),
        ("copilot-app", "", ".copilot/mcp-config.json"),
        ("copilot-vscode", "", ".copilot/mcp-config.json"),
        ("claude-code", "claude", ".claude.json"),
        ("vs-code", "code", code),
        ("codex", "codex", ".codex/config.toml"),
    ] {
        let registration = if client == "claude-code" {
            json!({"mode":"cimd","metadata_url":"https://claude.ai/oauth/claude-code-client-metadata"})
        } else {
            manual.clone()
        };
        setup(
            json!({"type":"select","selection":{"client":client,"cloud":"us1",
            "server_name":"example_server","registration":registration}}),
            1,
            state,
        );
        setup(json!({"type":"apply","confirmation_sha256":"wrong"}), 2, "");
        let file = home.path(config);
        let config_paths = if program.is_empty() {
            if file.exists() {
                fs::remove_file(&file).unwrap();
            }
            vec![config, ".copilot/.mcp-config.json.lock"]
        } else {
            native_client(&home, program, config);
            vec![
                config,
                "cqlmatic/setup/backups",
                "cqlmatic/setup/backups/*.original",
            ]
        };
        let preview = || setup(json!({"type":"preview","operation":"configure"}), 1, state);
        let apply = |plan: Value| {
            json!({"schema_version":1,"action":{"type":"apply",
            "confirmation_sha256":plan["state"]["plan"]["confirmation_sha256"].as_str().unwrap()}})
            .to_string()
        };
        // Adding a Codex entry requires a terminal and can start browser sign-in.
        let input = apply(preview());
        if client == "codex" {
            let out = home.call("setup --json --request -", Some(&input), 2, "");
            assert_eq!(
                serde_json::from_slice::<Value>(&out.stderr).unwrap()["code"],
                "SETUP_INTERACTIVE_REQUIRED"
            );
            continue;
        }
        let paths: Vec<_> = state.split_whitespace().chain(config_paths).collect();
        home.run(
            &["setup", "--json", "--request", "-"],
            Some(&input),
            1,
            &paths,
        );
        assert!(
            fs::read_to_string(file).unwrap().contains("example_server"),
            "{client}"
        );
        home.call(
            "setup --json --request -",
            Some(&apply(preview())),
            1,
            state,
        );
    }
    setup(
        json!({"type":"select","selection":{"client":"external","host_id":"example-host","cloud":"us1",
        "server_name":"example_server","registration":{"mode":"host-managed"}}}),
        1,
        state,
    );
    home.json("work/host-report.json", json!({"schema_version":1,"client":"external","host_id":"example-host",
        "server_name":"example_server","endpoint":"https://mcp.crowdstrike.com/v1","authenticated":true,
        "tools":[{"name":"falcon_search_ngsiem","available":true}]}));
    setup(
        json!({"type":"import-discovery","file":"host-report.json"}),
        0,
        state,
    );
}

#[cfg(unix)]
fn restrict(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn native_client(home: &Home, name: &str, config: &str) {
    if name != "codex" {
        let collection = if name == "code" {
            "servers"
        } else {
            "mcpServers"
        };
        let old = json!({"type":"http","url":"https://example.invalid/mcp"});
        let mut added = json!({"type":"http","url":"https://mcp.crowdstrike.com/v1"});
        if name == "code" {
            added["oauth"] = json!({"clientId":"example-id"});
        }
        home.json(config, json!({(collection):{"example_other":old}}));
        home.json(
            "work/client-after.json",
            json!({(collection):{"example_other":old,"example_server":added}}),
        );
    }
    const HELP: &str = "--url --oauth-client-id --add-mcp --transport http --scope --client-id";
    #[cfg(unix)]
    let (suffix, script) = (
        "",
        format!(
            r#"#!/bin/sh
case "$*" in
  --version) echo 2.1.81 ;;
  *--help) echo '{HELP}' ;;
  'mcp list --json') echo '[]' ;;
  'mcp add '*|'--add-mcp '*) /bin/cp client-after.json "$HOME/{config}" ;;
  *) exit 9 ;;
esac
"#
        ),
    );
    #[cfg(windows)]
    let (suffix, script) = (
        ".cmd",
        format!(
            r#"@echo off
if "%~1"=="--version" (echo 2.1.81&exit /b 0)
if "%~1"=="--help" (echo {HELP}&exit /b 0)
if "%~1"=="--add-mcp" goto apply
if "%~3"=="--help" (echo {HELP}&exit /b 0)
if "%~2"=="list" (echo []&exit /b 0)
:apply
copy /Y client-after.json "%USERPROFILE%\{}" >nul
"#,
            config.replace('/', "\\")
        )
        .replace('\n', "\r\n"),
    );
    let path = format!("bin/{name}{suffix}");
    home.write(&path, script.as_bytes());
    #[cfg(unix)]
    restrict(&home.path(&path), 0o700);
}
