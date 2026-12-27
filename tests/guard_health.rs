#[path = "support/cli.rs"]
mod cli_support;

use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

const SERVER: &str = "synthetic-server";
const EVENT_FORMAT: &str = "cqlmatic-guard-events-v1";
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct Temp(PathBuf);

impl Temp {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cqlmatic-guard-health-{}-{id}-{label}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }

    fn state(&self) -> PathBuf {
        self.0.join("workflow/state.json")
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn isolated<'a>(command: &'a mut Command, home: &Path) -> &'a mut Command {
    cli_support::isolate(command, home)
        .env_remove("CQLMATIC_STATE")
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("LOCALAPPDATA", home.join("data"))
        .env("APPDATA", home.join("appdata"))
}

fn snapshot_tree(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut entries = Vec::new();
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let Ok(read) = fs::read_dir(dir) else {
            return;
        };
        for entry in read.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else if path.is_file() {
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                out.push((rel, fs::read(&path).unwrap()));
            }
        }
    }
    walk(root, root, &mut entries);
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

fn cqlmatic(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
    isolated(&mut cmd, home);
    cmd
}

fn run_json(cmd: &mut Command) -> Value {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "exit={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn settings_file(home: &Path, client: &str) -> PathBuf {
    match client {
        "claude-code" => home.join(".claude/settings.json"),
        "codex" => home.join(".codex/hooks.json"),
        other => panic!("unexpected client {other}"),
    }
}

fn search_args(query: &str) -> Value {
    json!({
        "repository": "third-party",
        "query_string": query,
        "start": "2026-12-10T00:00:00Z",
        "end": "2026-12-10T01:00:00Z"
    })
}

fn gateway_args(query: &str) -> Value {
    json!({
        "name": "falcon_search_ngsiem",
        "arguments": search_args(query)
    })
}

#[cfg(unix)]
fn run_in_shells(command: &str, payload: &[u8], home: &Path) -> Vec<std::process::Output> {
    use std::io::Write;
    use std::process::Stdio;
    let mut shells = vec![("/bin/sh", "-c"), ("/bin/bash", "-c"), ("/bin/bash", "-lc")];
    if Path::new("/bin/zsh").exists() {
        shells.extend([("/bin/zsh", "-c"), ("/bin/zsh", "-lc")]);
    }
    shells
        .into_iter()
        .map(|(shell, flag)| {
            let mut cmd = Command::new(shell);
            isolated(&mut cmd, home)
                .args([flag, command])
                .env_remove("ZDOTDIR")
                .env_remove("BASH_ENV")
                .env_remove("ENV")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let _ = child.stdin.take().unwrap().write_all(payload);
            child.wait_with_output().unwrap()
        })
        .collect()
}

#[test]
fn direct_install_check_upgrade_and_uninstall_preserve_manual_entries() {
    for client in ["claude-code", "codex"] {
        let dir = Temp::new(&format!("install-{client}"));
        let state = dir.state();
        let file = settings_file(&dir.0, client);
        fs::create_dir_all(file.parent().unwrap()).unwrap();

        // Install directly with the running executable (no --program).
        let installed = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--state"])
                .arg(&state),
        );
        assert_eq!(installed["installed"], true);
        let command = installed["command"].as_str().unwrap();
        assert!(!command.contains("Invoke-Expression"), "{command}");
        assert!(!command.contains("/bin/sh -c"), "{command}");

        // --check --json reports direct invocation, timeout_seconds, and elapsed_ms without writing.
        let before = snapshot_tree(&dir.0);
        let (code, line, stderr) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!((code, stderr.as_str()), (Some(0), ""), "{line}");
        let checked: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(checked["healthy"], true, "{checked}");
        assert_eq!(checked["guard"], "ok", "{checked}");
        assert_eq!(checked["invocation"], "direct", "{checked}");
        assert_eq!(checked["timeout_seconds"], 5, "{checked}");
        assert!(checked["elapsed_ms"].is_u64(), "{checked}");
        if cfg!(unix) {
            assert_eq!(snapshot_tree(&dir.0), before);
        }

        // Write a pre-upgrade wrapped hook (as emitted with --program) alongside an unrelated hook.
        let wrapped_preview = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--dry-run", "--program"])
                .arg(if cfg!(windows) {
                    format!("& '{}'", env!("CARGO_BIN_EXE_cqlmatic").replace('\'', "''"))
                } else {
                    format!(
                        "'{}'",
                        env!("CARGO_BIN_EXE_cqlmatic").replace('\'', r"'\''")
                    )
                })
                .arg("--state")
                .arg(&state),
        );
        let mut settings = wrapped_preview["entry"].clone();
        settings["hooks"]["PreToolUse"]
            .as_array_mut()
            .unwrap()
            .insert(
                0,
                json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep"}]}),
            );
        settings["hooks"]["PreToolUse"][1]["hooks"][0]["timeout"] = json!(9);
        fs::write(&file, serde_json::to_vec_pretty(&settings).unwrap()).unwrap();

        // --check still validates the pre-upgrade wrapped hook cleanly.
        let (code, line, stderr) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!((code, stderr.as_str()), (Some(0), ""), "{line}");
        let checked_wrapped: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(checked_wrapped["healthy"], true, "{checked_wrapped}");
        assert_eq!(
            checked_wrapped["invocation"], "wrapped",
            "{checked_wrapped}"
        );

        // Default --install upgrades the wrapped hook in place to direct form and preserves other hooks.
        let upgraded = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--state"])
                .arg(&state),
        );
        assert_eq!(upgraded["installed"], true);
        assert_eq!(upgraded["changed"], true);
        assert_eq!(
            upgraded["hooks"],
            json!({"capture": "present", "guard": "present"})
        );
        let after: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(after["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(
            after["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "echo keep"
        );
        assert_eq!(after["hooks"]["PreToolUse"][1]["hooks"][0]["timeout"], 9);
        assert_eq!(
            after["hooks"]["PreToolUse"][1]["hooks"][0]["command"],
            upgraded["command"]
        );

        // Second install is idempotent.
        let repeat = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--state"])
                .arg(&state),
        );
        assert_eq!(repeat["changed"], false);

        // --hooks none removes both owned hooks and keeps the unrelated hook intact.
        let removed = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--hooks", "none", "--state"])
                .arg(&state),
        );
        assert_eq!(
            removed["hooks"],
            json!({"capture": "removed", "guard": "removed"})
        );
        let final_settings: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            final_settings["hooks"]["PreToolUse"],
            json!([{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep"}]}])
        );
        assert_eq!(final_settings["hooks"]["PostToolUse"], json!([]));
    }
}

#[cfg(unix)]
#[test]
fn direct_unix_fail_open_handles_special_paths_missing_binary_and_errexit() {
    let dir = Temp::new("unix-fail-open");
    fs::write(dir.0.join(".zshenv"), "setopt ERR_EXIT\n").unwrap();
    fs::write(dir.0.join(".bash_profile"), "set -e\n").unwrap();
    let special = dir.0.join("guard folder's $data; (x)");
    fs::create_dir(&special).unwrap();
    let state = special.join("state.json");
    let copied_exe = special.join("cqlmatic");
    cli_support::copy_runner(&copied_exe);

    let mut install_cmd = Command::new(&copied_exe);
    isolated(&mut install_cmd, &dir.0)
        .args([
            "env",
            "capture",
            "--client",
            "claude-code",
            "--server",
            SERVER,
        ])
        .args(["--install", "--hooks", "guard", "--state"])
        .arg(&state);
    let installed = run_json(&mut install_cmd);
    let command = installed["command"].as_str().unwrap();
    assert!(command.starts_with("if out=$("), "{command}");
    assert!(!command.contains("/bin/sh -c"), "{command}");

    let deny_payload = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "s1",
        "tool_use_id": "c1",
        "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"),
        "tool_input": {"repository": "third-party", "query_string": "#repo=synthetic | sort(_count) | head(10)"}
    })
    .to_string();
    for out in run_in_shells(command, deny_payload.as_bytes(), &dir.0) {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "deny");
    }

    let pass_payload = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "s1",
        "tool_use_id": "c2",
        "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"),
        "tool_input": {"repository": "third-party", "query_string": "#type=synthetic | head(5)"}
    })
    .to_string();
    for out in run_in_shells(command, pass_payload.as_bytes(), &dir.0) {
        assert!(
            out.status.success() && out.stdout.is_empty() && out.stderr.is_empty(),
            "{out:?}"
        );
    }

    // Removing the binary after install must still fail open silently with exit 0.
    fs::remove_file(&copied_exe).unwrap();
    for out in run_in_shells(command, deny_payload.as_bytes(), &dir.0) {
        assert!(
            out.status.success() && out.stdout.is_empty() && out.stderr.is_empty(),
            "{out:?}"
        );
    }
}

#[test]
fn reconciles_mixed_timeouts_advisories_blocked_and_unobserved_jsonl() {
    let dir = Temp::new("mixed-jsonl");
    let events_path = dir.0.join("events.jsonl");
    let mut lines = Vec::new();
    lines.push(
        json!({
            "record": "header",
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "hook_scope": "paired-hooks",
            "rotated": false,
            "incomplete": false
        })
        .to_string(),
    );

    // 120 executed calls: 35 timeouts, 20 advisories, 65 silent unobserved.
    for i in 0..120u64 {
        let call_id = format!("exec-{i}");
        let query = format!("#type=synthetic | count() // q-{i}");
        let ts = format!("2026-12-10T01:{:02}:{:02}Z", i / 60, i % 60);
        lines.push(
            json!({
                "event": "tool_call",
                "session_id": "sess-alpha",
                "call_id": call_id,
                "timestamp": ts,
                "tool_name": format!("mcp__{SERVER}__execute_tool"),
                "executed": true,
                "arguments": gateway_args(&query)
            })
            .to_string(),
        );
        if i < 35 {
            lines.push(
                json!({
                    "event": "guard_outcome",
                    "session_id": "sess-alpha",
                    "call_id": format!("exec-{i}"),
                    "timestamp": ts,
                    "tool_name": format!("mcp__{SERVER}__execute_tool"),
                    "outcome": "timeout",
                    "duration_ms": 5000,
                    "arguments": gateway_args(&query)
                })
                .to_string(),
            );
        } else if i < 55 {
            lines.push(
                json!({
                    "event": "guard_outcome",
                    "session_id": "sess-alpha",
                    "call_id": format!("exec-{i}"),
                    "timestamp": ts,
                    "tool_name": format!("mcp__{SERVER}__execute_tool"),
                    "outcome": "advisory",
                    "arguments": gateway_args(&query)
                })
                .to_string(),
            );
        }
        // Pair capture outcomes for the first 10 executed calls.
        if i < 10 {
            lines.push(
                json!({
                    "event": "capture_outcome",
                    "session_id": "sess-alpha",
                    "call_id": format!("exec-{i}"),
                    "timestamp": ts,
                    "tool_name": format!("mcp__{SERVER}__execute_tool"),
                    "outcome": "not-creditable",
                    "arguments": gateway_args(&query)
                })
                .to_string(),
            );
        }
    }

    // 4 blocked searches (denied before execution).
    for i in 0..4u64 {
        let query = format!("#type=synthetic | sort(_count) | head(10) // b-{i}");
        lines.push(
            json!({
                "event": "guard_outcome",
                "session_id": "sess-alpha",
                "call_id": format!("blocked-{i}"),
                "timestamp": "2026-12-10T01:59:00Z",
                "tool_name": format!("mcp__{SERVER}__execute_tool"),
                "outcome": "denied",
                "arguments": gateway_args(&query)
            })
            .to_string(),
        );
    }

    // Unrelated tools, other server, and other client are cleanly ignored.
    lines.push(
        json!({
            "event": "tool_call",
            "session_id": "sess-alpha",
            "call_id": "non-search-1",
            "timestamp": "2026-12-10T01:59:10Z",
            "tool_name": "Bash",
            "arguments": {"command": "echo hi"}
        })
        .to_string(),
    );
    lines.push(
        json!({
            "event": "tool_call",
            "session_id": "sess-alpha",
            "call_id": "other-gateway-1",
            "timestamp": "2026-12-10T01:59:11Z",
            "tool_name": format!("mcp__{SERVER}__execute_tool"),
            "arguments": {"name": "list_repositories", "arguments": {}}
        })
        .to_string(),
    );
    lines.push(
        json!({
            "event": "tool_call",
            "session_id": "sess-alpha",
            "call_id": "other-srv-1",
            "timestamp": "2026-12-10T01:59:12Z",
            "tool_name": "mcp__other-server__falcon_search_ngsiem",
            "arguments": search_args("#type=synthetic | head(1)")
        })
        .to_string(),
    );
    lines.push(
        json!({
            "event": "tool_call",
            "client": "codex",
            "session_id": "sess-beta",
            "call_id": "other-cli-1",
            "timestamp": "2026-12-10T01:59:13Z",
            "tool_name": "mcp__synthetic_server__falcon_search_ngsiem",
            "arguments": search_args("#type=synthetic | head(1)")
        })
        .to_string(),
    );

    fs::write(&events_path, lines.join("\n") + "\n").unwrap();
    let before = snapshot_tree(&dir.0);

    let report = run_json(
        cqlmatic(&dir.0)
            .args([
                "env",
                "capture",
                "--client",
                "claude-code",
                "--server",
                SERVER,
                "--json",
                "--guard-events",
            ])
            .arg(&events_path),
    );
    assert_eq!(snapshot_tree(&dir.0), before, "must be strictly read-only");
    assert_eq!(report["read_only"], true);
    assert_eq!(report["source"]["hook_scope"], "paired-hooks");
    assert_eq!(report["counts"]["executed_calls"], 120);
    assert_eq!(report["counts"]["blocked_calls"], 4);
    assert_eq!(report["counts"]["explicit_guard_timeouts"], 35);
    assert_eq!(report["counts"]["explicit_guard_outcomes"]["advisory"], 20);
    assert_eq!(report["counts"]["explicit_guard_outcomes"]["denied"], 4);
    assert_eq!(report["counts"]["unobserved_executed_calls"], 65);
    assert_eq!(
        report["capture"]["matched_call_outcomes"]["not-creditable"],
        10
    );
    assert_eq!(report["capture"]["state_tally"], Value::Null);
    assert_eq!(report["ignored"]["other_tools"], 2);
    assert_eq!(report["ignored"]["other_servers"], 1);
    assert_eq!(report["ignored"]["other_clients"], 1);
    assert_eq!(report["coverage"]["status"], "partial");
    assert_eq!(report["coverage"]["can_determine_all_missed_checks"], false);
    assert_eq!(report["period"]["observed_start"], "2026-12-10T01:00:00Z");
    assert_eq!(report["period"]["observed_end"], "2026-12-10T01:59:00Z");

    // Partition sum invariant on executed calls.
    let c = &report["counts"];
    let sum = c["explicit_guard_timeouts"].as_u64().unwrap()
        + c["explicit_guard_other_failures"]["total"]
            .as_u64()
            .unwrap()
        + c["explicit_guard_outcomes"]["advisory"].as_u64().unwrap()
        + c["explicit_guard_outcomes"]["explicit_pass"]
            .as_u64()
            .unwrap()
        + c["unobserved_executed_calls"].as_u64().unwrap()
        + c["explicit_unknown_executed_calls"].as_u64().unwrap()
        + c["unverified_executed_calls"].as_u64().unwrap();
    assert_eq!(sum, c["executed_calls"].as_u64().unwrap());
}

#[test]
fn clean_control_distinguishes_silent_unobserved_from_explicit_pass_observer() {
    let dir = Temp::new("clean-control");

    // Control A: 200 executed calls, 0 guard events -> indeterminate (never inferred as pass).
    let silent_path = dir.0.join("silent.json");
    let silent_events: Vec<Value> = (0..200u64)
        .map(|i| {
            json!({
                "event": "tool_call",
                "session_id": "s-clean",
                "call_id": format!("c-{i}"),
                "timestamp": "2026-12-11T10:00:00Z",
                "tool_name": "mcp__synthetic_server__falcon_search_ngsiem",
                "arguments": search_args(&format!("#type=synthetic | head({})", i + 1))
            })
        })
        .collect();
    fs::write(
        &silent_path,
        json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "codex",
            "hook_scope": "guard-only",
            "events": silent_events
        })
        .to_string(),
    )
    .unwrap();

    let silent = run_json(
        cqlmatic(&dir.0)
            .args([
                "env",
                "capture",
                "--client",
                "codex",
                "--server",
                SERVER,
                "--json",
                "--guard-events",
            ])
            .arg(&silent_path),
    );
    assert_eq!(silent["counts"]["executed_calls"], 200);
    assert_eq!(silent["counts"]["explicit_guard_timeouts"], 0);
    assert_eq!(
        silent["counts"]["explicit_guard_outcomes"]["explicit_pass"],
        0
    );
    assert_eq!(silent["counts"]["unobserved_executed_calls"], 200);
    assert_eq!(silent["coverage"]["status"], "indeterminate");
    assert_eq!(silent["coverage"]["silent_pass_observable"], false);
    assert_eq!(silent["coverage"]["can_determine_all_missed_checks"], false);
    assert!(
        silent["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("cannot be determined")),
        "{silent}"
    );

    // Control B: same 200 calls with explicit opt-in observer recording every silent pass.
    let observed_path = dir.0.join("observed.json");
    let mut observed_events = Vec::new();
    for i in 0..200u64 {
        let args = search_args(&format!("#type=synthetic | head({})", i + 1));
        observed_events.push(json!({
            "event": "tool_call",
            "session_id": "s-clean",
            "call_id": format!("c-{i}"),
            "timestamp": "2026-12-11T10:00:00Z",
            "tool_name": "mcp__synthetic_server__falcon_search_ngsiem",
            "arguments": args
        }));
        observed_events.push(json!({
            "event": "guard_outcome",
            "session_id": "s-clean",
            "call_id": format!("c-{i}"),
            "timestamp": "2026-12-11T10:00:00Z",
            "tool_name": "mcp__synthetic_server__falcon_search_ngsiem",
            "outcome": "passed",
            "duration_ms": 180,
            "arguments": args
        }));
    }
    fs::write(
        &observed_path,
        json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "codex",
            "hook_scope": "guard-only",
            "silent_pass_observable": true,
            "events": observed_events
        })
        .to_string(),
    )
    .unwrap();

    let observed = run_json(
        cqlmatic(&dir.0)
            .args([
                "env",
                "capture",
                "--client",
                "codex",
                "--server",
                SERVER,
                "--json",
                "--guard-events",
            ])
            .arg(&observed_path),
    );
    assert_eq!(observed["counts"]["executed_calls"], 200);
    assert_eq!(observed["counts"]["explicit_guard_timeouts"], 0);
    assert_eq!(
        observed["counts"]["explicit_guard_outcomes"]["explicit_pass"],
        200
    );
    assert_eq!(observed["counts"]["unobserved_executed_calls"], 0);
    assert_eq!(observed["coverage"]["status"], "complete");
    assert_eq!(observed["coverage"]["silent_pass_observable"], true);
    assert_eq!(
        observed["coverage"]["can_determine_all_missed_checks"],
        true
    );
    assert_eq!(observed["warnings"], json!([]));
}

#[test]
fn separates_all_failure_modes_unknowns_conflicts_and_never_leaks_transcript() {
    let dir = Temp::new("edge-cases");
    let events_path = dir.0.join("edge.jsonl");
    let tool = format!("mcp__{SERVER}__falcon_search_ngsiem");
    let identical_args = search_args("SECRET_IDENTICAL_QUERY");
    let other_args = search_args("SECRET_MISMATCH_QUERY");

    let lines = vec![
        json!({
            "record": "header",
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "hook_scope": "guard-only",
            "rotated": true,
            "incomplete": true
        })
        .to_string(),
        // Repeated identical call 1: launch_failed (pre-launch stall / missing exe).
        json!({"event":"tool_call","session_id":"SECRET_SESS","call_id":"SECRET_CALL_1","timestamp":"2026-12-10T02:00:00Z","tool_name":tool,"arguments":identical_args}).to_string(),
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"SECRET_CALL_1","timestamp":"2026-12-10T02:00:00Z","tool_name":tool,"outcome":"launch_failed","arguments":identical_args}).to_string(),
        // Repeated identical call 2: identical arguments, distinct call_id, hook_failed.
        json!({"event":"tool_call","session_id":"SECRET_SESS","call_id":"SECRET_CALL_2","timestamp":"2026-12-10T02:01:00Z","tool_name":tool,"arguments":identical_args}).to_string(),
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"SECRET_CALL_2","timestamp":"2026-12-10T02:01:00Z","tool_name":tool,"outcome":"hook_failed","arguments":identical_args}).to_string(),
        // Repeated identical call 3: identical arguments, no guard event -> unobserved (not merged with 1 or 2).
        json!({"event":"tool_call","session_id":"SECRET_SESS","call_id":"SECRET_CALL_3","timestamp":"2026-12-10T02:02:00Z","tool_name":tool,"arguments":identical_args}).to_string(),
        // Call 4: other_failure + idempotent duplicate event.
        json!({"event":"tool_call","session_id":"SECRET_SESS","call_id":"SECRET_CALL_4","timestamp":"2026-12-10T02:03:00Z","tool_name":tool,"arguments":identical_args}).to_string(),
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"SECRET_CALL_4","timestamp":"2026-12-10T02:03:00Z","tool_name":tool,"outcome":"other_failure","arguments":identical_args}).to_string(),
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"SECRET_CALL_4","timestamp":"2026-12-10T02:03:00Z","tool_name":tool,"outcome":"other_failure","arguments":identical_args}).to_string(),
        // Call 5: explicit unknown guard outcome.
        json!({"event":"tool_call","session_id":"SECRET_SESS","call_id":"SECRET_CALL_5","timestamp":"2026-12-10T02:04:00Z","tool_name":tool,"arguments":identical_args}).to_string(),
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"SECRET_CALL_5","timestamp":"2026-12-10T02:04:00Z","tool_name":tool,"outcome":"unknown","arguments":identical_args}).to_string(),
        // Call 6: argument mismatch -> unverified, not credited as timeout.
        json!({"event":"tool_call","session_id":"SECRET_SESS","call_id":"SECRET_CALL_6","timestamp":"2026-12-10T02:05:00Z","tool_name":tool,"arguments":identical_args}).to_string(),
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"SECRET_CALL_6","timestamp":"2026-12-10T02:05:00Z","tool_name":tool,"outcome":"timeout","arguments":other_args}).to_string(),
        // Call 7: denied AND executed contradiction -> conflict + unverified.
        json!({"event":"tool_call","session_id":"SECRET_SESS","call_id":"SECRET_CALL_7","timestamp":"2026-12-10T02:06:00Z","tool_name":tool,"executed":true,"arguments":identical_args}).to_string(),
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"SECRET_CALL_7","timestamp":"2026-12-10T02:06:00Z","tool_name":tool,"outcome":"denied","arguments":identical_args}).to_string(),
        // Call 8: blocked with explicit executed=false -> blocked_calls.
        json!({"event":"tool_call","session_id":"SECRET_SESS","call_id":"SECRET_CALL_8","timestamp":"2026-12-10T02:07:00Z","tool_name":tool,"executed":false,"arguments":identical_args}).to_string(),
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"SECRET_CALL_8","timestamp":"2026-12-10T02:07:00Z","tool_name":tool,"outcome":"denied","arguments":identical_args}).to_string(),
        // Call 9: missing arguments on guard_outcome -> unverified.
        json!({"event":"tool_call","session_id":"SECRET_SESS","call_id":"SECRET_CALL_9","timestamp":"2026-12-10T02:08:00Z","tool_name":tool,"arguments":identical_args}).to_string(),
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"SECRET_CALL_9","timestamp":"2026-12-10T02:08:00Z","tool_name":tool,"outcome":"timeout"}).to_string(),
        // Missing call_id -> missing_identity_events.
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","timestamp":"2026-12-10T02:09:00Z","tool_name":tool,"outcome":"timeout","arguments":identical_args}).to_string(),
        // Orphan timeout with no tool_call -> unmatched_guard_events.
        json!({"event":"guard_outcome","session_id":"SECRET_SESS","call_id":"ORPHAN_1","timestamp":"2026-12-10T02:10:00Z","tool_name":tool,"outcome":"timeout","arguments":identical_args}).to_string(),
        // Malformed mid-stream line containing sentinel text.
        "{\"event\":\"tool_call\", SECRET_MALFORMED_LINE".to_owned(),
    ];
    // Append a trailing incomplete line with no final newline.
    let raw = format!(
        "{}\n{{\"event\":\"tool_call\",\"session_id\":\"PARTIAL",
        lines.join("\n")
    );
    fs::write(&events_path, raw).unwrap();

    let report = run_json(
        cqlmatic(&dir.0)
            .args([
                "env",
                "capture",
                "--client",
                "claude-code",
                "--server",
                SERVER,
                "--json",
                "--guard-events",
            ])
            .arg(&events_path),
    );
    assert_eq!(report["source"]["log_rotated"], true);
    assert_eq!(report["source"]["log_incomplete"], true);
    assert_eq!(report["source"]["truncated_trailing_line"], true);
    assert_eq!(report["counts"]["executed_calls"], 8);
    assert_eq!(report["counts"]["blocked_calls"], 1);
    assert_eq!(report["counts"]["explicit_guard_timeouts"], 0);
    assert_eq!(
        report["counts"]["explicit_guard_other_failures"]["total"],
        3
    );
    assert_eq!(
        report["counts"]["explicit_guard_other_failures"]["launch_failed"],
        1
    );
    assert_eq!(
        report["counts"]["explicit_guard_other_failures"]["hook_failed"],
        1
    );
    assert_eq!(
        report["counts"]["explicit_guard_other_failures"]["other_failure"],
        1
    );
    assert_eq!(report["counts"]["unobserved_executed_calls"], 1);
    assert_eq!(report["counts"]["explicit_unknown_executed_calls"], 1);
    assert_eq!(report["counts"]["unverified_executed_calls"], 3);
    assert_eq!(report["unknowns"]["missing_identity_events"], 1);
    assert_eq!(report["unknowns"]["missing_argument_events"], 1);
    assert_eq!(report["unknowns"]["argument_mismatches"], 1);
    assert_eq!(report["unknowns"]["conflicting_outcomes"], 1);
    assert_eq!(report["unknowns"]["unmatched_guard_events"], 1);
    assert_eq!(report["unknowns"]["duplicate_events"], 1);
    assert_eq!(report["unknowns"]["malformed_records"], 1);

    // Neither JSON nor human output leaks any raw query, session, call ID, or malformed line.
    let human = cqlmatic(&dir.0)
        .args([
            "env",
            "capture",
            "--client",
            "claude-code",
            "--server",
            SERVER,
            "--guard-events",
        ])
        .arg(&events_path)
        .output()
        .unwrap();
    assert!(human.status.success());
    let human_text = String::from_utf8(human.stdout).unwrap();
    let json_text = report.to_string();
    for secret in [
        "SECRET_IDENTICAL_QUERY",
        "SECRET_MISMATCH_QUERY",
        "SECRET_SESS",
        "SECRET_CALL_1",
        "ORPHAN_1",
        "SECRET_MALFORMED_LINE",
    ] {
        assert!(!json_text.contains(secret), "JSON leaked {secret}");
        assert!(!human_text.contains(secret), "text leaked {secret}");
    }
}

#[test]
fn status_guard_events_is_opt_in_read_only_and_bounded_across_all_views() {
    let dir = Temp::new("status-opt-in");
    let state = dir.state();
    // Place an event file beside state AND under ~/.claude to prove default status never reads it.
    let stray = dir.0.join(".claude/guard-events.jsonl");
    fs::create_dir_all(stray.parent().unwrap()).unwrap();
    let events_path = dir.0.join("live-guard-events.jsonl");
    let content = [
        json!({
            "record": "header",
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "hook_scope": "paired-hooks"
        })
        .to_string(),
        json!({
            "event": "tool_call",
            "session_id": "s-live",
            "call_id": "c-live-1",
            "timestamp": "2026-12-10T05:00:00Z",
            "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"),
            "arguments": search_args("#type=synthetic | head(5)")
        })
        .to_string(),
        json!({
            "event": "guard_outcome",
            "session_id": "s-live",
            "call_id": "c-live-1",
            "timestamp": "2026-12-10T05:00:05Z",
            "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"),
            "outcome": "timeout",
            "duration_ms": 5000,
            "arguments": search_args("#type=synthetic | head(5)")
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";
    fs::write(&events_path, &content).unwrap();
    fs::write(&stray, &content).unwrap();

    // Seed a synthetic capture tally beside state to verify read-only surfacing.
    let captures_dir = dir.0.join("workflow/state.json.captures");
    fs::create_dir_all(&captures_dir).unwrap();
    fs::write(
        captures_dir.join("tally.json"),
        json!({
            "recorded": 2,
            "not-creditable": 5,
            "check-disagreement:CQL_UNSUPPORTED_FUNCTION synthetic.privateName": 1
        })
        .to_string(),
    )
    .unwrap();

    // 1. Default status without --guard-events emits no guard_health key and touches nothing.
    let before = snapshot_tree(&dir.0);
    let plain = run_json(
        cqlmatic(&dir.0)
            .args(["status", "--json", "--state"])
            .arg(&state),
    );
    assert!(plain.get("guard_health").is_none(), "{plain}");
    assert_eq!(snapshot_tree(&dir.0), before);

    // 2. Full status --json --guard-events attaches guard_health + state tally read-only.
    let full = run_json(
        cqlmatic(&dir.0)
            .args(["status", "--json", "--state"])
            .arg(&state)
            .arg("--guard-events")
            .arg(&events_path)
            .args(["--guard-client", "claude-code", "--guard-server", SERVER]),
    );
    assert_eq!(full["guard_health"]["counts"]["executed_calls"], 1);
    assert_eq!(full["guard_health"]["counts"]["explicit_guard_timeouts"], 1);
    assert_eq!(
        full["guard_health"]["capture"]["state_tally"],
        json!({"recorded": 2, "not-creditable": 5})
    );
    assert_eq!(
        full["capture"]["check_disagreements"]["diagnostics"],
        json!({"CQL_UNSUPPORTED_FUNCTION": 1})
    );
    assert_eq!(snapshot_tree(&dir.0), before);

    // The published schema has every section of the full output.
    let schema = run_json(cqlmatic(&dir.0).args(["--schema", "status"]));
    let listed = &schema["$defs"]["InventoryStatus"]["properties"];
    for output in [&plain, &full] {
        assert!(output["capture"].is_object(), "{output}");
        for key in output.as_object().unwrap().keys() {
            assert!(listed[key].is_object(), "schemas/status.json has no {key}");
        }
    }

    // 3. Summary status --json --summary --guard-events includes guard_health.
    let summary = run_json(
        cqlmatic(&dir.0)
            .args(["status", "--json", "--summary", "--state"])
            .arg(&state)
            .arg("--guard-events")
            .arg(&events_path),
    );
    assert_eq!(
        summary["guard_health"]["counts"]["explicit_guard_timeouts"],
        1
    );

    // 4. Brief status --json --brief --guard-events stays within 4096 bytes.
    let brief_out = cqlmatic(&dir.0)
        .args(["status", "--json", "--brief", "--state"])
        .arg(&state)
        .arg("--guard-events")
        .arg(&events_path)
        .output()
        .unwrap();
    assert!(brief_out.status.success());
    assert!(
        brief_out.stdout.len() <= 4096,
        "brief exceeded 4096 bytes: {}",
        brief_out.stdout.len()
    );
    let brief: Value = serde_json::from_slice(&brief_out.stdout).unwrap();
    assert_eq!(brief["guard_health"]["explicit_guard_timeouts"], 1);
    assert_eq!(brief["guard_health"]["executed_calls"], 1);

    // 5. Human text status --guard-events appends the Guard health section.
    let text_out = cqlmatic(&dir.0)
        .args(["status", "--state"])
        .arg(&state)
        .arg("--guard-events")
        .arg(&events_path)
        .output()
        .unwrap();
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(
        text.contains("Guard health (opt-in read-only, cqlmatic-guard-events-v1):"),
        "{text}"
    );
    assert!(text.contains("timeouts=1"), "{text}");
    assert!(
        text.contains("State capture tally (cumulative, separate from guard):"),
        "{text}"
    );
    assert_eq!(snapshot_tree(&dir.0), before);
}

#[test]
fn rejects_unrecognized_logs_invalid_clients_and_warns_on_pass_through_scope() {
    let dir = Temp::new("rejections");

    // Raw non-v1 log is rejected instead of claiming 0 missed checks.
    let raw = dir.0.join("raw.jsonl");
    fs::write(&raw, "{\"role\":\"assistant\",\"message\":\"hello\"}\n").unwrap();
    let bad = cqlmatic(&dir.0)
        .args([
            "env",
            "capture",
            "--client",
            "claude-code",
            "--server",
            SERVER,
            "--json",
            "--guard-events",
        ])
        .arg(&raw)
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&bad.stderr).unwrap();
    assert_eq!(err["code"], "GUARD_HEALTH_INPUT");

    // Non-guard client refused on env capture --guard-events.
    let non_guard = cqlmatic(&dir.0)
        .args([
            "env",
            "capture",
            "--client",
            "cursor",
            "--server",
            SERVER,
            "--guard-events",
        ])
        .arg(&raw)
        .output()
        .unwrap();
    assert_eq!(non_guard.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&non_guard.stderr).unwrap();
    assert_eq!(err["code"], "CLI_INPUT");

    // Pass-through scope via status --guard-events emits explicit PreToolUse limitation warning.
    let pt = dir.0.join("pass-through.json");
    fs::write(
        &pt,
        json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "pass-through",
            "hook_scope": "pass-through",
            "events": [{
                "event": "tool_call",
                "session_id": "pt-s1",
                "call_id": "pt-c1",
                "timestamp": "2026-12-10T06:00:00Z",
                "tool_name": "falcon_search_ngsiem",
                "arguments": search_args("#type=synthetic | head(5)")
            }]
        })
        .to_string(),
    )
    .unwrap();
    let pt_status = run_json(
        cqlmatic(&dir.0)
            .args(["status", "--json", "--state"])
            .arg(dir.state())
            .arg("--guard-events")
            .arg(&pt)
            .args(["--guard-client", "pass-through"]),
    );
    assert_eq!(
        pt_status["guard_health"]["source"]["hook_scope"],
        "pass-through"
    );
    assert_eq!(pt_status["guard_health"]["counts"]["executed_calls"], 1);
    assert!(
        pt_status["guard_health"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w
                .as_str()
                .unwrap()
                .contains("does not run the PreToolUse guard")),
        "{pt_status}"
    );
}

fn check_guard_raw(
    home: &Path,
    client: &str,
    state: &Path,
    json: bool,
) -> (Option<i32>, String, String) {
    let mut cmd = cqlmatic(home);
    cmd.args(["env", "capture", "--client", client, "--server", SERVER])
        .args(["--check", "--state"])
        .arg(state);
    if json {
        cmd.arg("--json");
    }
    let out = cli_support::guard_check(&mut cmd);
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).trim_end().to_owned(),
        String::from_utf8_lossy(&out.stderr).trim_end().to_owned(),
    )
}

fn legacy_unbuffered_wrapper(direct: &str) -> String {
    if cfg!(windows) {
        let escaped = direct.replace('\'', "''");
        format!("try {{ Invoke-Expression '{escaped}' 2>$null }} catch {{}}; exit 0")
    } else {
        let escaped = direct.replace('\'', "'\\''");
        format!("/bin/sh -c '{escaped}' 2>/dev/null; exit 0")
    }
}

fn bare_guard_command(client: &str, exe: &Path, state: &Path) -> String {
    let server = if client == "codex" {
        SERVER.replace('-', "_")
    } else {
        SERVER.to_owned()
    };
    let exe_str = exe.to_str().unwrap();
    let state_str = state.to_str().unwrap();
    if cfg!(windows) {
        let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
        format!(
            "& {} env capture --client {client} --server {} --state {}",
            q(exe_str),
            q(&server),
            q(state_str)
        )
    } else {
        let q = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        format!(
            "{} env capture --client {client} --server {} --state {}",
            q(exe_str),
            q(&server),
            q(state_str)
        )
    }
}

#[test]
fn check_rejects_bad_timeout_shell_failure_policy_duplicates_and_malformed_settings() {
    let expected_version = env!("CARGO_PKG_VERSION");
    for client in ["claude-code", "codex"] {
        let dir = Temp::new(&format!("check-config-{client}"));
        let state = dir.state();
        let file = settings_file(&dir.0, client);

        run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--state"])
                .arg(&state),
        );
        let base: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();

        // Valid baseline passes with exact version metadata.
        let (code, line, stderr) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!(code, Some(0), "{client}: {line} {stderr}");
        assert!(stderr.is_empty(), "{stderr}");
        let ok: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(ok["healthy"], true, "{ok}");
        assert_eq!(ok["guard"], "ok", "{ok}");
        assert_eq!(ok["needs_upgrade"], false, "{ok}");
        assert_eq!(ok["installed_version"], expected_version, "{ok}");
        assert_eq!(ok["expected_version"], expected_version, "{ok}");

        // Valid user overrides pass --check cleanly.
        let mut custom = base.clone();
        custom["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = json!(12);
        custom["hooks"]["PreToolUse"][0]["hooks"][0]["async"] = json!(false);
        custom["hooks"]["PreToolUse"][0]["hooks"][0]["statusMessage"] = json!("checking");
        if !cfg!(windows) && client == "claude-code" {
            custom["hooks"]["PreToolUse"][0]["hooks"][0]["shell"] = json!("bash");
        }
        fs::write(&file, serde_json::to_vec_pretty(&custom).unwrap()).unwrap();
        let (code, line, stderr) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!(code, Some(0), "{client} valid overrides: {line} {stderr}");
        let ok: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(ok["healthy"], true, "{ok}");
        assert_eq!(ok["timeout_seconds"], 5, "{ok}");

        // Bad timeout, shell, failure policy, async, type, bare/legacy wrapper, and duplicates.
        let bare = bare_guard_command(client, Path::new(env!("CARGO_BIN_EXE_cqlmatic")), &state);
        let legacy_wrap = legacy_unbuffered_wrapper(&bare);
        type SettingsMutator = Box<dyn Fn(&mut Value)>;
        let mut cases: Vec<(&str, SettingsMutator)> = vec![
            (
                "timeout=0",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = json!(0);
                }),
            ),
            (
                "timeout=-5",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = json!(-5);
                }),
            ),
            (
                "timeout=string",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = json!("5");
                }),
            ),
            (
                "timeout=null",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = Value::Null;
                }),
            ),
            (
                "timeout=huge",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = json!(9999);
                }),
            ),
            (
                "timeout=missing",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("timeout");
                }),
            ),
            (
                "shell=bogus",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["shell"] = json!("bogus-shell");
                }),
            ),
            (
                "shell=number",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["shell"] = json!(123);
                }),
            ),
            (
                "async=non-bool",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["async"] = json!("false");
                }),
            ),
            (
                "type=prompt",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["type"] = json!("prompt");
                }),
            ),
            (
                "type=missing",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("type");
                }),
            ),
            (
                "bare-command",
                Box::new(move |s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = json!(bare.clone());
                }),
            ),
            (
                "legacy-unbuffered-wrapper",
                Box::new(move |s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = json!(legacy_wrap.clone());
                }),
            ),
            (
                "duplicate-entries",
                Box::new(|s| {
                    let dup = s["hooks"]["PreToolUse"][0].clone();
                    s["hooks"]["PreToolUse"].as_array_mut().unwrap().push(dup);
                }),
            ),
            (
                "duplicate-handlers-in-entry",
                Box::new(|s| {
                    let dup = s["hooks"]["PreToolUse"][0]["hooks"][0].clone();
                    s["hooks"]["PreToolUse"][0]["hooks"]
                        .as_array_mut()
                        .unwrap()
                        .push(dup);
                }),
            ),
            (
                "valid-plus-wrong-matcher-duplicate",
                Box::new(|s| {
                    let mut dup = s["hooks"]["PreToolUse"][0].clone();
                    dup["matcher"] = json!("mcp__other__.*");
                    s["hooks"]["PreToolUse"].as_array_mut().unwrap().push(dup);
                }),
            ),
        ];

        if client == "claude-code" {
            cases.push((
                "claude-onFailure=missing",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("onFailure");
                }),
            ));
            cases.push((
                "claude-onFailure=block",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] = json!("block");
                }),
            ));
            cases.push((
                "claude-shell=wrong-platform",
                Box::new(|s| {
                    if cfg!(windows) {
                        s["hooks"]["PreToolUse"][0]["hooks"][0]
                            .as_object_mut()
                            .unwrap()
                            .remove("shell");
                    } else {
                        s["hooks"]["PreToolUse"][0]["hooks"][0]["shell"] = json!("powershell");
                    }
                }),
            ));
        } else {
            cases.push((
                "codex-shell=bash",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["shell"] = json!("bash");
                }),
            ));
            cases.push((
                "codex-shell=powershell",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["shell"] = json!("powershell");
                }),
            ));
            cases.push((
                "codex-onFailure=block",
                Box::new(|s| {
                    s["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] = json!("block");
                }),
            ));
        }

        for (label, mutate) in cases {
            let mut mutated = base.clone();
            mutate(&mut mutated);
            fs::write(&file, serde_json::to_vec_pretty(&mutated).unwrap()).unwrap();
            let (code, line, stderr) = check_guard_raw(&dir.0, client, &state, true);
            assert_eq!(code, Some(1), "{client} {label}: {line} {stderr}");
            assert!(stderr.is_empty(), "{stderr}");
            let answer: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(answer["healthy"], false, "{client} {label}: {answer}");
            assert_eq!(answer["guard"], "unusable", "{client} {label}: {answer}");
            assert_eq!(answer["needs_upgrade"], true, "{client} {label}: {answer}");
            assert_eq!(answer["client"], client, "{client} {label}: {answer}");

            let (hcode, hline, _) = check_guard_raw(&dir.0, client, &state, false);
            assert_eq!(hcode, Some(1), "{client} {label}: {hline}");
            assert!(
                hline.starts_with("failed: ") && hline.contains(client),
                "{client} {label}: {hline}"
            );
        }

        // Malformed settings files must report unreadable-settings and be untouched by --install.
        for (label, raw) in [
            ("invalid-json", b"{".as_slice()),
            ("bom-prefix", b"\xEF\xBB\xBF{\"hooks\":{}}".as_slice()),
            ("duplicate-keys", br#"{"hooks":{},"hooks":{}}"#.as_slice()),
            (
                "non-object-entry",
                br#"{"hooks":{"PreToolUse":["bad"]}}"#.as_slice(),
            ),
            (
                "non-array-entry-hooks",
                br#"{"hooks":{"PreToolUse":[{"matcher":"x","hooks":{}}]}}"#.as_slice(),
            ),
        ] {
            fs::write(&file, raw).unwrap();
            let (code, line, _) = check_guard_raw(&dir.0, client, &state, true);
            assert_eq!(code, Some(1), "{client} {label}: {line}");
            let answer: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(answer["healthy"], false, "{client} {label}: {answer}");
            assert_eq!(
                answer["guard"], "unreadable-settings",
                "{client} {label}: {answer}"
            );
            if matches!(label, "invalid-json" | "bom-prefix" | "duplicate-keys") {
                let install_out = run_json(
                    cqlmatic(&dir.0)
                        .args(["env", "capture", "--client", client, "--server", SERVER])
                        .args(["--install", "--state"])
                        .arg(&state),
                );
                assert_eq!(install_out["installed"], false, "{client} {label}");
                assert_eq!(fs::read(&file).unwrap(), raw, "{client} {label}");
            }
        }

        #[cfg(unix)]
        {
            fs::remove_file(&file).unwrap();
            std::os::unix::fs::symlink(dir.0.join("missing-target.json"), &file).unwrap();
            let (code, line, _) = check_guard_raw(&dir.0, client, &state, true);
            assert_eq!(code, Some(1), "{client} broken symlink: {line}");
            let answer: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(answer["guard"], "unreadable-settings", "{answer}");
        }
    }
}

#[test]
fn upgrade_backfills_managed_fields_deduplicates_and_is_idempotent_for_both_clients() {
    for client in ["claude-code", "codex"] {
        let dir = Temp::new(&format!("upgrade-backfill-{client}"));
        let state = dir.state();
        let file = settings_file(&dir.0, client);
        fs::create_dir_all(file.parent().unwrap()).unwrap();

        let bare = bare_guard_command(client, Path::new(env!("CARGO_BIN_EXE_cqlmatic")), &state);
        let legacy_wrap = legacy_unbuffered_wrapper(&bare);
        let server = if client == "codex" {
            SERVER.replace('-', "_")
        } else {
            SERVER.to_owned()
        };
        let guard_matcher = format!("mcp__{server}__.*");
        let capture_matcher = "mcp__.+__(falcon_search_ngsiem|execute_tool)$";

        // Seed degraded settings with unrelated settings/hooks, legacy wrapper, missing/bad
        // managed fields, extra user note, and duplicate owned guard handlers.
        let degraded = json!({
            "theme": "synthetic",
            "nested": {"keep": [1, 2]},
            "hooks": {
                "PostToolUse": [
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep-post"}]},
                    {"matcher": capture_matcher, "hooks": [{
                        "command": legacy_wrap,
                        "shell": "bogus-shell",
                        "note": "keep-capture-note"
                    }]}
                ],
                "PreToolUse": [
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep-pre"}]},
                    {"matcher": guard_matcher, "hooks": [
                        {
                            "command": legacy_wrap,
                            "async": true,
                            "shell": "bogus-shell",
                            "onFailure": "block",
                            "note": "keep-guard-note"
                        },
                        {
                            "type": "command",
                            "command": legacy_wrap,
                            "timeout": 0
                        }
                    ]},
                    {"matcher": guard_matcher, "hooks": [{
                        "type": "command",
                        "command": legacy_wrap,
                        "timeout": 5
                    }]}
                ]
            }
        });
        fs::write(&file, serde_json::to_vec_pretty(&degraded).unwrap()).unwrap();

        // Unhealthy before upgrade.
        let (code, line, _) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!(code, Some(1), "{client}: {line}");
        let pre: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(pre["healthy"], false, "{pre}");
        assert_eq!(pre["guard"], "unusable", "{pre}");

        // Upgrade #1 backfills managed fields, removes bad fields/duplicates, keeps unrelated data.
        let upgraded = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--state"])
                .arg(&state),
        );
        assert_eq!(upgraded["installed"], true, "{upgraded}");
        assert_eq!(upgraded["changed"], true, "{upgraded}");
        let saved: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(saved["theme"], "synthetic");
        assert_eq!(saved["nested"], json!({"keep": [1, 2]}));

        let pre_entries = saved["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_entries.len(), 2, "{saved}");
        assert_eq!(pre_entries[0]["hooks"][0]["command"], "echo keep-pre");
        let guard_handlers = pre_entries[1]["hooks"].as_array().unwrap();
        assert_eq!(guard_handlers.len(), 1, "{saved}");
        let guard_h = &guard_handlers[0];
        assert_eq!(guard_h["type"], "command", "{guard_h}");
        assert_eq!(guard_h["command"], upgraded["command"], "{guard_h}");
        assert_eq!(guard_h["timeout"], 5, "{guard_h}");
        assert!(guard_h.get("async").is_none(), "{guard_h}");
        assert_eq!(guard_h["note"], "keep-guard-note", "{guard_h}");
        if client == "claude-code" {
            assert_eq!(guard_h["onFailure"], "continue", "{guard_h}");
        } else {
            assert!(guard_h.get("onFailure").is_none(), "{guard_h}");
        }
        if cfg!(windows) && client == "claude-code" {
            assert_eq!(guard_h["shell"], "powershell", "{guard_h}");
        } else {
            assert!(guard_h.get("shell").is_none(), "{guard_h}");
        }

        let post_entries = saved["hooks"]["PostToolUse"].as_array().unwrap();
        assert_eq!(post_entries.len(), 2, "{saved}");
        assert_eq!(post_entries[0]["hooks"][0]["command"], "echo keep-post");
        let cap_h = &post_entries[1]["hooks"][0];
        assert_eq!(cap_h["type"], "command", "{cap_h}");
        assert_eq!(cap_h["async"], true, "{cap_h}");
        assert_eq!(cap_h["note"], "keep-capture-note", "{cap_h}");

        // Healthy after upgrade #1.
        let (code, line, _) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!(code, Some(0), "{client}: {line}");
        let healthy: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(healthy["healthy"], true, "{healthy}");
        assert_eq!(healthy["guard"], "ok", "{healthy}");

        // Upgrade #2 is idempotent and writes zero byte changes.
        let bytes_after_first = fs::read(&file).unwrap();
        let repeat = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--state"])
                .arg(&state),
        );
        assert_eq!(repeat["installed"], true, "{repeat}");
        assert_eq!(repeat["changed"], false, "{repeat}");
        assert_eq!(fs::read(&file).unwrap(), bytes_after_first);

        // Valid user overrides survive a repair upgrade (e.g. custom timeout=11 and Unix bash shell).
        let mut override_settings = saved.clone();
        override_settings["hooks"]["PreToolUse"][1]["hooks"][0]["timeout"] = json!(11);
        if client == "claude-code" {
            override_settings["hooks"]["PreToolUse"][1]["hooks"][0]
                .as_object_mut()
                .unwrap()
                .remove("onFailure");
            if !cfg!(windows) {
                override_settings["hooks"]["PreToolUse"][1]["hooks"][0]["shell"] = json!("bash");
            }
        } else {
            override_settings["hooks"]["PreToolUse"][1]["hooks"][0]["command"] =
                json!(legacy_wrap.clone());
        }
        fs::write(
            &file,
            serde_json::to_vec_pretty(&override_settings).unwrap(),
        )
        .unwrap();
        let repaired = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--state"])
                .arg(&state),
        );
        assert_eq!(repaired["changed"], true, "{repaired}");
        let after_repair: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        let repaired_h = &after_repair["hooks"]["PreToolUse"][1]["hooks"][0];
        assert_eq!(repaired_h["timeout"], 11, "{repaired_h}");
        if client == "claude-code" {
            assert_eq!(repaired_h["onFailure"], "continue", "{repaired_h}");
            if !cfg!(windows) {
                assert_eq!(repaired_h["shell"], "bash", "{repaired_h}");
            }
        }
        let (code, line, _) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!(code, Some(0), "{client} after override repair: {line}");

        // A guard entry whose matcher key was dropped is backfilled cleanly without duplicating.
        let mut no_matcher = after_repair.clone();
        no_matcher["hooks"]["PreToolUse"][1]
            .as_object_mut()
            .unwrap()
            .remove("matcher");
        fs::write(&file, serde_json::to_vec_pretty(&no_matcher).unwrap()).unwrap();
        let (code, line, _) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!(code, Some(1), "{client} missing matcher: {line}");
        let missing_m: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(missing_m["guard"], "wrong-matcher", "{missing_m}");
        let fixed_matcher = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--state"])
                .arg(&state),
        );
        assert_eq!(fixed_matcher["changed"], true, "{fixed_matcher}");
        let (code, line, _) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!(code, Some(0), "{client} after matcher repair: {line}");

        // Repair a duplicate under the wrong matcher without touching other hooks.
        let mut duplicate: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        let entries = duplicate["hooks"]["PreToolUse"].as_array_mut().unwrap();
        let mut extra = entries[1].clone();
        extra["matcher"] = json!("mcp__old_spelling__.*");
        entries.push(extra);
        fs::write(&file, duplicate.to_string()).unwrap();
        assert_eq!(check_guard_raw(&dir.0, client, &state, true).0, Some(1));
        let fixed = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--state"])
                .arg(&state),
        );
        assert_eq!(fixed["changed"], true, "{fixed}");
        assert_eq!(check_guard_raw(&dir.0, client, &state, true).0, Some(0));

        // Uninstall removes owned hooks cleanly and preserves unrelated settings and hooks.
        let removed = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--install", "--hooks", "none", "--state"])
                .arg(&state),
        );
        assert_eq!(
            removed["hooks"],
            json!({"capture": "removed", "guard": "removed"})
        );
        let final_settings: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(final_settings["theme"], "synthetic");
        assert_eq!(final_settings["nested"], json!({"keep": [1, 2]}));
        assert_eq!(
            final_settings["hooks"]["PreToolUse"],
            json!([{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep-pre"}]}])
        );
        assert_eq!(
            final_settings["hooks"]["PostToolUse"],
            json!([{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep-post"}]}])
        );
        let (code, line, _) = check_guard_raw(&dir.0, client, &state, true);
        assert_eq!(code, Some(1), "{client} after uninstall: {line}");
        let gone: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(gone["guard"], "not-installed", "{gone}");
    }
}

/// Writes a script that can be run at once. `sh` writes it: a file that this process writes can
/// still be open in a child process that another test starts at that moment, and Linux will not
/// run such a file. `copy_runner` waits by running the file, but one of these scripts must not run.
#[cfg(unix)]
fn write_exec_script(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let written = Command::new("/bin/sh")
        .args([
            "-c",
            r#"printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod 700 "$1""#,
            "sh",
        ])
        .arg(path)
        .arg(body)
        .status()
        .unwrap();
    assert!(written.success());
}

#[cfg(unix)]
#[test]
fn check_flags_old_and_unverifiable_guards_and_identifies_outdated_client_across_two_clients() {
    let expected_version = env!("CARGO_PKG_VERSION");
    let real_bin = env!("CARGO_BIN_EXE_cqlmatic").replace('\'', "'\\''");

    for (outdated_client, current_client) in [("claude-code", "codex"), ("codex", "claude-code")] {
        let dir = Temp::new(&format!("two-clients-{outdated_client}"));
        let state = dir.state();
        let old_exe = dir.0.join("old-bin/cqlmatic");
        write_exec_script(
            &old_exe,
            &format!(
                "if [ \"$1\" = \"--version\" ]; then echo 'cqlmatic 0.1.19'; exit 0; fi\nexec '{real_bin}' \"$@\""
            ),
        );

        // Install outdated_client pointing at 0.1.19, and current_client pointing at current build.
        run_json(
            cqlmatic(&dir.0)
                .args([
                    "env",
                    "capture",
                    "--client",
                    outdated_client,
                    "--server",
                    SERVER,
                    "--install",
                    "--program",
                ])
                .arg(format!("'{}'", old_exe.to_str().unwrap()))
                .arg("--state")
                .arg(&state),
        );
        run_json(
            cqlmatic(&dir.0)
                .args([
                    "env",
                    "capture",
                    "--client",
                    current_client,
                    "--server",
                    SERVER,
                    "--install",
                    "--state",
                ])
                .arg(&state),
        );
        let current_settings_before = fs::read(settings_file(&dir.0, current_client)).unwrap();

        // Outdated client is flagged unhealthy with its client name and version mismatch.
        let (code, line, stderr) = check_guard_raw(&dir.0, outdated_client, &state, true);
        assert_eq!(code, Some(1), "{outdated_client}: {line} {stderr}");
        let old_report: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(old_report["healthy"], false, "{old_report}");
        assert_eq!(old_report["guard"], "outdated", "{old_report}");
        assert_eq!(old_report["client"], outdated_client, "{old_report}");
        assert_eq!(old_report["installed_version"], "0.1.19", "{old_report}");
        assert_eq!(
            old_report["expected_version"], expected_version,
            "{old_report}"
        );
        assert_eq!(old_report["needs_upgrade"], true, "{old_report}");
        let (hcode, hline, _) = check_guard_raw(&dir.0, outdated_client, &state, false);
        assert_eq!(hcode, Some(1), "{hline}");
        assert!(
            hline.contains(outdated_client)
                && hline.contains("0.1.19")
                && hline.contains(&format!("--client {outdated_client}")),
            "{hline}"
        );

        // Current client remains healthy.
        let (code, line, _) = check_guard_raw(&dir.0, current_client, &state, true);
        assert_eq!(code, Some(0), "{current_client}: {line}");
        let cur_report: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(cur_report["healthy"], true, "{cur_report}");
        assert_eq!(cur_report["guard"], "ok", "{cur_report}");
        assert_eq!(cur_report["client"], current_client, "{cur_report}");
        assert_eq!(
            cur_report["installed_version"], expected_version,
            "{cur_report}"
        );

        // Upgrading the outdated client fixes it without touching the other client's settings.
        let upgraded = run_json(
            cqlmatic(&dir.0)
                .args([
                    "env",
                    "capture",
                    "--client",
                    outdated_client,
                    "--server",
                    SERVER,
                    "--install",
                    "--state",
                ])
                .arg(&state),
        );
        assert_eq!(upgraded["installed"], true);
        assert_eq!(upgraded["changed"], true);
        assert_eq!(
            fs::read(settings_file(&dir.0, current_client)).unwrap(),
            current_settings_before
        );
        let (code, line, _) = check_guard_raw(&dir.0, outdated_client, &state, true);
        assert_eq!(code, Some(0), "{outdated_client} after upgrade: {line}");
        let repeat = run_json(
            cqlmatic(&dir.0)
                .args([
                    "env",
                    "capture",
                    "--client",
                    outdated_client,
                    "--server",
                    SERVER,
                    "--install",
                    "--state",
                ])
                .arg(&state),
        );
        assert_eq!(repeat["changed"], false);
    }

    // Unverifiable version (stub that denies CQL_SORT_HEAD but fails --version, and mismatched newer version).
    let dir = Temp::new("unverifiable-version");
    let state = dir.state();
    for (name, version_body, expected_installed) in [
        (
            "slow",
            "sleep 4; echo 'cqlmatic 0.0.1'; exit 0",
            Value::Null,
        ),
        ("stub", "echo 'not-cqlmatic'; exit 1", Value::Null),
        ("newer", "echo 'cqlmatic 9.9.9'; exit 0", json!("9.9.9")),
    ] {
        let delay = if name == "slow" { "sleep 2" } else { ":" };
        let exe = dir.0.join(name).join("cqlmatic");
        write_exec_script(
            &exe,
            &format!(
                "if [ \"$1\" = \"--version\" ]; then {version_body}; fi\n{delay}\nexec '{real_bin}' \"$@\""
            ),
        );
        let file = settings_file(&dir.0, "claude-code");
        let _ = fs::remove_file(&file);
        run_json(
            cqlmatic(&dir.0)
                .args([
                    "env",
                    "capture",
                    "--client",
                    "claude-code",
                    "--server",
                    SERVER,
                    "--install",
                    "--program",
                ])
                .arg(format!("'{}'", exe.to_str().unwrap()))
                .arg("--state")
                .arg(&state),
        );
        let (code, line, _) = check_guard_raw(&dir.0, "claude-code", &state, true);
        assert_eq!(code, Some(1), "{name}: {line}");
        let report: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(report["healthy"], false, "{name}: {report}");
        if name == "slow" {
            assert_eq!(report["guard"], "timeout", "{report}");
            assert_eq!(report["needs_upgrade"], false);
            continue;
        }
        assert_eq!(report["guard"], "unverifiable", "{name}: {report}");
        if name == "newer" {
            assert_eq!(report["needs_upgrade"], false);
            let (_, human, _) = check_guard_raw(&dir.0, "claude-code", &state, false);
            assert!(!human.contains("--install"), "{human}");
        }
        assert_eq!(
            report["installed_version"], expected_installed,
            "{name}: {report}"
        );
    }
}

#[cfg(unix)]
#[test]
fn check_probes_supported_custom_launchers_and_refuses_unrecognized_commands() {
    let dir = Temp::new("custom-launchers");
    let special = dir.0.join("dir's space");
    fs::create_dir_all(&special).unwrap();
    let state = special.join("state.json");
    let exe = special.join("cqlmatic");
    cli_support::copy_runner(&exe);

    // 1. Supported `env KEY=VAL` launcher with special path.
    let env_prog = format!(
        "env SYNTH_MODE=1 '{}'",
        exe.to_str().unwrap().replace('\'', "'\\''")
    );
    run_json(
        cqlmatic(&dir.0)
            .args([
                "env",
                "capture",
                "--client",
                "claude-code",
                "--server",
                SERVER,
                "--install",
                "--program",
                &env_prog,
                "--state",
            ])
            .arg(&state),
    );
    let (code, line, _) = check_guard_raw(&dir.0, "claude-code", &state, true);
    assert_eq!(code, Some(0), "env launcher: {line}");
    let checked: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(checked["healthy"], true, "{checked}");
    assert_eq!(checked["guard"], "ok", "{checked}");
    assert_eq!(checked["invocation"], "wrapped", "{checked}");

    // 2. Supported literal double-quoted path with spaces.
    let space_dir = dir.0.join("plain space");
    fs::create_dir_all(&space_dir).unwrap();
    let space_exe = space_dir.join("cqlmatic");
    cli_support::copy_runner(&space_exe);
    let dq_prog = format!("\"{}\"", space_exe.to_str().unwrap());
    fs::remove_file(settings_file(&dir.0, "codex")).ok();
    run_json(
        cqlmatic(&dir.0)
            .args([
                "env",
                "capture",
                "--client",
                "codex",
                "--server",
                SERVER,
                "--install",
                "--program",
                &dq_prog,
                "--state",
            ])
            .arg(&state),
    );
    let (code, line, _) = check_guard_raw(&dir.0, "codex", &state, true);
    assert_eq!(code, Some(0), "double-quoted launcher: {line}");
    let checked: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(checked["healthy"], true, "{checked}");
    assert_eq!(checked["guard"], "ok", "{checked}");

    // 3. Supported `node .../cqlmatic.cjs` launcher when node is installed.
    let node_ok = Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if node_ok {
        let shim = dir.0.join("npm-shim/cqlmatic.cjs");
        fs::create_dir_all(shim.parent().unwrap()).unwrap();
        let target_json = serde_json::to_string(exe.to_str().unwrap()).unwrap();
        fs::write(
            &shim,
            format!(
                "const {{ spawnSync }} = require('node:child_process');\nconst r = spawnSync({target_json}, process.argv.slice(2), {{ stdio: 'inherit' }});\nprocess.exit(r.status ?? 1);\n"
            ),
        )
        .unwrap();
        let node_prog = format!("node '{}'", shim.to_str().unwrap().replace('\'', "'\\''"));
        fs::remove_file(settings_file(&dir.0, "codex")).ok();
        run_json(
            cqlmatic(&dir.0)
                .args([
                    "env",
                    "capture",
                    "--client",
                    "codex",
                    "--server",
                    SERVER,
                    "--install",
                    "--program",
                    &node_prog,
                    "--state",
                ])
                .arg(&state),
        );
        let (code, line, _) = check_guard_raw(&dir.0, "codex", &state, true);
        assert_eq!(code, Some(0), "node cqlmatic.cjs launcher: {line}");
        let checked: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(checked["healthy"], true, "{checked}");
        assert_eq!(checked["guard"], "ok", "{checked}");
        assert_eq!(checked["invocation"], "wrapped", "{checked}");
    }

    // 4. Supported guard_observer.py launcher (current and outdated inner binary).
    let python_ok = Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if python_ok {
        let observer = Path::new(env!("CARGO_MANIFEST_DIR")).join("integrations/guard_observer.py");
        let log = dir.0.join("observer-events.jsonl");
        let init = Command::new("python3")
            .arg(&observer)
            .args(["--init"])
            .arg(&log)
            .arg("claude-code")
            .output()
            .unwrap();
        assert!(init.status.success(), "{init:?}");
        let log_before = fs::read(&log).unwrap();

        let obs_prog = format!(
            "python3 '{}' '{}' '{}'",
            observer.to_str().unwrap().replace('\'', "'\\''"),
            log.to_str().unwrap().replace('\'', "'\\''"),
            exe.to_str().unwrap().replace('\'', "'\\''"),
        );
        fs::remove_file(settings_file(&dir.0, "claude-code")).unwrap();
        run_json(
            cqlmatic(&dir.0)
                .args([
                    "env",
                    "capture",
                    "--client",
                    "claude-code",
                    "--server",
                    SERVER,
                    "--install",
                    "--program",
                    &obs_prog,
                    "--state",
                ])
                .arg(&state),
        );
        let (code, line, _) = check_guard_raw(&dir.0, "claude-code", &state, true);
        assert_eq!(code, Some(0), "observer launcher: {line}");
        let checked: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(checked["healthy"], true, "{checked}");
        assert_eq!(checked["guard"], "ok", "{checked}");
        assert_eq!(checked["invocation"], "wrapped", "{checked}");
        assert_eq!(
            fs::read(&log).unwrap(),
            log_before,
            "health check must not pollute observer log"
        );

        // Plain --install without --program must preserve the observer entry as manual.
        let preserved = run_json(
            cqlmatic(&dir.0)
                .args([
                    "env",
                    "capture",
                    "--client",
                    "claude-code",
                    "--server",
                    SERVER,
                    "--install",
                    "--state",
                ])
                .arg(&state),
        );
        assert_eq!(preserved["hooks"]["guard"], "manual", "{preserved}");

        // Observer wrapping an outdated 0.1.19 binary must be flagged outdated.
        let old_exe = dir.0.join("obs-old/cqlmatic");
        let real_bin = env!("CARGO_BIN_EXE_cqlmatic").replace('\'', "'\\''");
        write_exec_script(
            &old_exe,
            &format!(
                "if [ \"$1\" = \"--version\" ]; then echo 'cqlmatic 0.1.19'; exit 0; fi\nexec '{real_bin}' \"$@\""
            ),
        );
        let old_obs_prog = format!(
            "python3 '{}' '{}' '{}'",
            observer.to_str().unwrap().replace('\'', "'\\''"),
            log.to_str().unwrap().replace('\'', "'\\''"),
            old_exe.to_str().unwrap().replace('\'', "'\\''"),
        );
        // Upgrading via --program with the same observer script/log updates in place cleanly.
        let swapped = run_json(
            cqlmatic(&dir.0)
                .args([
                    "env",
                    "capture",
                    "--client",
                    "claude-code",
                    "--server",
                    SERVER,
                    "--install",
                    "--program",
                    &old_obs_prog,
                    "--state",
                ])
                .arg(&state),
        );
        assert_eq!(swapped["installed"], true, "{swapped}");
        assert_eq!(swapped["changed"], true, "{swapped}");
        let (code, line, _) = check_guard_raw(&dir.0, "claude-code", &state, true);
        assert_eq!(code, Some(1), "old observer launcher: {line}");
        let old_checked: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(old_checked["healthy"], false, "{old_checked}");
        assert_eq!(old_checked["guard"], "outdated", "{old_checked}");
        assert_eq!(old_checked["installed_version"], "0.1.19", "{old_checked}");
    }

    // 4. Unrecognized custom wrapper must report unverifiable and NEVER execute.
    let sentinel = dir.0.join("must-not-run");
    let custom_wrapper = dir.0.join("custom-wrapper");
    write_exec_script(
        &custom_wrapper,
        &format!("touch '{}'\necho '{{}}'", sentinel.display()),
    );
    fs::remove_file(settings_file(&dir.0, "codex")).unwrap();
    run_json(
        cqlmatic(&dir.0)
            .args([
                "env",
                "capture",
                "--client",
                "codex",
                "--server",
                SERVER,
                "--install",
                "--program",
            ])
            .arg(format!("'{}'", custom_wrapper.to_str().unwrap()))
            .arg("--state")
            .arg(&state),
    );
    let (code, line, _) = check_guard_raw(&dir.0, "codex", &state, true);
    assert_eq!(code, Some(1), "custom wrapper: {line}");
    let checked: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(checked["healthy"], false, "{checked}");
    assert_eq!(checked["guard"], "unverifiable", "{checked}");
    assert!(
        !sentinel.exists(),
        "--check must never execute an unrecognized custom launcher"
    );
}

#[cfg(unix)]
#[test]
fn check_timeout_kills_descendants_and_wrappers_stay_silent_on_generic_failure() {
    let dir = Temp::new("timeout-and-silence");
    let state = dir.state();
    let grandchild_pid_file = dir.0.join("grandchild.pid");
    let stalling_exe = dir.0.join("stall/cqlmatic");
    write_exec_script(
        &stalling_exe,
        &format!(
            "sleep 30 &\necho $! > '{}'\nwait",
            grandchild_pid_file.display()
        ),
    );

    run_json(
        cqlmatic(&dir.0)
            .args([
                "env",
                "capture",
                "--client",
                "claude-code",
                "--server",
                SERVER,
                "--install",
                "--hooks",
                "guard",
                "--program",
            ])
            .arg(format!("'{}'", stalling_exe.to_str().unwrap()))
            .arg("--state")
            .arg(&state),
    );

    // The registered limit stays at five seconds: on a busy machine the script needs time to start.
    let (code, line, _) = check_guard_raw(&dir.0, "claude-code", &state, true);
    assert_eq!(code, Some(1), "{line}");
    let checked: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(checked["healthy"], false, "{checked}");
    assert_eq!(checked["guard"], "timeout", "{checked}");

    // Wait briefly for kernel reap and verify no orphan grandchild survives.
    let pid = fs::read_to_string(&grandchild_pid_file).unwrap();
    let dead = (0..50).any(|_| {
        let out = Command::new("ps")
            .args(["-o", "stat=", "-p", pid.trim()])
            .output()
            .unwrap()
            .stdout;
        let trimmed = out.trim_ascii();
        let gone = trimmed.is_empty() || trimmed.starts_with(b"Z");
        if !gone {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        gone
    });
    assert!(
        dead,
        "grandchild pid {} outlived --check timeout",
        pid.trim()
    );

    // Both direct and wrapped shell wrappers discard failure stdout and stay silent on generic failure,
    // including for unrelated tools that share the same hook command.
    let crashing = dir.0.join("crash/cqlmatic");
    write_exec_script(&crashing, "echo 'PARTIAL_FAILURE_OUTPUT'\nexit 101");
    let direct_install = run_json(
        cqlmatic(&dir.0)
            .args([
                "env",
                "capture",
                "--client",
                "codex",
                "--server",
                SERVER,
                "--install",
                "--dry-run",
                "--program",
            ])
            .arg(format!("'{}'", crashing.to_str().unwrap()))
            .arg("--state")
            .arg(&state),
    );
    let wrapped_cmd = direct_install["command"].as_str().unwrap();
    let unrelated_payload = json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "echo hi"}
    })
    .to_string();
    let pre_payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": format!("mcp__{SERVER}__list_repositories"),
        "tool_input": {}
    })
    .to_string();
    for payload in [&unrelated_payload, &pre_payload] {
        for out in run_in_shells(wrapped_cmd, payload.as_bytes(), &dir.0) {
            assert!(
                out.status.success() && out.stdout.is_empty() && out.stderr.is_empty(),
                "{out:?}"
            );
        }
    }
}

#[test]
fn a_report_that_skipped_every_search_says_so() {
    let dir = Temp::new("other-spelling");
    let events = dir.0.join("events.jsonl");
    let arguments = search_args("count()");
    let event = |kind: &str| {
        json!({"event": kind, "session_id": "s", "call_id": "1", "timestamp": "2026-12-10T01:00:00Z",
            "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"), "arguments": arguments})
    };
    let mut timeout = event("guard_outcome");
    timeout["outcome"] = json!("timeout");
    let header = json!({"record": "header", "format": EVENT_FORMAT, "schema_version": 1,
        "client": "claude-code", "hook_scope": "paired-hooks", "rotated": false, "incomplete": false});
    fs::write(
        &events,
        format!("{header}\n{}\n{timeout}\n", event("tool_call")),
    )
    .unwrap();
    let warnings = |client: &str, server: &str| {
        let report = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", server])
                .args(["--json", "--guard-events"])
                .arg(&events),
        );
        report["warnings"].to_string()
    };
    let skipped = "No search matched the selected client and server";
    let timestamps = "No valid RFC 3339 timestamps";
    assert!(!warnings("claude-code", SERVER).contains(skipped));
    for (client, server, named) in [
        (
            "claude-code",
            "Synthetic-Server",
            "2 events name another server",
        ),
        ("codex", SERVER, "2 events name another client"),
    ] {
        let text = warnings(client, server);
        assert!(text.contains(skipped) && text.contains(named), "{text}");
        assert!(!text.contains(timestamps), "{text}");
    }

    // The compact status is what an agent reads.
    let brief = |client: &str, server: &str| {
        let mut status = run_json(
            cqlmatic(&dir.0)
                .args(["status", "--json", "--brief", "--guard-events"])
                .arg(&events)
                .args(["--guard-client", client, "--guard-server", server]),
        );
        status["guard_health"].take()
    };
    for (client, server) in [("claude-code", "Synthetic-Server"), ("codex", SERVER)] {
        let other = brief(client, server);
        assert_eq!(other["executed_calls"], 0, "{other}");
        assert_eq!(other["ignored_events"], 2, "{other}");
    }
    assert_eq!(brief("claude-code", SERVER)["ignored_events"], 0);

    // One search that matched is reported as such, whatever else the log holds.
    let mut elsewhere = event("tool_call");
    elsewhere["tool_name"] = json!("mcp__elsewhere__falcon_search_ngsiem");
    let mut both = fs::read_to_string(&events).unwrap();
    both.push_str(&format!("{elsewhere}\n"));
    fs::write(&events, both).unwrap();
    assert_eq!(brief("claude-code", SERVER)["ignored_events"], 1);
    assert!(!warnings("claude-code", SERVER).contains(skipped));

    // The name was right also for a search that is left out for want of a call id.
    let mut unnamed = event("tool_call");
    unnamed["call_id"].take();
    fs::write(&events, format!("{header}\n{unnamed}\n{elsewhere}\n")).unwrap();
    let text = warnings("claude-code", SERVER);
    assert!(text.contains("and were not matched"), "{text}");
    assert!(!text.contains(skipped), "{text}");
}
