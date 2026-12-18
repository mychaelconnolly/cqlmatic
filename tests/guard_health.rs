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
    command
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .env_remove("COPILOT_HOME")
        .env_remove("CQLMATIC_STATE")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("LOCALAPPDATA", home.join("data"))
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
        let checked = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--check", "--json", "--state"])
                .arg(&state),
        );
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
        let checked_wrapped = run_json(
            cqlmatic(&dir.0)
                .args(["env", "capture", "--client", client, "--server", SERVER])
                .args(["--check", "--json", "--state"])
                .arg(&state),
        );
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
    fs::copy(env!("CARGO_BIN_EXE_cqlmatic"), &copied_exe).unwrap();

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
        json!({"recorded": 2, "not-creditable": 5}).to_string(),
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
    assert_eq!(snapshot_tree(&dir.0), before);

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
