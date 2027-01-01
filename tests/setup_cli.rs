#[path = "support/cli.rs"]
mod cli_support;
#[cfg(unix)]
#[path = "support/terminal.rs"]
mod terminal_input;

use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-setup-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn state(&self) -> PathBuf {
        self.0.join("client's state").join("state.json")
    }
    fn run(&self, request: Option<Value>) -> Output {
        self.run_mode(request, true)
    }
    fn run_mode(&self, request: Option<Value>, json: bool) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
        command
            .args(["setup", "--state"])
            .arg(self.state())
            .stdin(Stdio::null());
        if json {
            command.arg("--json");
        }
        // Isolate native config and executable discovery. No real client config is read.
        cli_support::isolate(&mut command, &self.0)
            .env("PATH", &self.0)
            .env("CODEX_HOME", self.0.join("synthetic-codex"))
            .env("COPILOT_HOME", self.0.join("synthetic-copilot"))
            .env("CLAUDE_CONFIG_DIR", self.0.join("synthetic-claude"))
            .env("APPDATA", self.0.join("synthetic-appdata"))
            .env("TERM", "xterm-256color")
            .env_remove("LOCALAPPDATA");
        if let Some(request) = request {
            let path = self.0.join("request.json");
            fs::write(&path, serde_json::to_vec(&request).unwrap()).unwrap();
            command.arg("--request").arg(path);
        }
        command.output().unwrap()
    }
}

#[test]
fn connections_status_reports_a_missing_explicit_setup_file() {
    let temp = Temp::new();
    let status = |named| {
        let mut cmd = cli_support::command_in(&temp.0);
        cmd.args(["status", "--connections"]);
        if named {
            cmd.arg("--setup-state").arg(temp.state());
        }
        cmd.output().unwrap()
    };
    let default = status(false);
    assert!(default.status.success());
    assert!(String::from_utf8_lossy(&default.stdout).contains("Start discovery"));
    let missing = status(true);
    let error = String::from_utf8_lossy(&missing.stderr);
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
    assert!(
        error.contains("Setup state file") && error.contains("does not exist"),
        "{error}"
    );
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn saved_connections_are_independent_read_only_and_scoped() {
    use cqlmatic::{
        contracts::{Cloud, Diagnostic, EnvironmentId},
        inventory::{InventoryState, ParserRun, TargetScope},
    };
    let temp = Temp::new();
    let inventory = temp.0.join("inventory.json");
    let read = || {
        let mut command = cli_support::command_in(&temp.0);
        command.args(["status", "--connections"]);
        if temp.state().exists() {
            command.arg("--setup-state").arg(temp.state());
        }
        let output = command.arg("--state").arg(&inventory).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(
            text.lines()
                .next()
                .unwrap()
                .contains("CrowdStrike MCP server"),
            "{text}"
        );
        assert!(
            text.lines().last().unwrap().contains("CrowdStrike API"),
            "{text}"
        );
        assert!(
            !text.contains("private-host") && !text.contains("deliberately omitted"),
            "{text}"
        );
        text
    };
    let fresh = read();
    assert!(!fresh.contains('✅') && fresh.contains("Quick or Full"));
    assert!(fresh.contains("Read parsers for Full (optional - recommended)"));
    assert!(!temp.state().exists() && !inventory.exists());
    let now = "2026-01-01T00:00:00Z";
    let mut state = InventoryState::new(now).unwrap();
    state
        .confirm(
            EnvironmentId {
                tenant: "0".repeat(32),
                cloud: Cloud::Us1,
                view: "search-all".into(),
            },
            TargetScope::FullEnvironment,
            "Test".into(),
            vec![],
            now,
        )
        .unwrap();
    let run = ParserRun {
        started_at: now.into(),
        max_pages: 1,
        max_parsers: 1,
        max_seconds: 5,
        pages_completed: 1,
        parsers_completed: 0,
        elapsed_seconds: 0.1,
        failure: None,
    };
    let save =
        |state: &InventoryState| fs::write(&inventory, serde_json::to_vec(state).unwrap()).unwrap();
    state.parser_runs.push(run.clone());
    save(&state);
    let api = read();
    assert!(
        !api.contains("✅ CrowdStrike MCP")
            && api.contains("✅ CrowdStrike API")
            && api.contains("US-1"),
        "{api}"
    );

    let select = |cloud| {
        temp.run(Some(json!({"schema_version":1,"action":{"type":"select","selection":{"client":"external","host_id":"private-host","cloud":cloud,"server_name":"cs-mcp","registration":{"mode":"host-managed"}}}})))
    };
    assert_eq!(select("us1").status.code(), Some(1));
    let file = temp.0.join("report.json");
    let verify = |available, endpoint| {
        let report = json!({"schema_version":1,"client":"external","host_id":"private-host","server_name":"cs-mcp","endpoint":endpoint,"authenticated":true,"tools":[{"name":"falcon_search_ngsiem","available":available}]});
        fs::write(&file, serde_json::to_vec(&report).unwrap()).unwrap();
        temp.run(Some(
            json!({"schema_version":1,"action":{"type":"import-discovery","file":file}}),
        ))
        .status
        .code()
    };
    assert_eq!(verify(false, "https://mcp.crowdstrike.com/v1"), Some(1));
    assert!(!read().contains("✅ CrowdStrike MCP"));
    assert_eq!(verify(true, "https://mcp.crowdstrike.com/v1"), Some(0));
    let before = fs::read(temp.state()).unwrap();
    assert_eq!(read().matches('✅').count(), 2);
    assert_eq!(before, fs::read(temp.state()).unwrap());
    assert_eq!(
        fs::read(&inventory).unwrap(),
        serde_json::to_vec(&state).unwrap()
    );

    for (code, outcome) in [
        ("TEST", "read failed"),
        ("PARSER_LIMIT", "read was incomplete"),
        ("PARSER_UNREADABLE", "read was incomplete"),
    ] {
        state.parser_runs.push(ParserRun {
            failure: Some(Diagnostic::error(code, "deliberately omitted")),
            ..run.clone()
        });
        save(&state);
        let mcp = read();
        assert!(
            mcp.contains("✅ CrowdStrike MCP")
                && !mcp.contains("✅ CrowdStrike API")
                && mcp.contains(outcome),
            "{mcp}"
        );
        state.parser_runs.pop();
    }
    save(&state);
    assert_eq!(select("eu1").status.code(), Some(1));
    assert!(!read().contains("✅ CrowdStrike MCP"));
    assert_eq!(verify(true, "https://mcp.eu-1.crowdstrike.com/v1"), Some(0));
    let mismatch = read();
    assert!(
        !mismatch.contains("✅ CrowdStrike MCP") && mismatch.contains("different cloud"),
        "{mismatch}"
    );
    fs::write(temp.state(), b"invalid").unwrap();
    let broken = read();
    assert!(
        broken.contains("unavailable") && broken.contains("✅ CrowdStrike API"),
        "{broken}"
    );
}

#[test]
fn noninteractive_fresh_status_never_prompts_or_creates_state() {
    let temp = Temp::new();
    let output = temp.run(None);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["state"]["phase"], "new");
    assert_eq!(result["state"]["configured"], false);
    assert!(result["state"]["selection"].is_null());
    assert!(!temp.state().exists());
    assert!(!temp.0.join("private").exists());
}
#[test]
fn redirected_and_request_status_remain_banner_free() {
    let temp = Temp::new();
    for request in [
        None,
        Some(json!({"schema_version":1,"action":{"type":"status"}})),
    ] {
        let output = temp.run_mode(request, false);
        assert_eq!(output.status.code(), Some(1));
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.starts_with("CQLmatic setup: New\n"), "{text}");
        assert!(!text.contains("/ ____/"));
        assert!(!text.contains("CQLmatic v"));
        assert!(!text.contains('\x1b'));
        assert!(!text.contains("Choose:"));
    }
}
#[test]
fn setup_help_exposes_structured_and_resume_paths() {
    let output = cli_support::isolated_command()
        .args(["setup", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    for flag in ["--request", "--state", "--json"] {
        assert!(help.contains(flag));
    }
    assert!(!help.contains("/ ____/"));
    assert!(!help.contains("CQLmatic v"));
    assert!(!help.contains('\x1b'));
}
#[test]
fn version_output_remains_one_plain_line() {
    let output = cli_support::isolated_command()
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("cqlmatic {}\n", env!("CARGO_PKG_VERSION"))
    );
}
#[test]
fn secret_or_unknown_fields_rejected_before_state_creation() {
    let temp = Temp::new();
    for request in [
        json!({"schema_version":1,"action":{"type":"detect","executable":"arbitrary.exe"}}),
        json!({"schema_version":1,"action":{"type":"status"},"client_secret":"synthetic-never-print"}),
        json!({"schema_version":99,"action":{"type":"status"}}),
    ] {
        let output = temp.run(Some(request));
        assert_eq!(output.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("synthetic-never-print"));
        assert!(!temp.state().exists());
    }
}
#[test]
fn selection_resumes_without_installing_or_reading_credential_reference() {
    let temp = Temp::new();
    let missing_credentials = temp.0.join("never-created-secret-file.json");
    let output = temp.run(Some(json!({"schema_version":1,"id":"synthetic-selection","action":{"type":"select","selection":{"client":"vs-code","cloud":"eu1","server_name":"synthetic-mcp","registration":{"mode":"api-client","credentials_file":missing_credentials}}}})));
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["id"], "synthetic-selection");
    assert_eq!(result["state"]["phase"], "advanced-pending");
    assert!(!missing_credentials.exists());
    let resumed = temp.run(None);
    assert_eq!(
        resumed.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let resumed: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(resumed["state"]["selection"]["cloud"], "eu1");
    assert_eq!(resumed["state"]["phase"], "advanced-pending");
    assert!(resumed["handoff"].is_null());
    assert!(resumed["next_actions"].to_string().contains("host-managed"));
    let detected = temp.run(Some(json!({"schema_version":1,"action":{"type":"detect"}})));
    let detected: Value = serde_json::from_slice(&detected.stdout).unwrap();
    assert_eq!(detected["state"]["phase"], "advanced-pending");
    for action in [
        json!({"type":"import-discovery", "file":temp.0.join("absent-report.json")}),
        json!({"type":"preview", "operation":"configure"}),
        json!({"type":"confirm-authentication"}),
    ] {
        let rejected = temp.run(Some(json!({"schema_version":1,"action":action})));
        assert_eq!(rejected.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("SETUP_ADVANCED_PENDING"));
    }
}
#[test]
fn host_managed_selections_resume_without_native_configuration() {
    let temp = Temp::new();
    let selection = json!({"client":"external","host_id":"synthetic-host","cloud":"us1","server_name":"cs-mcp","registration":{"mode":"host-managed"}});
    let selected = temp.run(Some(
        json!({"schema_version":1,"action":{"type":"select","selection":selection}}),
    ));
    assert_eq!(
        selected.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&selected.stderr)
    );
    let selected: Value = serde_json::from_slice(&selected.stdout).unwrap();
    assert_eq!(selected["state"]["phase"], "selected");
    assert!(
        !selected["next_actions"]
            .to_string()
            .contains("Preview the exact native-client")
    );
    let detected = temp.run(Some(json!({"schema_version":1,"action":{"type":"detect"}})));
    assert_eq!(detected.status.code(), Some(1));
    let detected: Value = serde_json::from_slice(&detected.stdout).unwrap();
    assert_eq!(detected["state"]["phase"], "selected");
    for action in [
        json!({"type":"preview","operation":"configure"}),
        json!({"type":"apply","confirmation_sha256":"a".repeat(64)}),
        json!({"type":"confirm-authentication"}),
    ] {
        let output = temp.run(Some(json!({"schema_version":1,"action":action})));
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("SETUP_HOST_MANAGED"));
    }
    let resumed = temp.run(None);
    let resumed: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(resumed["state"]["phase"], "selected");
    assert!(
        !resumed["next_actions"]
            .to_string()
            .contains("Preview the exact native-client")
    );
    assert!(!temp.0.join("synthetic-codex/config.toml").exists());
    assert!(!temp.0.join("synthetic-appdata/Code/User/mcp.json").exists());
}
#[test]
fn copilot_cli_native_setup_resumes_and_requires_matching_discovery() {
    let temp = Temp::new();
    let selected = temp.run(Some(json!({"schema_version":1,"action":{"type":"select","selection":{"client":"copilot-cli","cloud":"us1","server_name":"cs-mcp","registration":{"mode":"manual","client_id":"synthetic-copilot-id","callback_url":"http://127.0.0.1:1234/callback"}}}})));
    assert_eq!(selected.status.code(), Some(1));
    let selected: Value = serde_json::from_slice(&selected.stdout).unwrap();
    assert_eq!(selected["state"]["phase"], "selected");
    let preview = temp.run(Some(
        json!({"schema_version":1,"action":{"type":"preview","operation":"configure"}}),
    ));
    assert_eq!(
        preview.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let preview: Value = serde_json::from_slice(&preview.stdout).unwrap();
    let changes = preview["state"]["plan"]["changes"].to_string();
    assert!(
        changes.contains("with these three tools enabled"),
        "{changes}"
    );
    assert!(
        changes.contains("execute_tool can run any tool that your Falcon role permits"),
        "{changes}"
    );
    let hash = preview["state"]["plan"]["confirmation_sha256"]
        .as_str()
        .unwrap();
    assert!(
        preview["state"]["plan"]["commands"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let applied = temp.run(Some(
        json!({"schema_version":1,"action":{"type":"apply","confirmation_sha256":hash}}),
    ));
    assert_eq!(
        applied.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied["state"]["phase"], "authentication-required");
    let config: Value = serde_json::from_slice(
        &fs::read(temp.0.join("synthetic-copilot/mcp-config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        config["mcpServers"]["cs-mcp"]["oauthClientId"],
        "synthetic-copilot-id"
    );
    let resumed = temp.run(None);
    let resumed: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(resumed["state"]["phase"], "authentication-required");
    let report_path = temp.0.join("discovery.json");
    let mut report = json!({"schema_version":1,"client":"copilot-cli","server_name":"cs-mcp","endpoint":"https://mcp.crowdstrike.com/v1","authenticated":true,"effective_oauth_client_id":"wrong-id","effective_config_source":"user","tools":[{"name":"falcon_search_ngsiem","available":false}]});
    let import = || {
        temp.run(Some(
            json!({"schema_version":1,"action":{"type":"import-discovery","file":report_path}}),
        ))
    };
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let rejected = import();
    assert_eq!(rejected.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("SETUP_DISCOVERY_IDENTITY"));
    report["effective_oauth_client_id"] = json!("synthetic-copilot-id");
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let missing = import();
    assert_eq!(missing.status.code(), Some(1));
    let missing: Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(missing["state"]["phase"], "authenticated");
    report["tools"][0]["available"] = json!(true);
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let verified = import();
    assert_eq!(verified.status.code(), Some(0));
    let verified: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(verified["state"]["phase"], "tool-discovery-verified");

    report["tools"].as_array_mut().unwrap().extend([
        json!({"name":"search_tools","available":true}),
        json!({"name":"mcp__cs-mcp__execute_tool","available":true}),
    ]);
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let output = import();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let notice = result["state"]["last_notice"].as_str().unwrap();
    assert!(!notice.contains("additional available tools"), "{notice}");

    let path = temp.0.join("synthetic-copilot/mcp-config.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config["mcpServers"]["cs-mcp"]["enabled"] = json!(false);
    fs::write(path, config.to_string()).unwrap();
    let refused = import();
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("SETUP_BASELINE_CHANGED"));
}
#[test]
fn host_managed_import_requires_bound_report_and_exact_available_tool() {
    let temp = Temp::new();
    let selected = temp.run(Some(json!({"schema_version":1,"action":{"type":"select","selection":{"client":"external","host_id":"synthetic-host","cloud":"us1","server_name":"cs-mcp","registration":{"mode":"host-managed"}}}})));
    assert_eq!(selected.status.code(), Some(1));
    let report_path = temp.0.join("host-report.json");
    let mut report = json!({"schema_version":1,"client":"external","host_id":"wrong-host","server_name":"cs-mcp","endpoint":"https://mcp.crowdstrike.com/v1","authenticated":true,"tools":[{"name":"falcon_search_ngsiem","available":false}]});
    let import = || {
        temp.run(Some(
            json!({"schema_version":1,"action":{"type":"import-discovery","file":report_path}}),
        ))
    };
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let rejected = import();
    assert_eq!(rejected.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("SETUP_DISCOVERY_BINDING"));
    report["host_id"] = json!("synthetic-host");
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let incomplete = import();
    assert_eq!(incomplete.status.code(), Some(1));
    let incomplete: Value = serde_json::from_slice(&incomplete.stdout).unwrap();
    assert_eq!(incomplete["state"]["phase"], "authenticated");
    assert_eq!(incomplete["state"]["configured"], true);
    assert!(incomplete["state"]["configured_sha256"].is_null());
    report["tools"][0]["available"] = json!(true);
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let verified = import();
    assert_eq!(verified.status.code(), Some(0));
    let verified: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(verified["state"]["phase"], "tool-discovery-verified");
    let handoff = verified["handoff"].as_str().unwrap();
    let status_args = handoff
        .split_once("Use cqlmatic ")
        .and_then(|(_, tail)| tail.split_once(" for this setup and inventory"))
        .map(|(args, _)| args)
        .unwrap_or_else(|| panic!("Missing setup state argument: {handoff}"));
    #[cfg(unix)]
    let connections = cli_support::binary_in("/bin/sh", &temp.0)
        .args([
            "-c",
            &format!("\"$0\" {status_args}"),
            env!("CARGO_BIN_EXE_cqlmatic"),
        ])
        .output()
        .unwrap();
    #[cfg(windows)]
    let connections = {
        let expected = format!(
            "status --connections --setup-state \"{}\"",
            temp.state().display()
        );
        assert_eq!(status_args, expected);
        cli_support::command_in(&temp.0)
            .args(["status", "--connections", "--setup-state"])
            .arg(temp.state())
            .output()
            .unwrap()
    };
    assert!(connections.status.success(), "{connections:?}");
    assert!(
        String::from_utf8_lossy(&connections.stdout).contains("Search tool verified"),
        "{connections:?}"
    );
    assert!(handoff.contains("search-all"));
    assert!(handoff.contains("omit max_queries unless the user set a search limit"));
    assert!(handoff.contains("set search_started_at to the answer's arrival time"));
    assert!(handoff.contains("recorded_at is at least the retained provider lifetime later"));
    assert!(handoff.contains("submit the answer as result_file and keep the case unknown"));
    assert!(handoff.contains("ends a format-3 MCP discovery attempt and pauses the run"));
    assert!(!handoff.contains("Discovery error answers still require settlement"));
}

#[test]
fn copilot_adoption_inspects_disabled_and_search_excluding_entries() {
    for client in ["copilot-cli", "copilot-app", "copilot-vscode"] {
        let temp = Temp::new();
        let folder = temp.0.join("synthetic-copilot");
        fs::create_dir(&folder).unwrap();
        let url = "https://mcp.crowdstrike.com/v1";
        let config = json!({"mcpServers": {
            "a-disabled": {"type":"http", "url":url, "enabled":false, "tools":["*"]},
            "b-limited": {"type":"http", "url":url, "tools":["list_tools"]},
            "c-direct": {"type":"http", "url":url, "tools":["falcon_search_ngsiem"]},
            "d-gateway": {"type":"http", "url":url, "tools":["execute_tool"]},
            "e-wildcard": {"type":"http", "url":url, "tools":["*"]},
            "f-empty": {"type":"http", "url":url, "tools":[]}
        }});
        fs::write(folder.join("mcp-config.json"), config.to_string()).unwrap();
        let output = temp.run(Some(json!({"schema_version":1,"action":{"type":"select","selection":{
            "client":client,"cloud":"us1","server_name":"another","registration":{"mode":"host-managed"}
        }}})));
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        let notice = result["state"]["last_notice"].as_str().unwrap();
        assert!(
            notice.starts_with("'c-direct', 'd-gateway', 'e-wildcard' already point"),
            "{client}: {notice}"
        );
        for (name, reason) in [
            ("a-disabled", "disabled"),
            ("b-limited", "allowlist"),
            ("f-empty", "allowlist"),
        ] {
            assert!(
                notice
                    .split("Found '")
                    .skip(1)
                    .any(|entry| entry.starts_with(name) && entry.contains(reason)),
                "{client}: {notice}"
            );
        }
    }
}

#[test]
fn vscode_local_finds_a_workspace_server_from_a_nested_directory() {
    let temp = Temp::new();
    let config = temp.0.join(".vscode/mcp.json");
    fs::create_dir(config.parent().unwrap()).unwrap();
    let project = br#"{
        // Shared workspace connection
        "servers": {
            "synthetic-mcp": {"type":"http","url":"https://mcp.crowdstrike.com/v1",},
        },
    }"#;
    fs::write(&config, project).unwrap();
    let nested = temp.0.join("src");
    fs::create_dir(&nested).unwrap();
    let request = temp.0.join("request.json");
    fs::write(
        &request,
        json!({"schema_version":1,"action":{"type":"select","selection":{
            "client":"vs-code","cloud":"us1","server_name":"synthetic-mcp",
            "registration":{"mode":"host-managed"}
        }}})
        .to_string(),
    )
    .unwrap();
    let output = cli_support::command_in(&temp.0)
        .env("APPDATA", temp.0.join("synthetic-appdata"))
        .current_dir(nested)
        .args(["setup", "--json", "--state"])
        .arg(temp.state())
        .arg("--request")
        .arg(request)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    let notice = response["state"]["last_notice"]
        .as_str()
        .unwrap_or_default();
    assert!(
        notice.contains("'synthetic-mcp' already points"),
        "{response}"
    );
    assert_eq!(fs::read(&config).unwrap(), project);
}

#[test]
fn setup_points_to_its_guide_and_describes_service_search_permission() {
    let temp = Temp::new();
    let output = temp.run(Some(
        json!({"schema_version":1,"action":{"type":"select","selection":{
            "client":"codex","cloud":"us1","server_name":"synthetic-mcp",
            "registration":{"mode":"api-client","credentials_file":temp.0.join("service.json")}
        }}}),
    ));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        response["next_actions"]
            .to_string()
            .contains("a role or scope that may start searches")
    );
    let sources = response["sources"].as_array().unwrap();
    assert!(
        sources
            .iter()
            .any(|source| source["url"] == "https://docs.cqlmatic.dev/setup/")
    );
    assert!(sources.iter().all(|source| {
        !source["url"]
            .as_str()
            .unwrap()
            .starts_with("https://falcon.")
    }));
}

#[cfg(unix)]
impl Temp {
    /// Drive `cqlmatic setup` in a real PTY, feeding one line per `> ` prompt and
    /// returning `(exit_code, chunks_before_each_prompt_plus_trailing)`.
    fn run_pty(&self, steps: &[&str]) -> (i32, Vec<String>) {
        let script = r#"
import json, os, pty, select, subprocess, sys, time
bin_path, state_path, root_path, steps_json = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
steps = json.loads(steps_json)
child_env = dict(os.environ)
child_env.pop('LOCALAPPDATA', None)
child_env.update({
    'PATH': root_path,
    'CODEX_HOME': os.path.join(root_path, 'synthetic-codex'),
    'COPILOT_HOME': os.path.join(root_path, 'synthetic-copilot'),
    'CLAUDE_CONFIG_DIR': os.path.join(root_path, 'synthetic-claude'),
    'APPDATA': os.path.join(root_path, 'synthetic-appdata'),
    'XDG_STATE_HOME': os.path.join(root_path, 'synthetic-state'),
    'XDG_DATA_HOME': os.path.join(root_path, 'synthetic-data'),
    'HOME': root_path,
    'USERPROFILE': root_path,
    'TERM': 'xterm-256color',
    'NO_COLOR': '1',
})
master, slave = pty.openpty()
proc = subprocess.Popen(
    [bin_path, 'setup', '--state', state_path],
    stdin=slave,
    stdout=slave,
    stderr=slave,
    env=child_env,
    close_fds=True,
)
os.close(slave)
chunks = []
buf = bytearray()
def read_until_prompt(timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if buf.endswith(b'Choose: '):
            chunk = bytes(buf)
            buf.clear()
            return chunk.decode('utf-8', 'replace')
        if buf.endswith(b'> ') or b'\n> ' in buf:
            idx = buf.rfind(b'> ')
            end = idx + 2
            chunk = bytes(buf[:end])
            del buf[:end]
            return chunk.decode('utf-8', 'replace')
        ready, _, _ = select.select([master], [], [], 0.05)
        if ready:
            try:
                data = os.read(master, 65536)
            except OSError:
                break
            if not data:
                break
            buf.extend(data)
        elif proc.poll() is not None:
            break
    out = bytes(buf).decode('utf-8', 'replace')
    buf.clear()
    return out
try:
    for step in steps:
        chunks.append(read_until_prompt())
        if proc.poll() is None:
            os.write(master, (step + '\n').encode('utf-8'))
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.05)
        if ready:
            try:
                data = os.read(master, 65536)
            except OSError:
                break
            if not data:
                break
            buf.extend(data)
        elif proc.poll() is not None:
            break
    chunks.append(bytes(buf).decode('utf-8', 'replace'))
    if proc.poll() is None:
        proc.kill()
    rc = proc.wait(timeout=5)
finally:
    os.close(master)
sys.stdout.write(json.dumps({'rc': rc, 'chunks': chunks}))
"#;
        let output = cli_support::binary_in("python3", &self.0)
            .args(["-c", script])
            .arg(env!("CARGO_BIN_EXE_cqlmatic"))
            .arg(self.state())
            .arg(&self.0)
            .arg(serde_json::to_string(steps).unwrap())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "PTY harness failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
        let rc = parsed["rc"].as_i64().unwrap() as i32;
        let chunks = parsed["chunks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().replace("\r\n", "\n"))
            .collect();
        (rc, chunks)
    }
}

#[cfg(unix)]
#[test]
fn interactive_vscode_cimd_needs_no_admin_confirmation() {
    use std::os::unix::fs::PermissionsExt;
    let temp = Temp::new();
    let code = temp.0.join("code");
    fs::write(&code, "#!/bin/sh\ncase \"$1\" in --version) echo 1.106.0;; --help) echo --add-mcp;; *) exit 1;; esac\n").unwrap();
    fs::set_permissions(&code, fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = cli_support::command_in(&temp.0);
    command
        .args(["setup", "--state"])
        .arg(temp.state())
        .env("PATH", &temp.0)
        .env("TERM", "xterm-256color");
    let (rc, text) = terminal_input::play(
        &command,
        &[
            ("\n> ", "2\n"),
            ("Agent [", "vs-code\n"),
            ("Falcon cloud [US-1/US-2/EU-1]: ", "us1\n"),
            ("Registration: ", "cimd\n"),
            ("Server name [cs-mcp]: ", "\n"),
            ("\n> ", "q\n"),
        ],
    );
    assert_eq!(rc, 1, "{text}");
    assert!(text.contains("recommended for a new connection"), "{text}");
    assert!(!text.contains("Type allowlisted"), "{text}");
    let result: Value = serde_json::from_slice(&temp.run(None).stdout).unwrap();
    assert_eq!(
        result["state"]["selection"]["registration"]["metadata_url"],
        "https://vscode.dev/oauth/client-metadata.json"
    );
}

#[cfg(unix)]
#[test]
fn vscode_workspace_defaults_to_the_nearest_project() {
    let temp = Temp::new();
    let project = temp.0.join("example");
    let outer = temp.0.join(".vscode/mcp.json");
    let inner = project.join(".vscode/mcp.json");
    #[cfg(target_os = "macos")]
    let profile = temp
        .0
        .join("Library/Application Support/Code/User/mcp.json");
    #[cfg(not(target_os = "macos"))]
    let profile = temp.0.join("Code/User/mcp.json");
    for (path, names) in [
        (&outer, &["a-parent", "cs-mcp"][..]),
        (&inner, &["z-project", "shared"][..]),
        (&profile, &["b-profile"][..]),
    ] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let servers: serde_json::Map<_, _> = names
            .iter()
            .map(|name| {
                (
                    (*name).to_owned(),
                    json!({"type":"http","url":"https://mcp.crowdstrike.com/v1"}),
                )
            })
            .collect();
        fs::write(path, json!({"servers":servers}).to_string()).unwrap();
    }
    let mut user_config: Value = serde_json::from_slice(&fs::read(&profile).unwrap()).unwrap();
    user_config["servers"]["shared"] = json!({"type":"http","url":"https://other.example/mcp"});
    fs::write(&profile, user_config.to_string()).unwrap();
    let mut command = cli_support::command_in(&temp.0);
    command
        .current_dir(project)
        .args(["setup", "--state"])
        .arg(temp.state());
    let run = |name| {
        terminal_input::play(
            &command,
            &[
                ("> ", "2\n"),
                ("Agent [", "vs-code\n"),
                ("Falcon cloud [", "us1\n"),
                ("Registration: ", "host-managed\n"),
                ("Server name", name),
                ("> ", "q\n"),
            ],
        )
    };
    for (name, selected, adopts) in [("\n", "shared", true), ("a-parent\n", "a-parent", false)] {
        let (rc, text) = run(name);
        assert_eq!(rc, 1, "{text}");
        assert!(text.contains("Server name [shared]"), "{text}");
        assert!(text.contains(&outer.display().to_string()), "{text}");
        let state: Value = serde_json::from_slice(&temp.run(None).stdout).unwrap();
        assert_eq!(state["state"]["selection"]["server_name"], selected);
        let notice = state["state"]["last_notice"].as_str().unwrap();
        assert_eq!(notice.contains("the selection uses it"), adopts, "{notice}");
    }
    fs::write(&inner, br#"{"servers":{}}"#).unwrap();
    fs::remove_file(profile).unwrap();
    let (rc, text) = run("a-parent\n");
    assert_eq!(rc, 1, "{text}");
    assert!(text.contains("Server name: "), "{text}");
    assert!(!text.contains("Server name [cs-mcp]"), "{text}");
}

#[cfg(unix)]
#[test]
fn codex_cimd_can_start_in_codex_without_a_metadata_url() {
    use std::os::unix::fs::PermissionsExt;
    let temp = Temp::new();
    let codex = temp.0.join("codex");
    fs::write(
        &codex,
        r#"#!/bin/sh
case "$*" in
    --version) echo 'codex 1.0';;
    --help|'mcp add --help'|'mcp login --help') echo '--url --oauth-client-registration cimd';;
    *) /usr/bin/touch "$0.unexpected"; exit 1;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&codex, fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = cli_support::command_in(&temp.0);
    command
        .current_dir(&temp.0)
        .args(["setup", "--state"])
        .arg(temp.state())
        .env("PATH", &temp.0);
    let (rc, text) = terminal_input::play(
        &command,
        &[
            ("> ", "2\n"),
            ("Agent [", "codex\n"),
            ("Falcon cloud [", "eu1\n"),
            ("Registration: ", "cimd\n"),
            ("Server name", "synthetic-mcp\n"),
            ("Codex metadata URL", "\n"),
            ("> ", "q\n"),
        ],
    );
    assert_eq!(rc, 1, "{text}");
    assert!(text.contains("codex mcp add synthetic-mcp --url https://mcp.eu-1.crowdstrike.com/v1 --oauth-client-registration cimd"), "{text}");
    assert!(text.contains("host-managed"), "{text}");
    assert!(!text.contains("SETUP_CIMD_IDENTITY"), "{text}");
    assert!(!temp.0.join("codex.unexpected").exists(), "{text}");
    let state: Value = serde_json::from_slice(&temp.run(None).stdout).unwrap();
    assert!(state["state"]["selection"].is_null(), "{state}");
}

#[cfg(unix)]
#[test]
fn interactive_search_recovery_and_failed_sign_in_name_the_map_cid() {
    let temp = Temp::new();
    let select = json!({"schema_version":1,"action":{"type":"select","selection":{
        "client":"external","host_id":"synthetic-host","cloud":"us1","server_name":"cs-mcp",
        "registration":{"mode":"host-managed"}
    }}});
    assert_eq!(temp.run(Some(select)).status.code(), Some(1));
    let report_path = temp.0.join("report.json");
    let request =
        json!({"schema_version":1,"action":{"type":"import-discovery","file":report_path}});
    let mut report = json!({
        "schema_version":1,"client":"external","host_id":"synthetic-host","server_name":"cs-mcp",
        "endpoint":"https://mcp.crowdstrike.com/v1","authenticated":false,
        "tools":[{"name":"falcon_search_ngsiem","available":false}]
    });
    fs::write(&report_path, report.to_string()).unwrap();
    let failed = temp.run(Some(request.clone()));
    assert_eq!(failed.status.code(), Some(2));
    let failure: Value = serde_json::from_slice(&failed.stderr).unwrap();
    report["authenticated"] = json!(true);
    fs::write(&report_path, report.to_string()).unwrap();
    let limited = temp.run(Some(request));
    assert_eq!(limited.status.code(), Some(1));
    let (rc, fragments) = temp.run_pty(&["q"]);
    assert_eq!(rc, 1);
    let text = fragments.join("\n");
    for output in [failure["message"].as_str().unwrap(), &text] {
        assert!(output.contains("CID already used by the map"), "{output}");
        assert!(
            output.contains("A view of a parent account can include member accounts."),
            "{output}"
        );
    }
}

#[cfg(unix)]
#[test]
fn interactive_first_use_is_compact_clarifies_parser_key_and_supports_on_demand_help_and_advanced()
{
    let temp = Temp::new();
    let (rc, chunks) = temp.run_pty(&["q"]);
    assert_eq!(rc, 1, "{chunks:?}");
    assert!(
        !temp.state().exists(),
        "quitting fresh setup must not write state"
    );
    let first = &chunks[0];
    for required in [
        "CQLmatic v",
        "CrowdStrike MCP server",
        "CrowdStrike API",
        "Connect to CrowdStrike's MCP server",
        "Set up the CrowdStrike API (optional - recommended)",
        "discovery",
        "2",
        "1",
        "?",
        "a",
        "q",
    ] {
        assert!(
            first.contains(required),
            "Missing {required:?} in:\n{first}"
        );
    }
    for unwanted in [
        "CQLmatic setup: New",
        "Authentication evidence: None",
        "DCR",
        "OS keyring",
        "preview CIMD recovery",
        "acknowledge inspected pending command",
        "confirm sign-in",
        "Installing for a user?",
    ] {
        assert!(
            !first.contains(unwanted),
            "Unexpected {unwanted:?} in:\n{first}"
        );
    }
    assert!(
        first.lines().count() <= 24,
        "First screen too long ({} lines):\n{first}",
        first.lines().count()
    );

    let (rc, chunks) = temp.run_pty(&["k", "3", "q"]);
    assert_eq!(rc, 1, "{chunks:?}");
    assert!(
        chunks[1].contains("Use once") && chunks[2].contains("Nothing saved."),
        "{chunks:?}"
    );
    assert!(!temp.state().exists());

    let (rc, chunks) = temp.run_pty(&["?", "a", "h", "8"]);
    assert_eq!(rc, 1, "{chunks:?}");
    assert!(
        !temp.state().exists(),
        "help/advanced/quit must not write state"
    );
    let help_turn = &chunks[1];
    assert!(
        help_turn.contains("https://docs.cqlmatic.dev/setup/")
            && help_turn.contains("env inventory --setup-key"),
        "Help output missing expected guidance:\n{help_turn}"
    );
    let advanced_turn = &chunks[2];
    for action in [
        "1",
        "2",
        "3",
        "4",
        "5",
        "6",
        "7",
        "8",
        "9",
        "10",
        "CIMD recovery",
    ] {
        assert!(
            advanced_turn.contains(action),
            "Advanced menu missing {action:?}:\n{advanced_turn}"
        );
    }
    let handoff_turn = &chunks[3];
    assert!(
        !handoff_turn.contains("Choose a listed step"),
        "h should explain handoff availability instead of failing:\n{handoff_turn}"
    );
}

#[cfg(unix)]
#[test]
fn wizard_keeps_the_selected_client_while_correcting_answers() {
    let temp = Temp::new();
    let mut command = cli_support::command_in(&temp.0);
    command.args(["setup", "--state"]).arg(temp.state());
    let report_path = temp.0.join("saved host report.json");
    let report = json!({
        "schema_version":1,"client":"external","host_id":"synthetic-host","server_name":"cs-mcp",
        "endpoint":"https://mcp.crowdstrike.com/v1","authenticated":true,
        "tools":[{"name":"falcon_search_ngsiem","available":true}]
    });
    fs::write(&report_path, report.to_string()).unwrap();
    let quoted_report = format!("'{}'\n", report_path.display());
    let (code, text) = terminal_input::play(
        &command,
        &[
            ("> ", "2\n"),
            ("Agent [", "external\n"),
            ("Host ID (", "bad id\n"),
            ("Host ID (", "synthetic-host\n"),
            ("Falcon cloud [", "4\n"),
            ("Falcon cloud [", "US-1\n"),
            ("Server name", "bad name\n"),
            ("Server name", "cs-mcp\n"),
            ("> ", "7\n"),
            ("Saved HostToolDiscovery JSON file", "missing.json\n"),
            ("Saved HostToolDiscovery JSON file", &quoted_report),
            ("> ", "q\n"),
        ],
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("Search tool verified"), "{text}");
}

#[cfg(unix)]
#[test]
fn interactive_verified_state_hides_handoff_until_requested_and_exits_zero() {
    let temp = Temp::new();
    let selected = temp.run(Some(json!({"schema_version":1,"action":{"type":"select","selection":{"client":"external","host_id":"synthetic-host","cloud":"us1","server_name":"cs-mcp","registration":{"mode":"host-managed"}}}})));
    assert_eq!(selected.status.code(), Some(1));
    let report_path = temp.0.join("host-report.json");
    let report = json!({"schema_version":1,"client":"external","host_id":"synthetic-host","server_name":"cs-mcp","endpoint":"https://mcp.crowdstrike.com/v1","authenticated":true,"tools":[{"name":"falcon_search_ngsiem","available":true}]});
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let verified = temp.run(Some(
        json!({"schema_version":1,"action":{"type":"import-discovery","file":report_path}}),
    ));
    assert_eq!(verified.status.code(), Some(0));

    let (rc, chunks) = temp.run_pty(&["h", "q"]);
    assert_eq!(rc, 0, "{chunks:?}");
    let initial = &chunks[0];
    assert!(
        initial.contains("✅ CrowdStrike MCP server") && initial.contains("CrowdStrike API"),
        "Verified screen missing two status lines:\n{initial}"
    );
    assert!(
        initial.contains("handoff"),
        "Verified screen should offer explicit handoff access:\n{initial}"
    );
    for hidden in [
        "Ready-to-send host agent handoff:",
        "set search_started_at to the answer's arrival time",
        "preview CIMD recovery",
        "CQLmatic setup: ToolDiscoveryVerified",
    ] {
        assert!(
            !initial.contains(hidden),
            "Verified initial screen should stay short (found {hidden:?}):\n{initial}"
        );
    }

    let handoff_turn = &chunks[1];
    for expected in [
        "search-all",
        "set search_started_at to the answer's arrival time",
        "recorded_at is at least the retained provider lifetime later",
    ] {
        assert!(
            handoff_turn.contains(expected),
            "Explicit h handoff missing {expected:?}:\n{handoff_turn}"
        );
    }
}

#[cfg(unix)]
#[test]
fn interactive_preserves_exact_plan_preview_numeric_shortcuts_and_resume() {
    let temp = Temp::new();
    let selected = temp.run(Some(json!({"schema_version":1,"action":{"type":"select","selection":{"client":"copilot-cli","cloud":"us1","server_name":"cs-mcp","registration":{"mode":"manual","client_id":"synthetic-copilot-id","callback_url":"http://127.0.0.1:1234/callback"}}}})));
    assert_eq!(selected.status.code(), Some(1));

    let (rc, chunks) = temp.run_pty(&["3", "8"]);
    assert_eq!(rc, 1, "{chunks:?}");
    let initial = &chunks[0];
    assert!(
        initial.contains("3"),
        "Selected screen should offer 3:\n{initial}"
    );
    assert!(
        !initial.contains("preview CIMD recovery"),
        "Selected screen should not dump recovery option:\n{initial}"
    );
    let preview_turn = &chunks[1];
    for expected in [
        "Review local changes:",
        "Copilot config write SHA256:",
        "Confirmation SHA256:",
        "5",
    ] {
        assert!(
            preview_turn.contains(expected),
            "Preview screen missing {expected:?}:\n{preview_turn}"
        );
    }

    let (rc, resumed) = temp.run_pty(&["q"]);
    assert_eq!(rc, 1, "{resumed:?}");
    let screen = &resumed[0];
    assert!(
        screen.contains("Review local changes:")
            && screen.contains("Confirmation SHA256:")
            && screen.contains("5"),
        "Resumed session should keep exact plan preview visible:\n{screen}"
    );
}
#[test]
fn a_server_added_in_copilot_is_accepted_and_the_refusal_shows_the_entry_to_add() {
    let temp = Temp::new();
    let config = temp.0.join("synthetic-copilot/mcp-config.json");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, b"{\"mcpServers\":{}}").unwrap();
    temp.run(Some(json!({"schema_version":1,"action":{"type":"select","selection":{"client":"copilot-cli","cloud":"us1","server_name":"cs-mcp","registration":{"mode":"manual","client_id":"synthetic-copilot-id","callback_url":"http://127.0.0.1:1234/callback"}}}})));
    let preview = || {
        temp.run(Some(
            json!({"schema_version":1,"action":{"type":"preview","operation":"configure"}}),
        ))
    };
    let refused = preview();
    assert_eq!(refused.status.code(), Some(2));
    let refused: Value = serde_json::from_slice(&refused.stderr).unwrap();
    assert_eq!(refused["code"], "SETUP_EXISTING_CONFIG");
    // The entry in the message can be pasted as it is.
    let message = refused["message"].as_str().unwrap();
    let printed = &message[message.find("\"cs-mcp\": ").expect("shows the entry") + 10..];
    let printed = serde_json::Deserializer::from_str(printed)
        .into_iter::<Value>()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(printed["oauthClientId"], "synthetic-copilot-id");
    let entry = json!({"type":"http","url":"https://mcp.crowdstrike.com/v1","oauthClientId":"synthetic-copilot-id"});
    let with = |key: &str, value: Value| {
        let mut entry = entry.clone();
        entry[key] = value;
        entry
    };
    for accepted in [
        printed,
        entry.clone(),
        with("tools", json!(["*"])),
        with("tools", json!(["falcon_search_ngsiem"])),
        with("headers", json!({})),
        with("timeout", json!(60000)),
    ] {
        let bytes = serde_json::to_vec(&json!({"mcpServers":{"cs-mcp":accepted}})).unwrap();
        fs::write(&config, &bytes).unwrap();
        let output = preview();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{accepted}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["state"]["plan"]["baseline"]["server"], "same");
        assert_eq!(fs::read(&config).unwrap(), bytes);
    }
    for refused in [
        with("oauthClientId", json!("other-id")),
        with("url", json!("https://mcp.us-2.crowdstrike.com/v1")),
        with("headers", json!({"X-Synthetic": "value"})),
        with("tools", json!(["some_other_tool"])),
        with("disabled", json!(true)),
    ] {
        let bytes = serde_json::to_vec(&json!({"mcpServers":{"cs-mcp":refused}})).unwrap();
        fs::write(&config, bytes).unwrap();
        let output = preview();
        assert_eq!(output.status.code(), Some(2), "{refused}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("SETUP_COLLISION"));
    }
}
