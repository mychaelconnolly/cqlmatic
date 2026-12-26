//! Native setup against a stand-in client, from the selection to the verified search tool.
#![cfg(unix)]

#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/terminal.rs"]
mod terminal;

use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output},
};

const ENDPOINT: &str = "https://mcp.crowdstrike.com/v1";
const CODEX: &str = r#"#!/bin/sh
case "$*" in
--version) echo "codex-cli VERSION" ;;
--help) echo "Usage: codex [OPTIONS] [PROMPT]" ;;
*--help) echo "--url --oauth-client-id --oauth-client-registration <auto|cimd|dcr>" ;;
"mcp list --json")
    address=
    [ -f "$CODEX_HOME/config.toml" ] && while read -r key _ value; do
        [ "$key" = url ] && address=$value
    done < "$CODEX_HOME/config.toml"
    [ -z "$address" ] && echo "[]" && exit
    echo "[{\"name\":\"cs-mcp\",\"enabled\":true,\"transport\":{\"type\":\"streamable_http\",\"url\":$address}}]" ;;
"mcp add cs-mcp --url $ENDPOINT --oauth-client-id synthetic-id")
    printf '[mcp_servers.cs-mcp]\nurl = "%s"\n\n[mcp_servers.cs-mcp.oauth]\nclient_id = "%s"\n' "$5" "$7" >> "$CODEX_HOME/config.toml" ;;
"mcp add cs-mcp --url $ENDPOINT --oauth-client-registration cimd")
    printf '[mcp_servers.cs-mcp]\nurl = "%s"\n' "$5" >> "$CODEX_HOME/config.toml" ;;
"mcp login cs-mcp --oauth-client-registration cimd") exit 0 ;;
*) exit 9 ;;
esac
"#;
const VS_CODE: &str = r#"#!/bin/sh
case "$1" in
--version) echo "VERSION" ;;
--help) echo "--add-mcp <json>" ;;
--add-mcp) printf '{"servers":{"cs-mcp":{"type":"http","url":"%s","oauth":{"clientId":"synthetic-id"}}}}' "$ENDPOINT" > "$SETTINGS" ;;
esac
"#;
const CLAUDE: &str = r#"#!/bin/sh
case "$*" in
--version) echo "VERSION (Claude Code)" ;;
--help|*--help) echo "--transport http --scope" ;;
*) exit 9 ;;
esac
"#;

struct Setup {
    profile: cli_support::IsolatedProfile,
    client: &'static str,
}
impl Setup {
    fn state_path(&self) -> PathBuf {
        self.profile.path().join("cqlmatic/setup/state.json")
    }
    fn new(client: &'static str) -> Self {
        let setup = Self {
            profile: cli_support::IsolatedProfile::new("client-changes"),
            client,
        };
        fs::create_dir_all(setup.settings().parent().unwrap()).unwrap();
        if client != "copilot-cli" {
            setup.install(if client == "claude-code" {
                "2.1.81"
            } else {
                "1.106.0"
            });
        }
        setup
    }
    fn install(&self, version: &str) {
        let (name, program) = match self.client {
            "codex" => ("codex", CODEX),
            "claude-code" => ("claude", CLAUDE),
            _ => ("code", VS_CODE),
        };
        let path = self.profile.path().join(name);
        fs::write(&path, program.replace("VERSION", version)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fn settings(&self) -> PathBuf {
        self.profile.path().join(match self.client {
            "codex" => "codex-home/config.toml",
            "claude-code" => ".claude.json",
            "copilot-cli" => ".copilot/mcp-config.json",
            _ if cfg!(target_os = "macos") => "Library/Application Support/Code/User/mcp.json",
            _ => "Code/User/mcp.json",
        })
    }
    fn change(&self, edit: impl FnOnce(String) -> String) {
        let settings = fs::read_to_string(self.settings()).unwrap();
        fs::write(self.settings(), edit(settings)).unwrap();
    }
    fn command(&self, action: Value) -> Command {
        let request = self.profile.path().join("request.json");
        let body = json!({"schema_version": 1, "action": action});
        fs::write(&request, body.to_string()).unwrap();
        let mut command = self.cqlmatic(&["setup", "--request"]);
        command.arg(request);
        command
    }
    fn cqlmatic(&self, arguments: &[&str]) -> Command {
        let mut command = self.profile.command();
        command
            .args(arguments)
            .env("PATH", self.profile.path())
            .env("CODEX_HOME", self.profile.path().join("codex-home"))
            .env("ENDPOINT", ENDPOINT)
            .env("SETTINGS", self.settings());
        command
    }
    fn send(&self, action: Value) -> Result<Value, String> {
        let Output { stdout, stderr, .. } = self.command(action).arg("--json").output().unwrap();
        serde_json::from_slice(&stdout).map_err(|_| String::from_utf8(stderr).unwrap())
    }
    fn select(&self, registration: Value) -> Value {
        let selection = json!({"client": self.client, "cloud": "us1", "server_name": "cs-mcp",
            "registration": registration});
        self.send(json!({"type": "select", "selection": selection}))
            .unwrap()
    }
    /// Selects the server, then lets setup add it to the client.
    fn configure(&self, registration: Value) {
        self.send(json!({"type": "detect"})).unwrap();
        self.select(registration);
        let preview = self.preview().unwrap();
        let apply = json!({"type": "apply",
            "confirmation_sha256": preview["state"]["plan"]["confirmation_sha256"]});
        // Codex signs in while it adds the server, so its plan needs a terminal.
        let (_, text) = terminal::play(&self.command(apply), &[]);
        assert!(text.contains("AuthenticationRequired"), "{text}");
        assert!(self.settings().exists());
    }
    fn preview(&self) -> Result<Value, String> {
        self.send(json!({"type": "preview", "operation": "configure"}))
    }
    fn import(&self) -> Result<Value, String> {
        let report = self.profile.path().join("report.json");
        let body = json!({"schema_version": 1, "client": self.client, "server_name": "cs-mcp",
            "endpoint": ENDPOINT, "authenticated": true,
            "tools": [{"name": "falcon_search_ngsiem", "available": true}]});
        fs::write(&report, body.to_string()).unwrap();
        self.send(json!({"type": "import-discovery", "file": report}))
    }
}
fn manual() -> Value {
    json!({"mode": "manual", "client_id": "synthetic-id",
        "callback_url": "http://127.0.0.1:1234/callback"})
}
fn cimd() -> Value {
    json!({"mode": "cimd", "allowlist_confirmed": true,
        "metadata_url": "https://chatgpt.com/oauth/codex/synthetic/client.json"})
}
fn phase(result: &Result<Value, String>) -> &str {
    match result {
        Ok(result) => result["state"]["phase"].as_str().unwrap(),
        Err(message) => message,
    }
}

#[test]
fn a_codex_report_is_accepted_after_codex_changed_other_settings_and_its_version() {
    for registration in [manual(), cimd()] {
        let setup = Setup::new("codex");
        fs::write(setup.settings(), "model = \"synthetic\"\n\n").unwrap();
        setup.configure(registration);
        setup.change(|settings| {
            // Another server, a trusted folder, a model choice, a time limit and a tool approval.
            settings
                .replace("model = \"synthetic\"", "model = \"other\"")
                .replace(ENDPOINT, &format!("{ENDPOINT}\"\nstartup_timeout_sec = 30\nnote = \""))
                + "\n[mcp_servers.cs-mcp.tools.falcon_search_ngsiem]\napproval_mode = \"approve\"\n"
                + "\n[mcp_servers.notes]\ncommand = \"echo\"\n[mcp_servers.notes.oauth]\nclient_id = \"other-id\"\n"
                + "\n[projects.\"/synthetic\"]\ntrust_level = \"trusted\"\n"
        });
        assert_eq!(phase(&setup.import()), "tool-discovery-verified");
        setup.install("1.107.0");
        let preview = setup.preview();
        let plan = &preview.as_ref().expect("preview")["state"]["plan"];
        assert_eq!(plan["commands"], json!([]), "{plan}");
        assert_eq!(phase(&setup.import()), "tool-discovery-verified");
    }
}

#[test]
fn a_codex_report_is_refused_after_the_sign_in_settings_of_the_server_changed() {
    let other_id = |settings: String| settings.replace("synthetic-id", "other-id");
    let no_id = |settings: String| settings.replace("client_id = \"synthetic-id\"", "");
    let inline = |settings: String| {
        settings.replace(
            "\n[mcp_servers.cs-mcp.oauth]\nclient_id = \"synthetic-id\"",
            "oauth = { client_id = \"other-id\" }",
        )
    };
    let added_id = |settings: String| {
        settings + "\n[mcp_servers.\"cs-mcp\".oauth] # by hand\nclient_id = 'other-id'\n"
    };
    let quoted_id =
        |settings: String| settings + "\n[mcp_servers.cs-mcp.oauth]\n\"client_id\" = 'other-id'\n";
    type Edit = Box<dyn Fn(String) -> String>;
    for (registration, edit) in [
        (manual(), Box::new(other_id) as Edit),
        (manual(), Box::new(no_id)),
        (manual(), Box::new(inline)),
        (cimd(), Box::new(added_id)),
        (cimd(), Box::new(quoted_id)),
    ] {
        let setup = Setup::new("codex");
        setup.configure(registration);
        setup.change(edit);
        let refused = setup.import().unwrap_err();
        assert!(
            refused.contains("SETUP_REGISTRATION_UNINSPECTABLE"),
            "{refused}"
        );
        // The way on comes first. A second server for the same address is no help here.
        assert!(refused.contains("changed since setup added"), "{refused}");
        assert!(refused.contains("host-managed"), "{refused}");
        assert!(!refused.contains("unused server name"), "{refused}");
    }
    // Another address is another server.
    let setup = Setup::new("codex");
    setup.configure(manual());
    setup.change(|settings| settings.replace(ENDPOINT, "https://synthetic.example/mcp"));
    assert!(
        setup
            .import()
            .unwrap_err()
            .contains("SETUP_BASELINE_CHANGED")
    );
}

#[test]
fn a_vs_code_report_follows_the_selected_server_and_not_the_rest_of_the_file() {
    let setup = Setup::new("vs-code");
    setup.configure(manual());
    setup.change(|settings| {
        let mut settings: Value = serde_json::from_str(&settings).unwrap();
        settings["servers"]["notes"] = json!({"command": "echo"});
        settings["servers"]["cs-mcp"]["dev"] = json!({"watch": "synthetic"});
        format!("// Synthetic comment\n{settings:#}")
    });
    assert_eq!(phase(&setup.import()), "tool-discovery-verified");
    for (from, to) in [
        ("synthetic-id", "other-id"),
        (ENDPOINT, "https://synthetic.example/mcp"),
    ] {
        let before = fs::read_to_string(setup.settings()).unwrap();
        setup.change(|settings| settings.replace(from, to));
        assert!(
            setup
                .import()
                .unwrap_err()
                .contains("SETUP_BASELINE_CHANGED")
        );
        fs::write(setup.settings(), before).unwrap();
    }
    assert_eq!(phase(&setup.import()), "tool-discovery-verified");
}

#[test]
fn looking_at_a_finished_setup_keeps_it_finished() {
    let setup = Setup::new("vs-code");
    setup.configure(manual());
    let finished = setup.import().unwrap()["state"].clone();
    let still_finished = |after: &str| {
        let output = setup.cqlmatic(&["setup", "--json"]).output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{after}");
        let state = &serde_json::from_slice::<Value>(&output.stdout).unwrap()["state"];
        for field in [
            "phase",
            "configured",
            "authentication_evidence",
            "discovery_sha256",
            "search_tool_available",
        ] {
            assert_eq!(state[field], finished[field], "{field} after {after}");
        }
        let status = setup.cqlmatic(&["status", "--connections"]).output();
        let status = String::from_utf8(status.unwrap().stdout).unwrap();
        assert!(
            status.contains("✅ CrowdStrike MCP server"),
            "{after}: {status}"
        );
    };
    for operation in ["configure", "authenticate"] {
        let preview = setup.send(json!({"type": "preview", "operation": operation}));
        let plan = preview.unwrap()["state"]["plan"].clone();
        assert_eq!(plan["commands"], json!([]));
        still_finished("preview");
        let hash = &plan["confirmation_sha256"];
        setup
            .send(json!({"type": "apply", "confirmation_sha256": hash}))
            .unwrap();
        still_finished("applying a plan that runs nothing");
    }
    setup
        .send(json!({"type": "preview", "operation": "configure"}))
        .unwrap();
    setup.send(json!({"type": "cancel"})).unwrap();
    still_finished("cancelling a preview");
    setup.select(manual());
    still_finished("the same selection");
    setup
        .send(json!({"type": "confirm-authentication"}))
        .unwrap();
    still_finished("confirming the sign-in");
    for keys in ["\x03", "\x04"] {
        let (code, text) = terminal::play(&setup.cqlmatic(&["setup"]), &[("> ", keys)]);
        assert_eq!(code, 1, "{text}");
        still_finished("leaving the wizard");
    }
    // A shell with another PATH does not see the client.
    fs::remove_file(setup.profile.path().join("code")).unwrap();
    setup.send(json!({"type": "detect"})).unwrap();
    still_finished("looking for clients");
}

#[test]
fn a_finished_setup_can_still_add_a_server_that_the_client_lost() {
    let setup = Setup::new("vs-code");
    setup.configure(manual());
    setup.import().unwrap();
    fs::remove_file(setup.settings()).unwrap();
    let (code, text) = terminal::play(
        &setup.cqlmatic(&["setup"]),
        &[("> ", "3\n"), ("  5  Apply reviewed plan", "q\n")],
    );
    assert!(
        text.contains("Add only the named HTTP MCP server")
            && text.contains("The client no longer has the selected server"),
        "{text}"
    );
    assert_eq!(code, 1, "{text}");
    let preview = setup.preview().unwrap();
    assert_eq!(preview["state"]["phase"], "review-required");
    let status = setup
        .cqlmatic(&["status", "--connections"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&status.stdout).contains("Search tool verified"));
    let plan = &preview["state"]["plan"];
    let apply = json!({"type": "apply", "confirmation_sha256": plan["confirmation_sha256"]});
    // The server was added again, so the old report no longer counts.
    let applied = setup.send(apply).unwrap();
    assert_eq!(applied["state"]["phase"], "authentication-required");
    assert_eq!(applied["state"]["authentication_evidence"], "none");
    assert!(setup.settings().exists());
}

#[test]
fn a_collision_found_by_preview_clears_the_previous_verification() {
    let setup = Setup::new("vs-code");
    setup.configure(manual());
    setup.import().unwrap();
    setup.change(|settings| settings.replace(ENDPOINT, "https://synthetic.example/mcp"));
    assert!(setup.preview().unwrap_err().contains("SETUP_COLLISION"));
    let status = setup.send(json!({"type": "status"})).unwrap();
    assert_eq!(status["state"]["phase"], "review-required");
    assert_eq!(status["state"]["authentication_evidence"], "none");
    let detected = setup.send(json!({"type": "detect"})).unwrap();
    assert_ne!(detected["state"]["phase"], "tool-discovery-verified");
}

#[test]
fn a_native_sign_in_requires_a_new_report_even_after_cancel_and_preview() {
    let setup = Setup::new("codex");
    setup.configure(cimd());
    assert_eq!(phase(&setup.import()), "tool-discovery-verified");
    let authenticate = || setup.send(json!({"type": "preview", "operation": "authenticate"}));
    let preview = authenticate().unwrap();
    let plan = &preview["state"]["plan"];
    assert_eq!(plan["commands"].as_array().unwrap().len(), 1);
    let apply = json!({"type": "apply", "confirmation_sha256": plan["confirmation_sha256"]});
    let (_, text) = terminal::play(&setup.command(apply), &[]);
    assert!(text.contains("AuthenticationRequired"), "{text}");
    let status = setup.send(json!({"type": "status"})).unwrap();
    assert_eq!(status["state"]["authentication_evidence"], "none");
    assert!(status["state"]["discovery_sha256"].is_null());
    assert!(status["state"]["search_tool_available"].is_null());
    setup.send(json!({"type": "cancel"})).unwrap();
    let status = setup
        .cqlmatic(&["status", "--connections"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&status.stdout).contains("Search tool verified"));
    assert_eq!(phase(&authenticate()), "authentication-required");
    assert_eq!(phase(&setup.import()), "tool-discovery-verified");
}

#[test]
fn a_legacy_preview_explains_how_to_restore_the_saved_result() {
    let setup = Setup::new("vs-code");
    setup.configure(manual());
    setup.import().unwrap();
    let preview = setup.preview().unwrap();
    let mut state: cqlmatic::setup::SetupState =
        serde_json::from_value(preview["state"].clone()).unwrap();
    state.phase = cqlmatic::setup::SetupPhase::ReviewRequired;
    let stored = json!({
        "schema_version": 1,
        "state_sha256": cqlmatic::sha256_hex(&serde_json::to_vec(&state).unwrap()),
        "state": state,
    });
    fs::write(setup.state_path(), serde_json::to_vec(&stored).unwrap()).unwrap();

    let status = setup.send(json!({"type": "status"})).unwrap();
    let guidance = "Preview again to return to the saved result";
    assert!(
        status["next_actions"][0]
            .as_str()
            .unwrap()
            .contains(guidance)
    );
    let (code, text) = terminal::play(
        &setup.cqlmatic(&["setup"]),
        &[("> ", "6\n"), ("> ", "3\n"), ("> ", "q\n")],
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains(guidance), "{text}");
    assert!(!text.contains("before applying"), "{text}");
    assert!(!text.contains("6  Confirm sign-in"), "{text}");
}

#[test]
fn a_report_after_the_codex_executable_moves_points_to_detect() {
    let setup = Setup::new("codex");
    setup.configure(manual());
    fs::rename(
        setup.profile.path().join("codex"),
        setup.profile.path().join("codex-moved"),
    )
    .unwrap();
    let error = setup.import().unwrap_err();
    assert!(
        error.contains("SETUP_NATIVE_START") && error.contains("detect"),
        "{error}"
    );
}

#[test]
fn empty_config_home_overrides_use_the_default_setup_paths() {
    for (client, variable, registration) in [
        (
            "claude-code",
            "CLAUDE_CONFIG_DIR",
            json!({
                "mode": "cimd", "allowlist_confirmed": true,
                "metadata_url": "https://claude.ai/oauth/claude-code-client-metadata",
            }),
        ),
        ("copilot-cli", "COPILOT_HOME", manual()),
    ] {
        let setup = Setup::new(client);
        setup.send(json!({"type": "detect"})).unwrap();
        setup.select(registration);
        let result = setup
            .command(json!({"type": "preview", "operation": "configure"}))
            .arg("--json")
            .env(variable, "")
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{client}: {result:?}");
        let result: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(
            result["state"]["plan"]["baseline"]["path"],
            json!(setup.settings())
        );
    }
}

#[test]
fn a_codex_receipt_for_another_selection_does_not_authorize_import() {
    let setup = Setup::new("codex");
    setup.configure(manual());
    let receipt = setup
        .state_path()
        .with_file_name("state.json.registration.json");
    let mut stored: Value = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    stored["selection_sha256"] = json!("0".repeat(64));
    fs::write(receipt, stored.to_string()).unwrap();
    assert!(
        setup
            .import()
            .unwrap_err()
            .contains("SETUP_REGISTRATION_UNINSPECTABLE")
    );
}

#[test]
fn a_codex_report_is_refused_with_inline_oauth_after_cimd() {
    let setup = Setup::new("codex");
    setup.configure(cimd());
    setup.change(|settings| settings + "oauth = { client_id = \"other-id\" }\n");
    assert!(
        setup
            .import()
            .unwrap_err()
            .contains("SETUP_REGISTRATION_UNINSPECTABLE")
    );
}

#[test]
fn detecting_the_selected_client_moves_setup_on() {
    let setup = Setup::new("vs-code");
    let selected = setup.select(manual());
    assert_eq!(selected["state"]["phase"], "installation-required");
    let action = selected["next_actions"][0].as_str().unwrap();
    let (detect, install) = (action.find("run detect"), action.find("install it from"));
    assert!(detect.is_some() && detect < install, "{action}");
    let detected = setup.send(json!({"type": "detect"})).unwrap();
    assert_eq!(detected["state"]["phase"], "selected");
    let actions = detected["next_actions"].to_string();
    assert!(actions.contains("Preview"), "{actions}");
    assert!(!actions.contains("nstall VS Code"), "{actions}");
}

#[test]
fn after_a_preview_the_next_step_is_to_apply_it() {
    for (client, terminal) in [("vs-code", false), ("codex", true)] {
        let setup = Setup::new(client);
        setup.send(json!({"type": "detect"})).unwrap();
        setup.select(manual());
        let preview = setup.preview().unwrap();
        assert_eq!(preview["state"]["phase"], "review-required");
        let hash = preview["state"]["plan"]["confirmation_sha256"].as_str();
        let action = preview["next_actions"][0].as_str().unwrap();
        for word in ["Show this plan to the user", "apply", hash.unwrap()] {
            assert!(action.contains(word), "{action}");
        }
        assert_eq!(action.contains("without --json"), terminal, "{action}");
        let actions = preview["next_actions"].to_string();
        assert!(!actions.contains("Preview the exact"), "{actions}");
    }
    // A plan that runs nothing leaves nothing to apply.
    let setup = Setup::new("vs-code");
    setup.configure(manual());
    let preview = setup.preview().unwrap();
    let actions = preview["next_actions"].to_string();
    let hash = preview["state"]["plan"]["confirmation_sha256"].as_str();
    assert!(!actions.contains(hash.unwrap()), "{actions}");
    assert!(actions.contains("nothing to apply"), "{actions}");
    assert!(actions.contains("Complete Falcon sign-in"), "{actions}");
    let (code, text) = terminal::play(
        &setup.cqlmatic(&["setup"]),
        &[("> ", "4\n"), ("This plan changes nothing.", "q\n")],
    );
    assert_eq!(code, 1, "{text}");
    assert!(!text.contains("5  Apply reviewed plan"), "{text}");
    assert!(
        text.contains("Sign in and consent in your client"),
        "{text}"
    );
}
