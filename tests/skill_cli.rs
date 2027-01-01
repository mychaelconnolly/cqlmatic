#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::setup::*;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-skill-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cqlmatic(home: &Path) -> Command {
    cli_support::command_in(home)
}

/// The skill instruction a completed setup gives for this client.
fn hint(client: ClientKind) -> String {
    let actions = result(
        SetupState {
            phase: SetupPhase::ToolDiscoveryVerified,
            selection: Some(Selection {
                client,
                host_id: (client == ClientKind::External).then(|| "synthetic-host".into()),
                cloud: Cloud::Us2,
                server_name: "cs-mcp".into(),
                registration: RegistrationMode::HostManaged {},
            }),
            ..SetupState::default()
        },
        None,
    )
    .next_actions;
    actions
        .into_iter()
        .find(|action| action.contains("cqlmatic skill install"))
        .unwrap_or_else(|| panic!("no skill instruction for {client:?}"))
}

#[test]
fn completed_setup_names_an_install_command_that_works() {
    for (client, directory) in [
        (ClientKind::ClaudeCode, ".claude/skills"),
        (ClientKind::Codex, ".agents/skills"),
        (ClientKind::VsCode, ".agents/skills"),
        (ClientKind::CopilotCli, ".agents/skills"),
        (ClientKind::CopilotApp, ".agents/skills"),
        (ClientKind::CopilotVscode, ".agents/skills"),
    ] {
        let hint = hint(client);
        let arguments = hint
            .split_once("run cqlmatic ")
            .unwrap_or_else(|| panic!("{hint}"))
            .1
            .trim_end_matches('.');
        let home = Temp::new();
        let output = cqlmatic(&home.0)
            .args(arguments.split(' '))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{arguments}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let skill = home.0.join(directory).join("cqlmatic-companion");
        let instructions = fs::read_to_string(skill.join("SKILL.md")).unwrap();
        assert!(
            instructions.starts_with("---\nname: cqlmatic-companion\n"),
            "{client:?}"
        );
        for required in [
            "npx cqlmatic@",
            "NGSIEM Parsers: READ",
            "What should I check?",
            "omit `max_queries`",
            "Check the event kind.",
            "A zero event count settles nothing.",
            "A present field can be empty.",
            "RESULT_NULL_FIELDS",
            "numbered list",
            "Wait for the user",
            "Help me set up a key",
            "env inventory --setup-key",
            "their own terminal",
            "Save on this device",
            "Use once",
            "Later",
            "fetch-parsers-with-saved-key",
            "max_pages",
            "max_parsers",
            "max_seconds",
            "same `--state FILE`",
            "no credentials path",
            "Read parsers with saved key",
            "local terminal",
            "See which sources have data.",
            "Also see a sample of fields from each source.",
            "Use saved files",
            "Switch to Quick",
            "Decide later",
            "Never ask for a secret",
            "set-discovery-mode",
            "fetch and read",
            "https://docs.cqlmatic.dev/",
            "Offline,",
            "Send no tenant data",
        ] {
            assert!(
                instructions.contains(required),
                "Missing {required} for {client:?}"
            );
        }
        for guide in ["MCP-COMPANION.md", "SETUP.md", "INVENTORY.md"] {
            assert!(skill.join("references").join(guide).is_file(), "{guide}");
        }
        let guide = fs::read_to_string(skill.join("references/SETUP.md")).unwrap();
        assert!(
            guide.contains("with these three tools enabled"),
            "{client:?}"
        );
        let role_scope = "execute_tool` can run any tool that your Falcon role permits";
        for text in [guide.as_str(), &instructions] {
            assert!(text.contains(role_scope), "{client:?}");
        }
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains("9 created, 0 updated, 0 unchanged.")
        );
    }
    let hint = hint(ClientKind::External);
    assert!(hint.contains("cqlmatic skill install --dir"), "{hint}");
}

#[test]
fn the_installed_skill_and_guide_hold_the_whole_table_of_mistakes() {
    let home = Temp::new();
    let output = cqlmatic(&home.0)
        .args(["skill", "install", "--dir"])
        .arg(&home.0)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let skill = home.0.join("cqlmatic-companion");
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"));
    let section = |path: PathBuf| {
        let text = fs::read_to_string(&path).unwrap();
        let (_, rest) = text
            .split_once("\n## CQL is not SQL or SPL\n")
            .unwrap_or_else(|| panic!("{path:?}"));
        rest.split("\n## ").next().unwrap().to_string()
    };
    for (installed, source) in [
        ("SKILL.md", "integrations/agent/SKILL.md"),
        ("references/QUERY-REFERENCE.md", "docs/QUERY-REFERENCE.md"),
    ] {
        assert_eq!(
            section(skill.join(installed)),
            section(checkout.join(source))
        );
    }
}

#[test]
fn install_honours_relocated_client_homes_and_an_explicit_directory() {
    let home = Temp::new();
    for (variable, client, expected) in [
        ("CLAUDE_CONFIG_DIR", "claude-code", "claude-home/skills"),
        ("COPILOT_HOME", "copilot-cli", "copilot-home/skills"),
    ] {
        let relocated = home.0.join(expected).parent().unwrap().to_path_buf();
        let output = cqlmatic(&home.0)
            .env(variable, &relocated)
            .args(["skill", "install", "--client", client])
            .output()
            .unwrap();
        assert!(output.status.success(), "{client}");
        assert!(
            home.0
                .join(expected)
                .join("cqlmatic-companion/SKILL.md")
                .is_file()
        );
    }
    assert!(!home.0.join(".claude").exists());
    assert!(!home.0.join(".agents").exists());
    let explicit = home.0.join("other host/skills");
    let output = cqlmatic(&home.0)
        .args(["skill", "install", "--dir"])
        .arg(&explicit)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(explicit.join("cqlmatic-companion/SKILL.md").is_file());
}

#[test]
fn install_accepts_the_installed_folder_as_the_destination() {
    let home = Temp::new();
    let skill = home.0.join("cqlmatic-companion");
    for (dir, expected) in [
        (&home.0, "9 created, 0 updated, 0 unchanged."),
        (&skill, "0 created, 0 updated, 9 unchanged."),
    ] {
        let output = cqlmatic(&home.0)
            .args(["skill", "install", "--dir"])
            .arg(dir)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(expected),
            "{output:?}"
        );
    }
    assert!(!skill.join("cqlmatic-companion").exists());
}

#[test]
fn empty_client_home_uses_the_client_default() {
    let home = Temp::new();
    for (variable, client, expected) in [
        ("CLAUDE_CONFIG_DIR", "claude-code", ".claude"),
        ("COPILOT_HOME", "copilot-cli", ".agents"),
    ] {
        let output = cqlmatic(&home.0)
            .current_dir(&home.0)
            .env(variable, "")
            .args(["skill", "install", "--client", client])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            home.0
                .join(expected)
                .join("skills/cqlmatic-companion/SKILL.md")
                .is_file()
        );
    }
    assert!(!home.0.join("skills").exists());
}

#[test]
fn an_interrupted_skill_update_names_the_blocker_and_how_to_finish() {
    let home = Temp::new();
    let skill = home.0.join("cqlmatic-companion");
    let guide = skill.join("references/CONTRACTS.md");
    fs::create_dir_all(&guide).unwrap();
    fs::write(skill.join("SKILL.md"), "older skill").unwrap();
    let install = || {
        cqlmatic(&home.0)
            .args(["skill", "install", "--dir"])
            .arg(&home.0)
            .output()
            .unwrap()
    };
    let output = install();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    let message = diagnostic["message"].as_str().unwrap();
    assert!(
        message.contains("CONTRACTS.md") && message.contains("not a regular file"),
        "{message}"
    );
    assert!(
        message.contains("Some files already changed")
            && message.contains("run the same install command again"),
        "{message}"
    );
    fs::remove_dir(guide).unwrap();
    let output = install();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("8 created, 0 updated, 1 unchanged."));
}

#[cfg(windows)]
#[test]
fn install_retries_when_a_guide_is_temporarily_open() {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::time::{Duration, Instant};

    let home = Temp::new();
    let guide = home.0.join("cqlmatic-companion/references/CONTRACTS.md");
    fs::create_dir_all(guide.parent().unwrap()).unwrap();
    fs::write(&guide, "older instructions").unwrap();
    // Permit reads and writes while denying replacement of this path.
    let handle = fs::OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&guide)
        .unwrap();
    let mut child = cqlmatic(&home.0)
        .args(["skill", "install", "--dir"])
        .arg(&home.0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let marker = guide.parent().unwrap().parent().unwrap().join("SKILL.md");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.is_file() && Instant::now() < deadline && child.try_wait().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let started_while_locked = marker.is_file();
    std::thread::sleep(Duration::from_secs(1));
    drop(handle);
    let output = child.wait_with_output().unwrap();
    assert!(started_while_locked, "{output:?}");
    assert!(output.status.success(), "{output:?}");
    assert_ne!(fs::read_to_string(guide).unwrap(), "older instructions");
}

#[test]
fn install_requires_one_target_and_reports_refusals_as_diagnostics() {
    let home = Temp::new();
    for arguments in [
        &["skill", "install"][..],
        &["skill", "install", "--client", "codex", "--dir", "x"][..],
        &["skill", "install", "--client", "external"][..],
    ] {
        let output = cqlmatic(&home.0).args(arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
    }
    assert_eq!(fs::read_dir(&home.0).unwrap().count(), 0);
    fs::write(home.0.join("cqlmatic-companion"), b"a file").unwrap();
    let output = cqlmatic(&home.0)
        .args(["skill", "install", "--dir"])
        .arg(&home.0)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], "SKILL_TARGET");
}

#[test]
fn link_install_works_outside_a_checkout_before_falcon_setup() {
    let home = Temp::new();
    let state = home.0.join("setup.json");
    let cli = || {
        let mut cmd = cqlmatic(&home.0);
        cmd.current_dir(&home.0)
            .env("XDG_STATE_HOME", &home.0)
            .env("LOCALAPPDATA", &home.0);
        cmd
    };
    let installed = cli()
        .args(["skill", "install", "--client", "codex"])
        .output()
        .unwrap();
    assert!(installed.status.success(), "{installed:?}");
    let stdout = String::from_utf8(installed.stdout).unwrap();
    assert!(stdout.contains("SKILL.md"), "{stdout}");
    let skill = home.0.join(".agents/skills/cqlmatic-companion");
    let instructions = fs::read_to_string(skill.join("SKILL.md")).unwrap();
    assert!(instructions.contains(&format!("npx cqlmatic@{}", env!("CARGO_PKG_VERSION"))));
    for option in [
        "Write a query",
        "Connect to CrowdStrike's MCP server",
        "Set up the CrowdStrike API",
        "Search data for Quick or Full discovery.",
        "Read parsers for Full discovery.",
        "status --connections",
        "✅",
        "Map my environment",
        "Key saved",
        "Done",
    ] {
        assert!(instructions.contains(option), "{option}");
    }
    assert_eq!(fs::read_dir(skill.join("references")).unwrap().count(), 8);
    let status = cli()
        .args(["setup", "--json", "--state"])
        .arg(&state)
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(report["state"]["phase"], "new");
    assert!(!state.exists());
    assert!(
        report["next_actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| step.as_str().unwrap().contains("#install-with-an-agent"))
    );
}
