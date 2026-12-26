//! Every command whose output is always JSON accepts `--json`.
#[path = "support/cli.rs"]
mod cli_support;

use cli_support::IsolatedProfile;
use serde_json::{Value, json};
use std::{fs, path::Path, process::Output};

/// Commands whose output is text or another program's messages.
const NOT_JSON: [&str; 2] = ["env pass-through", "skill install"];

fn run(profile: &IsolatedProfile, args: &[&str]) -> Output {
    profile
        .binary(env!("CARGO_BIN_EXE_cqlmatic"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .output()
        .unwrap()
}

/// Every command without subcommands, with its help text.
fn commands(profile: &IsolatedProfile, path: &[&str], found: &mut Vec<(String, String)>) {
    let output = run(profile, &[path, &["--help"]].concat());
    assert!(output.status.success(), "{path:?}: {output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    let Some((_, list)) = help.split_once("\nCommands:\n") else {
        found.push((path.join(" "), help));
        return;
    };
    for line in list.lines().take_while(|line| !line.is_empty()) {
        let name = line.split_whitespace().next().unwrap();
        // A wrapped description starts further to the right than a command name.
        if name != "help" && line.starts_with("  ") && !line.starts_with("   ") {
            commands(profile, &[path, &[name]].concat(), found);
        }
    }
}

fn write_private(path: &Path, value: &Value) {
    fs::write(path, value.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn every_command_that_always_prints_json_accepts_the_json_flag() {
    let profile = IsolatedProfile::new("json-flag");
    let credentials = profile.path().join("credentials.json");
    write_private(
        &credentials,
        &json!({"client_id":"synthetic-client","client_secret":"synthetic-secret"}),
    );
    let credentials = credentials.to_str().unwrap();
    let pack = profile.path().join("pack.json");
    let pack = pack.to_str().unwrap();
    let import = [
        "env",
        "import",
        "--from",
        "examples/legacy-observation",
        "--environment",
        "examples/environment.json",
    ];
    let imported = run(&profile, &[&import[..], &["--out", pack]].concat());
    assert!(imported.status.success(), "{imported:?}");

    // Reading parsers needs the network, so that command only gets as far as its own refusal.
    let cases: [(&str, Vec<&str>, i32); 6] = [
        ("catalog", vec!["catalog", "join"], 0),
        (
            "env discover",
            vec![
                "env",
                "discover",
                "--request",
                "examples/discover.request.json",
            ],
            0,
        ),
        (
            "env identity",
            vec![
                "env",
                "identity",
                "--cloud",
                "us1",
                "--view",
                "search-all",
                "--credentials-file",
                credentials,
            ],
            0,
        ),
        ("env import", [&import[..], &["--check"]].concat(), 0),
        ("env inspect", vec!["env", "inspect", pack, "--summary"], 0),
        (
            "env parsers",
            vec![
                "env",
                "parsers",
                "--environment",
                "examples/environment.json",
            ],
            2,
        ),
    ];

    let mut found = Vec::new();
    commands(&profile, &[], &mut found);
    let mut always = Vec::new();
    for (command, help) in &found {
        if NOT_JSON.contains(&command.as_str()) {
            assert!(!help.contains("--json"), "{command} accepts --json: {help}");
            continue;
        }
        assert!(
            help.contains("--json"),
            "{command} does not accept --json. Add the flag, or list the command in NOT_JSON when its output is text."
        );
        if help.contains("the output is always JSON") {
            always.push(command.as_str());
        }
    }
    always.sort_unstable();
    assert_eq!(always, cases.each_ref().map(|(command, ..)| *command));

    for (command, args, code) in &cases {
        let plain = run(&profile, args);
        let with_flag = run(&profile, &[&args[..], &["--json"]].concat());
        assert_eq!(plain.status.code(), Some(*code), "{command}: {plain:?}");
        let printed = if *code == 0 {
            &plain.stdout
        } else {
            &plain.stderr
        };
        serde_json::from_slice::<Value>(printed)
            .unwrap_or_else(|error| panic!("{command} did not print JSON: {error}: {plain:?}"));
        assert_eq!(plain, with_flag, "{command} --json changed the output");
    }
}
