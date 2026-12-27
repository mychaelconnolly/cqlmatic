#[path = "support/cli.rs"]
mod cli_support;

use cli_support::IsolatedProfile;
use serde_json::Value;
use std::{fs, process::Output};

fn check(desk: &IsolatedProfile, args: &[&str]) -> Output {
    desk.command()
        .current_dir(desk.path())
        .arg("check")
        .args(args)
        .output()
        .unwrap()
}

fn file_advice(output: &Output, name: &str) -> String {
    assert_eq!(output.status.code(), Some(2), "{name}: {output:?}");
    assert!(output.stdout.is_empty(), "{name}: {output:?}");
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], "CLI_INPUT", "{diagnostic}");
    let message = diagnostic["message"].as_str().unwrap();
    assert!(message.contains("--file"), "{message}");
    message.into()
}

#[test]
fn refuses_existing_paths_and_bare_cql_names() {
    let desk = IsolatedProfile::new("file-name");
    for name in ["query.cql", "report.txt", "saved", "saved query.cql"] {
        fs::write(desk.path().join(name), "count()").unwrap();
    }
    for name in [
        "query.cql",
        "missing.cql",
        "missing.CqL",
        "./query.cql",
        r"C:\queries\find.cql",
        "report.txt",
        "./saved",
        "saved query.cql",
    ] {
        let message = file_advice(&check(&desk, &[name]), name);
        assert!(message.contains(name), "{name}: {message}");
    }
    let output = check(&desk, &["--json", "missing.cql"]);
    let message = file_advice(&output, "missing.cql");
    assert!(message.contains("missing.cql"), "{message}");
}

#[test]
fn keeps_inline_searches_and_directories_as_queries() {
    let desk = IsolatedProfile::new("inline-query");
    fs::write(desk.path().join("powershell"), "count()").unwrap();
    fs::write(desk.path().join("query.cql"), "count()").unwrap();
    fs::create_dir(desk.path().join("archive.txt")).unwrap();
    for query in [
        "powershell",
        "FileName=x.cql",
        r#""query.cql""#,
        "a.cql b.cql",
        r"/find\.cql/",
        "archive.txt",
        "missing.txt",
        "asset*.cql",
    ] {
        let output = check(&desk, &["--json", query]);
        assert!(output.status.success(), "{query}: {output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "ready", "{query}: {result}");
    }
}

#[test]
fn explicit_inputs_keep_filename_text_as_a_query() {
    let desk = IsolatedProfile::new("explicit-query");
    fs::write(desk.path().join("saved.cql"), "query.cql").unwrap();
    fs::write(
        desk.path().join("request.json"),
        r#"{"schema_version":1,"query":"query.cql"}"#,
    )
    .unwrap();
    for args in [
        ["--file", "saved.cql", "--json"],
        ["--request", "request.json", "--json"],
    ] {
        let output = check(&desk, &args);
        assert!(output.status.success(), "{args:?}: {output:?}");
    }
}

#[cfg(unix)]
#[test]
fn both_suggested_commands_work_in_a_posix_shell() {
    let desk = IsolatedProfile::new("file-advice");
    for name in ["query.cql", "O'Brien $notes.cql", "-query.cql"] {
        // The saved query fails with a syntax error. Searching for its name succeeds.
        fs::write(desk.path().join(name), "count() | | tail(3)").unwrap();
        let output = check(&desk, &["--", name]);
        let message = file_advice(&output, name);
        let commands: Vec<_> = message
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("cqlmatic check "))
            .collect();
        assert_eq!(commands.len(), 2, "{message}");
        let run = |command: &str| {
            let args = command.strip_prefix("cqlmatic ").unwrap();
            desk.binary("/bin/sh")
                .current_dir(desk.path())
                .args(["-c", &format!("\"$1\" {args} --json"), "sh"])
                .arg(env!("CARGO_BIN_EXE_cqlmatic"))
                .output()
                .unwrap()
        };
        let file = run(commands[0]);
        assert_eq!(file.status.code(), Some(1), "{message}: {file:?}");
        let result: Value = serde_json::from_slice(&file.stdout).unwrap();
        assert_eq!(result["diagnostics"][0]["code"], "CQL_SYNTAX");
        let literal = run(commands[1]);
        let expected = check(&desk, &["--json", &format!("\"{name}\"")]);
        assert!(expected.status.success(), "{expected:?}");
        assert_eq!(literal, expected, "{message}");
    }
}
