//! PowerShell reads what a program prints in the console's old code page. JSON output on Windows
//! must survive that; elsewhere it stays readable.
#[path = "support/cli.rs"]
mod cli_support;

use cli_support::IsolatedProfile;
use serde_json::Value;
use std::{fs, process::Output};

fn assert_letters(bytes: &[u8], letters: &str, what: &str) -> Value {
    let text = std::str::from_utf8(bytes).unwrap();
    if cfg!(windows) {
        assert!(text.is_ascii(), "{what}: {text}");
    } else {
        assert!(text.contains(letters), "{what}: {text}");
    }
    let value: Value = serde_json::from_str(text).unwrap();
    assert!(value.to_string().contains(letters), "{what}: {value}");
    value
}

#[test]
fn json_replies_and_failures_keep_letters_outside_ascii() {
    let profile = IsolatedProfile::new("json-letters");
    let run = |args: &[&str]| -> Output { profile.command().args(args).output().unwrap() };
    let intent = "count events where user equals \"José Müller 😀\"";
    let generated = run(&["generate", "--intent", intent, "--json"]);
    let reply = assert_letters(&generated.stdout, "José Müller 😀", "generate");
    let query = reply["query"].as_str().unwrap();

    // Text for a person is never escaped.
    let text = run(&["generate", "--intent", intent]);
    assert_eq!(String::from_utf8(text.stdout).unwrap().trim_end(), query);

    let request = profile.path().join("request.json");
    fs::write(&request, r#"{"schema_version":1,"action":{"kind":"é"}}"#).unwrap();
    let request = request.to_str().unwrap();
    let refused = run(&["env", "inventory", "--json", "--request", request]);
    assert_letters(&refused.stderr, "é", "refused request");

    let state = profile.path().join("José").join("state.json");
    let state = state.to_str().unwrap();
    fs::write(request, r#"{"schema_version":1,"action":{"kind":"init"}}"#).unwrap();
    let started = run(&[
        "env",
        "inventory",
        "--json",
        "--state",
        state,
        "--request",
        request,
    ]);
    assert_letters(&started.stdout, "José", "inventory");

    let install = [
        "env",
        "capture",
        "--install",
        "--dry-run",
        "--client",
        "generic",
        "--server",
        "synthetic",
        "--state",
        state,
    ];
    assert_letters(&run(&install).stdout, "José", "hook installation");
}
