use serde_json::Value;
use std::process::Command;

#[test]
fn standard_lookup_ranks_the_exact_path_first_and_reports_truncation() {
    for (standard, term, expected) in [
        ("ecs", "USER.NAME", "user.name"),
        ("ecs", "host.name", "host.name"),
        ("cps", "event.kind", "event.kind"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_cqlmatic"))
            .args(["catalog", "--standard", standard, "--limit", "1", term])
            .output()
            .unwrap();
        assert!(output.status.success());
        let records: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["path"], expected);
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("--limit")
        );
    }
}

#[test]
fn standard_lookup_at_maximum_limit_suggests_a_narrower_search() {
    let output = Command::new(env!("CARGO_BIN_EXE_cqlmatic"))
        .args(["catalog", "--standard", "ecs", "--limit", "250", "process"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let records: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(records.len(), 250);
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.starts_with("Showing 250 of "), "{message}");
    assert!(
        message.ends_with("matching standard records. Narrow the search.\n"),
        "{message}"
    );
    assert!(!message.contains("--limit"), "{message}");
}

#[test]
fn standard_lookup_leaves_stderr_empty_when_all_matches_fit() {
    let output = Command::new(env!("CARGO_BIN_EXE_cqlmatic"))
        .args(["catalog", "--standard", "cps", "#Cps.version"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let records: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(records[0]["path"], "#Cps.version");
}
