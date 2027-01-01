#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Cloud, EnvironmentId, MAX_REQUEST_BYTES},
    environment::{Pack, PackData},
    sha256_hex, storage,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".local")
            .join(format!(
                "assess-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, content).unwrap();
        path
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn binary() -> cli_support::IsolatedCommand {
    cli_support::isolated_command()
}
fn run(mut command: cli_support::IsolatedCommand, input: &[u8]) -> Output {
    cli_support::run_with_input(&mut command, input)
}
fn result(out: &Output, code: i32) -> Value {
    assert_eq!(
        out.status.code(),
        Some(code),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    serde_json::from_slice(&out.stdout).unwrap()
}
fn finding(row: &Value, code: &str, severity: &str) {
    assert!(
        row["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code && f["severity"] == severity),
        "missing {code} ({severity}): {row}"
    );
}
fn diagnostic(row: &Value, code: &str, severity: &str) {
    assert!(
        row["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == code && d["severity"] == severity),
        "missing {code} ({severity}): {row}"
    );
}
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("mcp")
        .join(name)
}
fn mixed_pack(dir: &TestDir) -> PathBuf {
    let pack = Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "search-all".into(),
        },
        "2026-01-01T00:00:00Z".into(),
        PackData {
            sources: vec![json!({
                "id": "env:repo:fw_repo",
                "kind": "repo",
                "name": "fw_repo",
                "inventory_status": "observed-only",
                "selectors": {"repo": "fw_repo"},
                "relationship": {"datasets": ["traffic", "event"]},
                "provenance_ids": ["prov:synthetic"]
            })],
            provenance: vec![json!({
                "id": "prov:synthetic",
                "source_type": "ngsiem-api",
                "canonical_source": "synthetic record-kind test",
                "retrieved_at": "2000-01-01T00:00:00Z",
                "redaction_status": "none",
                "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap();
    let path = dir.0.join("pack.json");
    storage::Writer::acquire(&path)
        .unwrap()
        .commit(&pack)
        .unwrap();
    path
}

#[test]
fn synthetic_count_file_and_request_return_no_findings() {
    let dir = TestDir::new();
    let query = dir.file("query.cql", "count(as=events)");
    let mut command = binary();
    command
        .args(["assess", "--query-file"])
        .arg(&query)
        .arg("--result")
        .arg(fixture("count.json"))
        .arg("--json");
    let row = result(&run(command, b""), 0);
    assert_eq!(row["outcome"], "no-findings");
    assert_eq!(row["rows"], 1);
    assert_eq!(row["query_sha256"], sha256_hex(b"count(as=events)"));
    finding(&row, "RESULT_COMPLETENESS_UNATTESTED", "info");

    let request = dir.file(
        "request.json",
        json!({"schema_version":1,"id":"saved-count","query":"count()","result":{"result":[{"_count":"24"}]}})
            .to_string(),
    );
    let mut command = binary();
    command
        .args(["assess", "--request"])
        .arg(request)
        .arg("--json");
    let row = result(&run(command, b""), 0);
    assert_eq!(row["id"], "saved-count");
    assert_eq!(row["outcome"], "no-findings");
    assert_eq!(row["rows"], 1);
    finding(&row, "RESULT_COMPLETENESS_UNATTESTED", "info");
}

fn duplicate_key_requests() -> Vec<String> {
    [
        r#"{"result":[{"_count":"24"}],"partial":true,"partial":false}"#,
        r#"{"result":[{"_count":"24"}],"partial":false,"partial":false}"#,
        r#"{"result":[{"_count":"24"}],"partial":true,"\u0070artial":false}"#,
        r#"{"result":[{"_count":"24"}],"metadata":{"partial":true,"partial":false}}"#,
        r#"{"result":[{"_count":"24"}],"metaData":{"nested":[{"partial":true,"partial":false}]}}"#,
        r#"{"result":[{"_count":"0","_count":"24"}]}"#,
        r#"{"result":[{"_count":"24","nested":{"key":1,"key":2}}]}"#,
        r#"{"result":[{"_count":"24","nested":[{"key":1,"key":2}]}]}"#,
        r#"{"result":[],"result":[{"_count":"24"}]}"#,
    ]
    .iter()
    .map(|payload| {
        format!(
            r#"{{"schema_version":1,"id":"untrusted","query":"count()","result":{payload},"context":{{}}}}"#
        )
    })
    .collect()
}

#[test]
fn request_file_and_stdin_reject_duplicate_keys_before_result_assessment() {
    let dir = TestDir::new();
    for request in duplicate_key_requests() {
        let path = dir.file("duplicate.request.json", &request);
        for source in [path.as_path(), Path::new("-")] {
            let mut command = binary();
            command
                .args(["assess", "--request"])
                .arg(source)
                .arg("--json");
            let input = if source == Path::new("-") {
                request.as_bytes()
            } else {
                b""
            };
            let out = run(command, input);
            assert_eq!(out.status.code(), Some(2), "{request}");
            assert!(out.stdout.is_empty(), "{request}");
            let diagnostic: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(diagnostic["code"], "REQUEST_JSON", "{request}");
        }
    }
}

#[test]
fn jsonl_rejects_duplicate_keys_and_recovers_for_each_following_request() {
    let valid = r#"{"schema_version":1,"id":"after","query":"count()","result":{"result":[{"_count":24}]}}"#;
    let requests = duplicate_key_requests();
    let input = requests
        .iter()
        .map(|request| format!("{request}\n{valid}\n"))
        .collect::<String>();
    let mut command = binary();
    command.args(["assess", "--jsonl"]);
    let out = run(command, input.as_bytes());
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stderr.is_empty());
    let rows = out
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), requests.len() * 2);
    for (index, pair) in rows.as_chunks::<2>().0.iter().enumerate() {
        assert_eq!(pair[0]["outcome"], "error", "{}", requests[index]);
        assert!(pair[0]["id"].is_null());
        finding(&pair[0], "REQUEST_JSON", "error");
        assert_eq!(
            pair[0]["findings"][0]["pointer"],
            format!("/line/{}", index * 2 + 1)
        );
        assert_eq!(pair[1]["outcome"], "no-findings");
        assert_eq!(pair[1]["id"], "after");
    }
}

#[test]
fn request_framing_rejects_repeated_documents_in_files_stdin_and_jsonl() {
    let dir = TestDir::new();
    let request = r#"{"schema_version":1,"query":"count()","result":{"result":[{"_count":24}]}}"#;
    let repeated = format!("{request} {request}");
    let path = dir.file("repeated.request.json", &repeated);
    for source in [path.as_path(), Path::new("-")] {
        let mut command = binary();
        command
            .args(["assess", "--request"])
            .arg(source)
            .arg("--json");
        let input = if source == Path::new("-") {
            repeated.as_bytes()
        } else {
            b""
        };
        let out = run(command, input);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        let diagnostic: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(diagnostic["code"], "REQUEST_JSON");
    }
    let mut command = binary();
    command.args(["assess", "--jsonl"]);
    let out = run(command, format!("{repeated}\n{request}\n").as_bytes());
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stderr.is_empty());
    let rows = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 2);
    finding(&rows[0], "REQUEST_JSON", "error");
    assert_eq!(rows[1]["outcome"], "no-findings");
}

#[test]
fn request_allows_reused_keys_in_separate_objects_and_key_text_in_strings() {
    let request = r#"{"schema_version":1,"query":"*","result":{"result":[{"_count":24,"nested":[{"key":1},{"key":2}],"text":"\"key\":1,\"key\":2"}]}}"#;
    for args in [
        vec!["assess", "--request", "-", "--json"],
        vec!["assess", "--jsonl"],
    ] {
        let mut command = binary();
        command.args(args);
        let row = result(&run(command, request.as_bytes()), 0);
        assert_eq!(row["outcome"], "no-findings");
        assert_eq!(row["rows"], 1);
    }
}

#[test]
fn empty_and_non_json_saved_results_have_structured_outcomes() {
    let dir = TestDir::new();
    let query = dir.file("query.cql", "count()");
    let empty = dir.file("empty.json", r#"{"result":[]}"#);
    let mut command = binary();
    command
        .args(["assess", "--query-file"])
        .arg(&query)
        .arg("--result")
        .arg(empty)
        .arg("--json");
    let row = result(&run(command, b""), 1);
    assert_eq!(row["outcome"], "inconclusive");
    assert_eq!(row["rows"], 0);
    finding(&row, "RESULT_EMPTY", "warning");

    let mut command = binary();
    command
        .args(["assess", "--query-file"])
        .arg(&query)
        .arg("--result")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .arg("--json");
    let row = result(&run(command, b""), 2);
    assert_eq!(row["outcome"], "error");
    assert_eq!(row["rows"], 0);
    assert_eq!(row["query_sha256"], sha256_hex(b"count()"));
    finding(&row, "RESULT_JSON", "error");
}

#[test]
fn saved_mcp_envelope_reports_differing_copies() {
    let dir = TestDir::new();
    let query = dir.file("query.cql", "count()");
    let id = "synthetic-trace-marker";
    let body = json!({"result":[{"_count":"24"}],"trace_id":id});
    let without_trace = json!({"result":[{"_count":"24"}]});
    let different_rows = json!({"result":[{"_count":"synthetic-row-marker"}],"trace_id":id});
    let invalid = json!({"result":[false]});
    let mismatch = "The text content and structuredContent in the saved MCP result differ. Save the entire MCP tool result again exactly as received and retry.";

    for (text, structured, message) in [
        (&body, &body, None),
        (&body, &different_rows, Some(mismatch)),
        (&body, &without_trace, Some(mismatch)),
        (&without_trace, &body, Some(mismatch)),
        (
            &invalid,
            &invalid,
            Some("The saved MCP result has an unsupported shape or exceeds the size limit."),
        ),
    ] {
        let envelope = json!({
            "content": [{"type": "text", "text": text.to_string()}],
            "structuredContent": structured,
        });
        let saved = dir.file("envelope.json", envelope.to_string());
        let mut command = binary();
        command
            .args(["assess", "--query-file"])
            .arg(&query)
            .arg("--result")
            .arg(saved)
            .arg("--json");
        let row = result(&run(command, b""), i32::from(message.is_some()));
        finding(&row, "RESULT_COMPLETENESS_UNATTESTED", "info");
        if let Some(message) = message {
            assert_eq!(row["outcome"], "inconclusive");
            assert_eq!(row["rows"], 0);
            assert_eq!(
                row["findings"][1],
                json!({"code":"RESULT_SHAPE","severity":"warning","message":message})
            );
        } else {
            assert_eq!(row["outcome"], "no-findings");
            assert_eq!(row["rows"], 1);
            assert_eq!(row["findings"].as_array().unwrap().len(), 1);
        }
        let report = row.to_string();
        assert!(!report.contains(id));
        assert!(!report.contains("synthetic-row-marker"));
    }
}

#[test]
fn host_rendered_repeat_of_one_result_is_assessed_not_rejected() {
    // GitHub Copilot CLI shows an MCP result as text content followed by identical structuredContent.
    let dir = TestDir::new();
    let query = dir.file("query.cql", "count()");
    let one = r#"{"result":[{"_count":"24"}],"trace_id":"t"}"#;
    let repeated = dir.file("repeated.json", format!("{one}\r\n\r\n\r\n{one}\r\n"));
    let mut command = binary();
    command
        .args(["assess", "--query-file"])
        .arg(&query)
        .arg("--result")
        .arg(repeated)
        .arg("--json");
    let row = result(&run(command, b""), 0);
    assert_eq!(row["outcome"], "no-findings");
    assert_eq!(row["rows"], 1);

    let differing = dir.file(
        "differing.json",
        format!("{one}\n\n{}", one.replace("24", "25")),
    );
    let mut command = binary();
    command
        .args(["assess", "--query-file"])
        .arg(&query)
        .arg("--result")
        .arg(differing)
        .arg("--json");
    let row = result(&run(command, b""), 2);
    assert_eq!(row["outcome"], "error");
}

#[test]
fn jsonl_orders_rows_echoes_ids_and_returns_highest_exit() {
    let input = [
        json!({"schema_version":1,"id":"ok","query":"count()","result":{"result":[{"_count":3}]}}),
        json!({"schema_version":1,"id":"empty","query":"count()","result":{"result":[]}}),
        json!({"schema_version":2,"id":"malformed","query":"count()","result":{"result":[{"_count":3}]}}),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");
    let mut command = binary();
    command.args(["assess", "--jsonl"]);
    let out = run(command, input.as_bytes());
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stderr.is_empty());
    let rows = out
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["id"], "ok");
    assert_eq!(rows[0]["outcome"], "no-findings");
    finding(&rows[0], "RESULT_COMPLETENESS_UNATTESTED", "info");
    assert_eq!(rows[1]["id"], "empty");
    assert_eq!(rows[1]["outcome"], "inconclusive");
    finding(&rows[1], "RESULT_EMPTY", "warning");
    assert_eq!(rows[2]["id"], "malformed");
    assert_eq!(rows[2]["outcome"], "error");
    finding(&rows[2], "REQUEST_VERSION", "error");
}

#[test]
fn jsonl_recovers_after_malformed_and_oversized_records() {
    let valid = json!({"schema_version":1,"id":"after","query":"count()","result":{"result":[{"_count":1}]}});
    let mut input = b"{broken\n".to_vec();
    input.extend(vec![b'x'; MAX_REQUEST_BYTES + 1]);
    input.extend(format!("\n{valid}\n").as_bytes());
    let mut command = binary();
    command.args(["assess", "--jsonl"]);
    let out = run(command, &input);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stderr.is_empty());
    let rows = out
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    assert!(rows[0]["id"].is_null());
    assert_eq!(rows[0]["outcome"], "error");
    finding(&rows[0], "REQUEST_JSON", "error");
    assert_eq!(rows[0]["findings"][0]["pointer"], "/line/1");
    assert_eq!(rows[1]["outcome"], "error");
    finding(&rows[1], "CLI_INPUT", "error");
    assert_eq!(rows[1]["findings"][0]["pointer"], "/line/2");
    assert_eq!(rows[2]["id"], "after");
    assert_eq!(rows[2]["outcome"], "no-findings");
}

#[test]
fn assess_schema_matches_bundled_contract() {
    let mut command = binary();
    command.args(["--schema", "assess"]);
    let row = result(&run(command, b""), 0);
    let bundled: Value = serde_json::from_slice(
        &fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("schemas")
                .join("assess.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(row, bundled);
    assert_eq!(row["title"], "AssessContract");
}

#[test]
fn normal_mixed_record_kind_generate_reports_information_with_either_acceptance_setting() {
    let dir = TestDir::new();
    let pack = mixed_pack(&dir);
    let mut command = binary();
    command
        .args(["generate", "--intent", "top 10 dst", "--repo", "fw_repo"])
        .arg("--pack")
        .arg(&pack)
        .arg("--json");
    let normal = result(&run(command, b""), 0);
    assert_eq!(normal["outcome"], "ready");
    assert!(normal["query"].as_str().is_some());
    diagnostic(&normal, "CQL_RECORD_KIND_NOTICE", "info");

    let mut command = binary();
    command
        .args(["generate", "--intent", "top 10 dst", "--repo", "fw_repo"])
        .arg("--pack")
        .arg(&pack)
        .args(["--accept-mixed-record-kinds", "--json"]);
    let accepted = result(&run(command, b""), 0);
    assert_eq!(accepted["outcome"], "ready");
    assert!(accepted["query"].as_str().is_some());
    diagnostic(&accepted, "CQL_RECORD_KIND_NOTICE", "info");

    let mut command = binary();
    command
        .args(["generate", "--intent", "count events", "--repo", "fw_repo"])
        .arg("--pack")
        .arg(pack)
        .args(["--fail-on-warning", "--json"]);
    let informational = result(&run(command, b""), 0);
    assert_eq!(informational["outcome"], "ready");
    diagnostic(&informational, "CQL_RECORD_KIND_NOTICE", "info");
}

#[test]
fn mixed_record_kind_flag_applies_to_check_and_request_modes() {
    let dir = TestDir::new();
    let pack = mixed_pack(&dir);
    let query = dir.file("query.cql", "#repo=fw_repo | count()");
    for strict in [false, true] {
        let request = dir.file(
            "request.json",
            json!({"schema_version":1,"id":"check-request","query":"#repo=fw_repo | count()",
                "context":{"require_observed":strict}})
            .to_string(),
        );
        for (flag, mode) in [("--file", &query), ("--request", &request)] {
            for accept in [false, true] {
                let mut command = binary();
                command
                    .args(["check", flag])
                    .arg(mode)
                    .arg("--pack")
                    .arg(&pack)
                    .arg("--json");
                if strict && flag == "--file" {
                    command.arg("--require-observed");
                }
                if accept {
                    command.arg("--accept-mixed-record-kinds");
                }
                if !strict {
                    command.arg("--fail-on-warning");
                }
                let row = result(&run(command, b""), i32::from(strict && !accept));
                assert_eq!(
                    row["outcome"],
                    if strict && !accept {
                        "needs-context"
                    } else {
                        "ready"
                    }
                );
                assert_eq!(row["grounding"]["policy"]["require_observed"], strict);
                diagnostic(
                    &row,
                    if strict {
                        "CQL_RECORD_KIND_AMBIGUOUS"
                    } else {
                        "CQL_RECORD_KIND_NOTICE"
                    },
                    if !strict {
                        "info"
                    } else if accept {
                        "warning"
                    } else {
                        "error"
                    },
                );
            }
        }
    }
}

#[test]
fn human_assessment_reports_findings_and_summary_without_row_values() {
    let dir = TestDir::new();
    let query = dir.file("query.cql", "select([user])");
    let saved = dir.file(
        "result.json",
        r#"{"result":[{"user":"private-row-token"}]}"#,
    );
    let mut command = binary();
    command
        .args(["assess", "--query-file"])
        .arg(query)
        .arg("--result")
        .arg(saved);
    let out = run(command, b"");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("private-row-token"));
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        [
            "RESULT_COMPLETENESS_UNATTESTED (info): The MCP result carries no completeness attestation; these checks cannot certify the answer.",
            "no-findings: 1 row(s), 1 finding(s)"
        ]
    );
}

#[test]
fn assess_rejects_conflicting_or_incomplete_input_modes() {
    for args in [
        vec!["assess", "--query-file", "query.cql", "--json"],
        vec!["assess", "--jsonl", "--request", "request.json"],
        vec!["assess", "--fail-on-warning"],
    ] {
        let mut command = binary();
        command.args(&args);
        let out = run(command, b"");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        if args.contains(&"--fail-on-warning") {
            assert!(String::from_utf8_lossy(&out.stderr).contains("unexpected argument"));
        } else {
            let diagnostic: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(diagnostic["code"], "CLI_INPUT");
        }
    }
}

#[test]
fn synthetic_mcp_replay_generates_observed_query_and_assesses_saved_answer() {
    let dir = TestDir::new();
    let state = dir.0.join("state.json");
    let pack = dir.0.join("pack.json");
    let receipt = dir.0.join("receipt.json");
    let mut command = binary();
    command
        .args(["env", "discover", "--mcp", "--request"])
        .arg(fixture("discover.request.json"))
        .arg("--state")
        .arg(&state)
        .arg("--pack")
        .arg(&pack)
        .arg("--receipt")
        .arg(&receipt);
    let mut step = result(&run(command, b""), 3);
    let mut activated = false;
    for _ in 0..6 {
        assert_eq!(step["status"], "needs-probes");
        let probes = step["probes"].as_array().unwrap().clone();
        assert!(!probes.is_empty());
        for probe in probes {
            // Same probe-to-answer mapping as tests/mcp_discovery.rs fixture().
            let field = probe["field"].as_str();
            let file = match probe["kind"].as_str().unwrap() {
                "census" => "census.json",
                "volume" => "count.json",
                "volume-dataset" => "volume-dataset.json",
                "tag-batch" => "tags.json",
                "fieldset" => "fieldset.json",
                "population" => "population.json",
                "value-facet" => "value.json",
                "value-sample" => "value-sample.json",
                "record-kind-facet" if field == Some("#type") => "kind.json",
                "record-kind-facet" if field == Some("#event_simpleName") => "simple-name.json",
                other => panic!("unexpected probe kind: {other} {field:?}"),
            };
            let mut dispatch = binary();
            dispatch
                .args(["env", "discover", "--mcp", "--state"])
                .arg(&state)
                .arg("--dispatch")
                .arg(probe["probe_id"].as_str().unwrap());
            assert_eq!(result(&run(dispatch, b""), 3)["status"], "needs-probes");
            let mut command = binary();
            command
                .args(["env", "discover", "--mcp", "--state"])
                .arg(&state)
                .arg("--answer")
                .arg(format!(
                    "{}={}",
                    probe["probe_id"].as_str().unwrap(),
                    fixture(file).display()
                ));
            let out = run(command, b"");
            if out.status.code() == Some(0) {
                step = result(&out, 0);
                activated = true;
                break;
            }
            step = result(&out, 3);
        }
        if activated {
            break;
        }
    }
    assert!(activated, "{step}");
    assert_eq!(step["status"], "complete");
    assert!(pack.exists());
    assert!(receipt.exists());

    // The synthetic source holds two #type record kinds: unconstrained generation needs context ...
    let intent =
        "show events from synthetic_repo where user equals \"synthetic-user\" select user limit 20";
    let mut command = binary();
    command
        .args(["generate", "--intent", intent])
        .arg("--pack")
        .arg(&pack)
        .args(["--require-observed", "--json"]);
    let ambiguous = result(&run(command, b""), 1);
    assert_eq!(ambiguous["outcome"], "needs-context", "{ambiguous}");
    diagnostic(&ambiguous, "CQL_RECORD_KIND_AMBIGUOUS", "error");

    // ... and explicit acceptance of mixed kinds is ready with the warning kept.
    let mut command = binary();
    command
        .args(["generate", "--intent", intent])
        .arg("--pack")
        .arg(&pack)
        .args([
            "--require-observed",
            "--accept-mixed-record-kinds",
            "--json",
        ]);
    let generated_out = run(command, b"");
    assert_eq!(
        generated_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&generated_out.stdout)
    );
    let generated = result(&generated_out, 0);
    assert_eq!(generated["outcome"], "ready", "{generated}");
    diagnostic(&generated, "CQL_RECORD_KIND_AMBIGUOUS", "warning");
    let query = dir.file("generated.cql", generated["query"].as_str().unwrap());
    let saved = dir.file("events.json", r#"{"result":[{"user":"synthetic-user"}]}"#);
    let mut command = binary();
    command
        .args(["assess", "--query-file"])
        .arg(query)
        .arg("--result")
        .arg(saved)
        .arg("--pack")
        .arg(pack)
        .arg("--json");
    let assessed_out = run(command, b"");
    assert_eq!(
        assessed_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&assessed_out.stdout)
    );
    let assessed = result(&assessed_out, 0);
    assert_eq!(assessed["outcome"], "no-findings", "{assessed}");
    assert_eq!(assessed["rows"], 1);
    finding(&assessed, "RESULT_COMPLETENESS_UNATTESTED", "info");
    finding(&assessed, "RESULT_KEY_COVERAGE", "info");
}

#[test]
fn full_env_inspect_filters_synthetic_pack_and_preserves_metadata() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("legacy-core-v1-pack.json");
    let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for (source, field, expected) in [
        ("example", "user", true),
        ("other-repo", "user", false),
        ("example", "missing", false),
    ] {
        let mut command = binary();
        command
            .args(["env", "inspect"])
            .arg(&path)
            .args(["--full", "--source", source, "--field", field]);
        let inspected = result(&run(command, b""), 0);
        for key in [
            "format_version",
            "environment",
            "producer_version",
            "profile_id",
            "knowledge_revision",
            "created_at",
        ] {
            assert_eq!(inspected[key], original[key], "{source}: {field}: {key}");
        }
        assert!(inspected.get("content_digest").is_none());
        assert_eq!(inspected["source_pack_digest"], original["content_digest"]);
        assert_eq!(inspected["filtered"], true);
        assert_eq!(inspected["filter"], json!({"source":source,"field":field}));
        assert_eq!(
            inspected["matched_sources"],
            usize::from(source == "example")
        );
        assert_eq!(inspected["matched_fields"], usize::from(expected));
        for key in ["sources", "fields", "provenance"] {
            assert_eq!(
                inspected["data"][key].as_array().unwrap().len(),
                usize::from(expected),
                "{source}: {field}: {key}"
            );
        }
        assert_eq!(inspected["data"]["values"], json!([]));
        assert_eq!(inspected["data"]["annotations"], json!([]));
        if expected {
            assert_eq!(inspected["data"]["fields"][0]["path"], "user");
            assert_eq!(
                inspected["data"]["sources"][0]["selectors"]["repo"],
                "example"
            );
            assert_eq!(inspected["data"]["provenance"][0]["id"], "prov:historical");
        }
    }

    let mut command = binary();
    command
        .args(["env", "inspect"])
        .arg(&path)
        .args(["--full", "--source", "absent"]);
    let missing = result(&run(command, b""), 0);
    for key in ["sources", "fields", "values", "provenance", "annotations"] {
        assert_eq!(missing["data"][key], json!([]), "{key}");
    }
}

#[test]
fn env_inspect_summary_is_opt_in_and_default_json_stays_detailed() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-core-v1-pack.json");
    let mut command = binary();
    command.args(["env", "inspect"]).arg(&path);
    let default = result(&run(command, b""), 0);
    assert!(default.get("summary").is_none());
    assert!(default["sources"].is_array());
    assert!(default["annotations"].is_array());

    let mut command = binary();
    command.args(["env", "inspect"]).arg(&path).arg("--summary");
    let summary = result(&run(command, b""), 0);
    assert_eq!(summary["summary"], true);
    assert_eq!(summary["pack_id"], default["pack_id"]);
    assert_eq!(
        summary["counts"]["sources"],
        default["sources"].as_array().unwrap().len()
    );
    assert!(summary.get("annotations").is_none());
    assert!(summary["sources"][0].get("field_count").is_some());
}

#[test]
fn assess_cli_reports_small_group_and_sort_max_results_as_informational() {
    let dir = TestDir::new();
    let query = dir.file(
        "query.cql",
        "#repo=example #type=example-parser | groupBy([user.name], limit=max) | sort(_count, limit=max)",
    );
    let rows = ["a", "b", "c", "d", "e"].map(|name| json!({"user.name": name, "_count": "1"}));
    let saved = dir.file("result.json", json!({"result": rows}).to_string());
    let mut command = binary();
    command
        .args(["assess", "--query-file"])
        .arg(query)
        .arg("--result")
        .arg(saved)
        .arg("--json");
    let row = result(&run(command, b""), 0);
    assert_eq!(row["outcome"], "no-findings");
    assert_eq!(row["rows"], 5);
    assert_eq!(row["caps"], json!([]));
    finding(&row, "RESULT_COMPLETENESS_UNATTESTED", "info");
    for (stage, bound) in [("groupBy(limit=max)", "20,000"), ("sort(limit=max)", "200")] {
        assert!(
            row["findings"].as_array().unwrap().iter().any(|finding| {
                finding["code"] == "RESULT_UPSTREAM_CAP_UNVERIFIED"
                    && finding["severity"] == "info"
                    && finding["message"].as_str().is_some_and(|message| {
                        message.contains(stage)
                            && message.contains("5 rows")
                            && message.contains(bound)
                    })
            }),
            "{row}"
        );
    }
}

#[test]
fn assess_cli_preserves_unknown_state_row_limit_max_in_final_upstream_and_nested_queries() {
    for (stage, call) in [
        ("sort", "sort(user, limit=max)"),
        ("head", "head(limit=max)"),
        ("tail", "tail(limit=max)"),
        ("table", "table([user], limit=max)"),
    ] {
        for query in [
            format!("{call} | count()"),
            format!("defineTable(name=t, query={{ {call} }}, include=[user]) | readFile(t)"),
        ] {
            let mut command = binary();
            command.args(["assess", "--request", "-", "--json"]);
            let request = json!({
                "schema_version": 1,
                "query": query,
                "result": {"result": [{"user": "sample", "_count": 1}]}
            });
            let row = result(&run(command, request.to_string().as_bytes()), 1);
            assert_eq!(row["outcome"], "inconclusive", "{query}: {row}");
            assert!(
                row["caps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|cap| cap["stage"] != stage),
                "{query}: {row}"
            );
            finding(&row, "RESULT_UPSTREAM_CAP_UNVERIFIED", "warning");
            finding(&row, "RESULT_COMPLETENESS_UNATTESTED", "info");
            assert!(
                row["findings"].as_array().unwrap().iter().any(|finding| {
                    finding["code"] == "RESULT_UPSTREAM_CAP_UNVERIFIED"
                        && finding["message"]
                            .as_str()
                            .unwrap()
                            .contains(&format!("{stage}(limit=max)"))
                        && finding["message"]
                            .as_str()
                            .unwrap()
                            .contains("StateRowLimit")
                        && finding["message"]
                            .as_str()
                            .unwrap()
                            .contains("effective numeric cap is unknown")
                }),
                "{query}: {row}"
            );
        }
    }
}

#[test]
fn assess_cli_distinguishes_missing_outputs_dynamic_outputs_and_unknown_coverage() {
    for (query, payload, outcome, code, finding_code, severity) in [
        (
            "lower(@rawstring, as=normalized)",
            json!({"result":[{"@rawstring":"synthetic"}]}),
            "advisory",
            1,
            "RESULT_NULL_FIELDS",
            "warning",
        ),
        (
            "parseJson()",
            json!({"result":[{"a":1},{"b":2}]}),
            "no-findings",
            0,
            "RESULT_OUTPUT_COVERAGE",
            "info",
        ),
        (
            "futureResult()",
            json!({"result":[{"value":1}]}),
            "inconclusive",
            1,
            "RESULT_QUERY_COVERAGE",
            "warning",
        ),
        (
            r#"remoteTable(connection="synthetic", name="t", query="select user from events") | readFile(t)"#,
            json!({"result":[{"user":"a"}]}),
            "inconclusive",
            1,
            "RESULT_UPSTREAM_CAP_UNVERIFIED",
            "warning",
        ),
    ] {
        let mut command = binary();
        command.args(["assess", "--request", "-", "--json"]);
        let request = json!({"schema_version":1,"query":query,"result":payload});
        let row = result(&run(command, request.to_string().as_bytes()), code);
        assert_eq!(row["outcome"], outcome, "{query}: {row}");
        finding(&row, finding_code, severity);
        finding(&row, "RESULT_COMPLETENESS_UNATTESTED", "info");
    }
}

#[test]
fn isolated_child_commands_ignore_seeded_parent_profiles_and_preserve_sentinels() {
    let dir = TestDir::new();
    let empty_profile = cli_support::IsolatedProfile::new("empty");
    let seeded_profile = cli_support::IsolatedProfile::new("seeded");
    let isolated_profile = cli_support::IsolatedProfile::new("isolated");
    let pack = mixed_pack(&dir);
    let count_query = dir.file("count.cql", "count(as=events)");
    let repo_query = dir.file("repo.cql", "#repo=fw_repo | count()");
    let confirm = dir.file(
        "confirm.json",
        json!({
            "schema_version": 1,
            "action": {
                "kind": "confirm-target",
                "environment": {"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"},
                "scope": "selected-sources",
                "context": "Synthetic seeded default inventory",
                "expected_sources": [{"repo": "seeded_repo"}]
            }
        })
        .to_string(),
    );

    // Seed a real synthetic default inventory in all platform default locations plus sentinel files.
    let seed_out = cli_support::command_in(seeded_profile.path())
        .args(["env", "inventory", "--json", "--request"])
        .arg(&confirm)
        .output()
        .unwrap();
    assert!(seed_out.status.success(), "{seed_out:?}");
    let primary_inv = seeded_profile.path().join("cqlmatic/inventory/state.json");
    assert!(primary_inv.is_file(), "seeded default inventory missing");
    let inv_bytes = fs::read(&primary_inv).unwrap();
    for rel in [
        "Library/Application Support/cqlmatic/inventory/state.json",
        ".local/share/cqlmatic/inventory/state.json",
    ] {
        let dest = seeded_profile.path().join(rel);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(&dest, &inv_bytes).unwrap();
    }
    let sentinels: Vec<(PathBuf, Vec<u8>)> = [
        ("cqlmatic/setup/state.json", b"sentinel-setup".as_slice()),
        (
            ".local/state/cqlmatic/setup/state.json",
            b"sentinel-xdg-state",
        ),
        (".claude/settings.json", br#"{"sentinel":"claude"}"#),
        (".codex/hooks.json", br#"{"sentinel":"codex"}"#),
        (
            ".copilot/hooks/cqlmatic-capture.json",
            br#"{"sentinel":"copilot"}"#,
        ),
        ("Code/User/mcp.json", br#"{"sentinel":"vscode"}"#),
    ]
    .into_iter()
    .map(|(rel, bytes)| {
        let path = seeded_profile.path().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        (path, bytes.to_vec())
    })
    .collect();
    let inv_snapshots: Vec<(PathBuf, Vec<u8>)> = [
        "cqlmatic/inventory/state.json",
        "Library/Application Support/cqlmatic/inventory/state.json",
        ".local/share/cqlmatic/inventory/state.json",
    ]
    .into_iter()
    .map(|rel| {
        let path = seeded_profile.path().join(rel);
        let bytes = fs::read(&path).unwrap();
        (path, bytes)
    })
    .collect();

    // Positive control: an intentional default-profile command still detects the seeded fixture,
    // even when an explicit pack is supplied.
    let seeded_assess = cli_support::command_in(seeded_profile.path())
        .args(["assess", "--query-file"])
        .arg(&count_query)
        .arg("--result")
        .arg(fixture("count.json"))
        .arg("--pack")
        .arg(&pack)
        .arg("--json")
        .output()
        .unwrap();
    let seeded_assess_json = result(&seeded_assess, 0);
    finding(&seeded_assess_json, "CQL_QUICK_TARGET", "info");

    let run_case = |args: &[String], isolated_from_seeded: bool| -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
        if isolated_from_seeded {
            for key in cli_support::PROFILE_DIR_VARS {
                command.env(key, seeded_profile.path());
            }
            for key in cli_support::REMOVED_OVERRIDE_VARS {
                command.env(key, seeded_profile.path());
            }
            cli_support::isolate(&mut command, isolated_profile.path());
        } else {
            cli_support::isolate(&mut command, empty_profile.path());
        }
        command.args(args).output().unwrap()
    };

    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "assess-packless",
            vec![
                "assess".into(),
                "--query-file".into(),
                count_query.display().to_string(),
                "--result".into(),
                fixture("count.json").display().to_string(),
                "--json".into(),
            ],
        ),
        (
            "assess-with-pack",
            vec![
                "assess".into(),
                "--query-file".into(),
                count_query.display().to_string(),
                "--result".into(),
                fixture("count.json").display().to_string(),
                "--pack".into(),
                pack.display().to_string(),
                "--json".into(),
            ],
        ),
        (
            "check-packless-fail-on-warning",
            vec![
                "check".into(),
                "#repo=other_repo | count()".into(),
                "--json".into(),
                "--fail-on-warning".into(),
            ],
        ),
        (
            "check-with-pack-fail-on-warning",
            vec![
                "check".into(),
                "--file".into(),
                repo_query.display().to_string(),
                "--pack".into(),
                pack.display().to_string(),
                "--json".into(),
                "--fail-on-warning".into(),
            ],
        ),
        (
            "generate-packless-fail-on-warning",
            vec![
                "generate".into(),
                "--intent".into(),
                "count events".into(),
                "--json".into(),
                "--fail-on-warning".into(),
            ],
        ),
        (
            "generate-with-pack-fail-on-warning",
            vec![
                "generate".into(),
                "--intent".into(),
                "count events".into(),
                "--repo".into(),
                "fw_repo".into(),
                "--pack".into(),
                pack.display().to_string(),
                "--json".into(),
                "--fail-on-warning".into(),
            ],
        ),
    ];

    for (label, args) in &cases {
        let empty_out = run_case(args, false);
        let isolated_out = run_case(args, true);
        assert_eq!(
            isolated_out.status.code(),
            empty_out.status.code(),
            "{label}: exit code differed"
        );
        assert_eq!(
            isolated_out.stdout, empty_out.stdout,
            "{label}: stdout differed"
        );
        assert_eq!(
            isolated_out.stderr, empty_out.stderr,
            "{label}: stderr differed"
        );
        let stdout = String::from_utf8_lossy(&isolated_out.stdout);
        assert!(
            !stdout.contains("CQL_QUICK_TARGET"),
            "{label}: ambient inventory leaked: {stdout}"
        );
        assert!(
            !stdout.contains("CQL_QUICK_INVENTORY_IGNORED"),
            "{label}: ambient inventory warning leaked: {stdout}"
        );
    }

    // Also verify a corrupt seeded default inventory triggers warning when intentionally targeted
    // with --pack --fail-on-warning, yet remains invisible to isolated commands.
    let corrupt_profile = cli_support::IsolatedProfile::new("corrupt-seeded");
    for rel in [
        "cqlmatic/inventory/state.json",
        "Library/Application Support/cqlmatic/inventory/state.json",
        ".local/share/cqlmatic/inventory/state.json",
    ] {
        let path = corrupt_profile.path().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{corrupt").unwrap();
    }
    let intentional_corrupt = cli_support::command_in(corrupt_profile.path())
        .args(["check", "--file"])
        .arg(&repo_query)
        .arg("--pack")
        .arg(&pack)
        .args(["--json", "--fail-on-warning"])
        .output()
        .unwrap();
    let corrupt_json = result(&intentional_corrupt, 1);
    diagnostic(&corrupt_json, "CQL_QUICK_INVENTORY_IGNORED", "warning");

    let mut isolated_from_corrupt = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
    for key in cli_support::PROFILE_DIR_VARS {
        isolated_from_corrupt.env(key, corrupt_profile.path());
    }
    for key in cli_support::REMOVED_OVERRIDE_VARS {
        isolated_from_corrupt.env(key, corrupt_profile.path());
    }
    cli_support::isolate(&mut isolated_from_corrupt, isolated_profile.path());
    let clean_out = isolated_from_corrupt
        .args(["check", "--file"])
        .arg(&repo_query)
        .arg("--pack")
        .arg(&pack)
        .args(["--json", "--fail-on-warning"])
        .output()
        .unwrap();
    let clean_json = result(&clean_out, 0);
    assert_eq!(clean_json["outcome"], "ready");
    assert!(
        !String::from_utf8_lossy(&clean_out.stdout).contains("CQL_QUICK_INVENTORY_IGNORED"),
        "{clean_json}"
    );

    // Every sentinel file and seeded default inventory remained byte-for-byte untouched.
    for (path, before) in sentinels.iter().chain(inv_snapshots.iter()) {
        assert_eq!(
            fs::read(path).unwrap(),
            *before,
            "seeded file modified: {}",
            path.display()
        );
    }
}
