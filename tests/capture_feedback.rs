#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Cloud, EnvironmentId},
    environment::{Pack, PackData},
    inventory::{InventoryState, MAX_STATE_BYTES, PackReference},
    storage::Writer,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const SERVER: &str = "synthetic-server";

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-capture-feedback-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }

    fn state(&self) -> PathBuf {
        self.0.join("workflow/state.json")
    }

    fn feedback_dir(&self) -> PathBuf {
        self.0.join("workflow/state.json.capture-feedback")
    }

    fn captures_dir(&self) -> PathBuf {
        self.0.join("workflow/state.json.captures")
    }

    fn act(&self, action: Value) {
        let request = self.0.join("request.json");
        fs::write(
            &request,
            json!({"schema_version": 1, "action": action}).to_string(),
        )
        .unwrap();
        let output = cli_support::command_in(&self.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.state())
            .arg("--request")
            .arg(&request)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn confirm(&self) {
        self.act(json!({
            "kind": "confirm-target",
            "environment": env_json(),
            "scope": "selected-sources",
            "context": "Synthetic capture feedback target",
            "expected_sources": [{"type": "synthetic"}]
        }));
    }

    /// Confirms target and attaches a valid active pack where `#type=synthetic`
    /// has only `known` observed (so `A` and `B` trigger `CQL_UNMAPPED_FIELD`).
    fn confirm_with_pack(&self) {
        self.confirm_with_tag_forms(&[]);
    }

    fn confirm_with_tag_forms(&self, tags: &[&str]) {
        self.confirm();
        let pack_path = self.0.join("workflow/pack.json");
        let source_id = cqlmatic::discovery::source_id(&cqlmatic::contracts::Scope {
            repo: None,
            type_: Some("synthetic".into()),
            event: None,
        });
        let pack = Pack::new(
            EnvironmentId {
                cloud: Cloud::Us1,
                tenant: "0".repeat(32),
                view: "third-party".into(),
            },
            "2026-01-01T00:00:00Z".into(),
            PackData {
                sources: vec![json!({
                    "id": source_id,
                    "kind": "source",
                    "name": "synthetic",
                    "selectors": {"type": "synthetic"},
                    "inventory_status": "observed-only",
                    "evidence": {"observed": true},
                    "provenance_ids": ["prov:synthetic:fieldset"]
                })],
                fields: std::iter::once(json!({
                    "id": "env:field:synthetic:known",
                    "source_id": source_id,
                    "path": "known",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "provenance_ids": ["prov:synthetic:fieldset"]
                }))
                .chain(tags.iter().map(|name| {
                    json!({
                        "id": format!("env:field:synthetic:#{name}"),
                        "source_id": source_id,
                        "path": name,
                        "data_type": "string",
                        "is_tag": true,
                        "evidence_kind": "observed",
                        "coverage": {"observed": true},
                        "provenance_ids": ["prov:synthetic:fieldset"]
                    })
                }))
                .collect(),
                provenance: vec![json!({
                    "id": "prov:synthetic:fieldset",
                    "source_type": "ngsiem-api",
                    "canonical_source": "Synthetic source measurement",
                    "retrieved_at": "2026-01-01T00:00:00Z",
                    "redaction_status": "none",
                    "coverage_status": "complete"
                })],
                ..PackData::default()
            },
        )
        .unwrap();
        Writer::acquire(&pack_path).unwrap().commit(&pack).unwrap();
        let mut state: InventoryState =
            serde_json::from_slice(&fs::read(self.state()).unwrap()).unwrap();
        let reference = PackReference {
            path: pack_path.to_string_lossy().into_owned(),
            content_digest: pack.content_digest,
            input_content_digest: None,
            imported_at: "2026-01-01T00:00:00Z".into(),
            discovery_run: None,
            pruned_at: None,
            cleanup_pending: false,
        };
        state.packs.push(reference.clone());
        state.active_pack = Some(reference);
        Writer::acquire(&self.state())
            .unwrap()
            .commit_bytes(&serde_json::to_vec_pretty(&state).unwrap(), MAX_STATE_BYTES)
            .unwrap();
    }

    fn capture_raw(&self, payload: &str) -> Output {
        let mut child = cli_support::command_in(&self.0)
            .args([
                "env",
                "capture",
                "--client",
                "claude-code",
                "--server",
                SERVER,
                "--state",
            ])
            .arg(self.state())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn capture_silent(&self, payload: Value) {
        let output = self.capture_raw(&payload.to_string());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(
            output.stdout.is_empty() && output.stderr.is_empty(),
            "post hook must stay silent: {output:?}"
        );
    }

    fn check_json(&self, query: &str) -> (i32, Value) {
        let output = cli_support::command_in(&self.0)
            .args(["check", query, "--json", "--inventory-state"])
            .arg(self.state())
            .output()
            .unwrap();
        let code = output.status.code().unwrap_or(-1);
        let json: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (code, json)
    }

    fn status_json(&self, flags: &[&str]) -> Value {
        let output = cli_support::command_in(&self.0)
            .arg("status")
            .arg("--json")
            .args(flags)
            .arg("--state")
            .arg(self.state())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if flags.contains(&"--brief") {
            assert!(output.stdout.len() <= 4096, "brief exceeded 4096 bytes");
        }
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn status_text(&self) -> String {
        let output = cli_support::command_in(&self.0)
            .args(["status", "--state"])
            .arg(self.state())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn env_json() -> Value {
    json!({
        "cloud": "us1",
        "tenant": "00000000000000000000000000000000",
        "view": "third-party"
    })
}

fn hours_ago(hours: i64) -> String {
    (time::OffsetDateTime::now_utc() - time::Duration::hours(hours))
        .replace_nanosecond(0)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn post_search(query: &str, response: Value) -> Value {
    post_search_window(query, response, &hours_ago(2), &hours_ago(1))
}

fn post_search_window(query: &str, response: Value, start: &str, end: &str) -> Value {
    json!({
        "hook_event_name": "PostToolUse",
        "tool_name": format!("mcp__{SERVER}__execute_tool"),
        "tool_input": {
            "name": "falcon_search_ngsiem",
            "arguments": {
                "repository": "third-party",
                "query_string": query,
                "start": start,
                "end": end
            }
        },
        "tool_response": response
    })
}

fn rows_body(rows: Value) -> Value {
    json!(json!({"result": rows, "trace_id": "00000000-0000-0000-0000-000000000001"}).to_string())
}

fn write_live_in_flight_marker(state_path: &Path, query: &str) -> (Writer, PathBuf, PathBuf) {
    let fb = state_path.with_file_name("state.json.capture-feedback");
    let in_flight = fb.join("in-flight");
    fs::create_dir_all(&in_flight).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fb, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&in_flight, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let marker_path = in_flight.join("synthetic-live-marker.json");
    let writer = Writer::acquire(&marker_path).unwrap();
    let marker = json!({
        "schema_version": 1,
        "id": "synthetic-live-marker",
        "pid": std::process::id(),
        "started_at": cqlmatic::discovery::timestamp(),
        "started_epoch_ms": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
        "locked": true,
        "repository": "third-party",
        "query_sha256": cqlmatic::sha256_hex(query.as_bytes()),
        "sources": [{"repo": null, "type": "synthetic", "event": null}],
        "is_probe": false,
        "state_updated_at": "2026-01-01T00:00:00Z",
        "state_captured_count": 0
    });
    writer
        .commit_bytes(&serde_json::to_vec_pretty(&marker).unwrap(), 8_192)
        .unwrap();
    (writer, in_flight, marker_path)
}

#[test]
fn status_distinguishes_unavailable_telemetry_from_zero_counts_and_not_started_hook() {
    let dir = Temp::new();
    dir.confirm_with_pack();

    // Before any tally exists: telemetry is unavailable (NOT zero counts).
    let initial = dir.status_json(&[]);
    assert_eq!(initial["capture"]["telemetry_status"], "unavailable");
    assert_eq!(
        initial["capture"]["unavailable_reason"],
        "no-tally-recorded"
    );
    assert!(initial["capture"]["counts"].is_null());
    assert_eq!(initial["capture"]["hooks_configured"], false);
    assert_eq!(initial["capture"]["in_flight"]["active"], 0);
    assert!(initial["capture"]["last_committed_snapshot"]["updated_at"].is_string());

    let summary = dir.status_json(&["--summary"]);
    assert_eq!(summary["capture"]["telemetry_status"], "unavailable");
    assert!(summary["capture"]["counts"].is_null());

    // Simulate installed async hook that has not started yet.
    fs::create_dir_all(dir.captures_dir()).unwrap();
    fs::write(
        dir.captures_dir().join("hooks.json"),
        json!({"client": "claude-code", "server": SERVER, "hooks": ["capture", "guard"]})
            .to_string(),
    )
    .unwrap();
    let installed = dir.status_json(&[]);
    assert_eq!(installed["capture"]["hooks_configured"], true);
    assert_eq!(installed["capture"]["telemetry_status"], "unavailable");
    assert!(installed["capture"]["counts"].is_null());
    let note = installed["capture"]["note"].as_str().unwrap();
    assert!(
        note.contains("last committed snapshot")
            && note.contains("without claiming capture failed or completed"),
        "{note}"
    );
    let (_, check_before) = dir.check_json("#type=synthetic | table([A])");
    let snap_diag = check_before["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["code"] == "CQL_CAPTURE_SNAPSHOT")
        .unwrap_or_else(|| panic!("{check_before}"));
    assert_eq!(snap_diag["severity"], "info");
    assert!(
        snap_diag["message"]
            .as_str()
            .unwrap()
            .contains("last committed snapshot")
    );

    // One ineligible search creates tally.json -> now telemetry is available with true recorded=0.
    dir.capture_silent(post_search(
        "#type=synthetic | count()",
        rows_body(json!([{"_count": 5}])),
    ));
    let available = dir.status_json(&[]);
    assert_eq!(available["capture"]["telemetry_status"], "available");
    assert_eq!(available["capture"]["counts"]["recorded"], 0);
    assert_eq!(available["capture"]["counts"]["unchanged"], 0);
    assert_eq!(available["capture"]["counts"]["ineligible"], 1);
    assert_eq!(available["capture"]["counts"]["failed"], 0);
    assert_eq!(available["capture"]["counts"]["in_flight"], 0);
    assert_eq!(
        available["capture"]["counting_period"]["scope"],
        "state-lifetime"
    );
    assert!(available["capture"]["counting_period"]["started_at"].is_string());
    assert!(available["capture"]["counting_period"]["updated_at"].is_string());

    let text = dir.status_text();
    assert!(
        text.contains("Capture telemetry (state-lifetime")
            && text.contains("recorded 0, unchanged 0, ineligible 1, failed 0, in-flight 0"),
        "{text}"
    );

    // Corrupt tally.json -> telemetry becomes unavailable (not fabricated zeros), and hook stays silent.
    fs::write(dir.captures_dir().join("tally.json"), b"{corrupt").unwrap();
    let corrupt_status = dir.status_json(&[]);
    assert_eq!(corrupt_status["capture"]["telemetry_status"], "unavailable");
    assert_eq!(
        corrupt_status["capture"]["unavailable_reason"],
        "tally-invalid"
    );
    assert!(corrupt_status["capture"]["counts"].is_null());
    dir.capture_silent(post_search(
        "#type=synthetic | head(1)",
        rows_body(json!([{"A": "v"}])),
    ));
    assert_eq!(
        fs::read(dir.captures_dir().join("tally.json")).unwrap(),
        b"{corrupt"
    );
}

/// Starts 6 captures at once (all distinct fields so writes contend on state.json & tally.json)
/// and returns how long the slowest one ran.
fn six_writers_at_once(dir: &Temp, start: &str, end: &str) -> Duration {
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();
    for i in 0..6 {
        let home = dir.0.clone();
        let state = dir.state();
        let gate = Arc::clone(&barrier);
        let (start, end) = (start.to_owned(), end.to_owned());
        handles.push(thread::spawn(move || {
            let payload = post_search_window(
                "#type=synthetic | head(5)",
                rows_body(json!([{format!("f{i}"): "val"}])),
                &start,
                &end,
            )
            .to_string();
            gate.wait();
            let began = Instant::now();
            let mut child = cli_support::command_in(&home)
                .args([
                    "env",
                    "capture",
                    "--client",
                    "claude-code",
                    "--server",
                    SERVER,
                    "--state",
                ])
                .arg(&state)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(payload.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
            began.elapsed()
        }));
    }
    let times = handles.into_iter().map(|handle| handle.join().unwrap());
    times.max().unwrap()
}

#[test]
fn tally_deltas_cover_concurrent_writers_unchanged_invalid_and_failed_saves() {
    let fixed_start = hours_ago(2);
    let fixed_end = hours_ago(1);

    // A writer that waited five seconds for the others gives up and counts as failed. On a busy
    // machine that can happen: repeat the round in a new folder then, but in no other case.
    let (dir, unchanged) = (0..10)
        .find_map(|_| {
            let dir = Temp::new();
            dir.confirm();
            let slowest = six_writers_at_once(&dir, &fixed_start, &fixed_end);
            let status = dir.status_json(&[]);
            assert_eq!(status["capture"]["telemetry_status"], "available");
            let count = |name: &str| status["capture"]["counts"][name].as_u64().unwrap();
            if count("failed") > 0 && slowest >= Duration::from_secs(5) {
                return None;
            }
            let unchanged = count("unchanged");
            assert_eq!(count("recorded") + unchanged, 6, "{slowest:?} {status}");
            Some((dir, unchanged))
        })
        .expect("a writer gave up waiting in every round");

    // A capture starting earlier than the covering observation increments unchanged.
    dir.capture_silent(post_search_window(
        "#type=synthetic | head(5)",
        rows_body(json!([{"f0": "val"}])),
        &hours_ago(3),
        &fixed_end,
    ));
    let after_unchanged = dir.status_json(&[]);
    assert_eq!(
        after_unchanged["capture"]["counts"]["unchanged"]
            .as_u64()
            .unwrap(),
        unchanged + 1
    );

    // Invalid stdin payload increments failed without printing anything.
    let invalid_out = dir.capture_raw("not valid json");
    assert_eq!(invalid_out.status.code(), Some(0));
    assert!(invalid_out.stdout.is_empty() && invalid_out.stderr.is_empty());
    let after_invalid = dir.status_json(&[]);
    assert_eq!(after_invalid["capture"]["counts"]["failed"], 1);
    assert_eq!(
        after_invalid["capture"]["outcomes"]["hook-input-unreadable"],
        1
    );

    // Failed save (corrupted state file) increments failed (`hook-not-saved`) quietly.
    let saved_state = fs::read(dir.state()).unwrap();
    fs::write(dir.state(), b"{").unwrap();
    dir.capture_silent(post_search(
        "#type=synthetic | head(5)",
        rows_body(json!([{"extra": "v"}])),
    ));
    fs::write(dir.state(), saved_state).unwrap();
    let after_failed = dir.status_json(&[]);
    assert_eq!(after_failed["capture"]["counts"]["failed"], 2);
    assert_eq!(after_failed["capture"]["outcomes"]["hook-not-saved"], 1);

    // Brief status carries compact fixed-vocabulary capture summary without paths.
    let brief = dir.status_json(&["--brief"]);
    assert_eq!(brief["capture"]["telemetry"], "available");
    assert_eq!(brief["capture"]["failed"], 2);
    assert!(!brief.to_string().contains("tally.json"));
}

#[test]
fn in_flight_wait_reloads_on_commit_expires_with_retry_and_recovers_crash_markers() {
    let dir = Temp::new();
    dir.confirm_with_pack();
    let query = "#type=synthetic | table([A])";

    // 1. Bounded wait expiry: hold a live in-flight marker past the wait budget.
    let (writer, in_flight_dir, marker_path) = write_live_in_flight_marker(&dir.state(), query);
    let in_flight_status = dir.status_json(&[]);
    assert_eq!(in_flight_status["capture"]["in_flight"]["active"], 1);
    assert_eq!(in_flight_status["capture"]["in_flight"]["stale"], 0);

    let (code, expired) = dir.check_json(query);
    assert_eq!(code, 1, "{expired}");
    assert_eq!(expired["outcome"], "needs-fix");
    let pending = expired["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["code"] == "CQL_CAPTURE_PENDING")
        .unwrap_or_else(|| panic!("{expired}"));
    assert_eq!(pending["severity"], "info");
    assert!(
        pending["message"].as_str().unwrap().contains("Retry")
            && pending["message"].as_str().unwrap().contains("in-flight"),
        "{pending}"
    );

    // 2. Simulate crash: drop writer lock while leaving marker file behind.
    drop(writer);
    assert!(marker_path.is_file());
    let crashed_status = dir.status_json(&[]);
    assert_eq!(crashed_status["capture"]["in_flight"]["active"], 0);
    assert_eq!(crashed_status["capture"]["in_flight"]["stale"], 1);
    assert!(
        marker_path.is_file(),
        "read-only status must not delete files"
    );

    // Next check recovers the stale marker immediately without timing out.
    let (_, after_crash_check) = dir.check_json(query);
    assert!(
        !after_crash_check["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_CAPTURE_PENDING"),
        "{after_crash_check}"
    );
    assert!(!marker_path.exists());
    let recovered_status = dir.status_json(&[]);
    assert_eq!(recovered_status["capture"]["in_flight"]["stale"], 0);
    assert_eq!(
        recovered_status["capture"]["in_flight"]["stale_recovered"],
        1
    );

    // Prepare the real capture outside the check's wait budget. Only the atomic
    // publication of its snapshot needs to happen while the check is waiting.
    let before = fs::read(dir.state()).unwrap();
    dir.capture_silent(post_search(query, rows_body(json!([{"A": "observed"}]))));
    let captured = fs::read(dir.state()).unwrap();

    // On a busy machine the wait can run out before the snapshot is published.
    // Repeat the round then: only a check that is still waiting can settle.
    let (code, settled) = (0..10)
        .find_map(|_| {
            let state = Writer::acquire(&dir.state()).unwrap();
            state.commit_bytes(&before, MAX_STATE_BYTES).unwrap();
            let (live_writer, _, live_marker) = write_live_in_flight_marker(&dir.state(), query);
            let (code, settled) = thread::scope(|scope| {
                let check = scope.spawn(|| dir.check_json(query));
                // Each poll clears stale markers before counting live ones. Creating
                // the second only after the first disappears proves the check waited.
                for name in ["first.json", "second.json"] {
                    let stale = in_flight_dir.join(name);
                    fs::write(&stale, b"{}").unwrap();
                    // A pending Windows deletion can briefly deny access.
                    while !check.is_finished() && !matches!(stale.try_exists(), Ok(false)) {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
                state.commit_bytes(&captured, MAX_STATE_BYTES).unwrap();
                drop(state);
                cqlmatic::storage::remove_in(&in_flight_dir, &live_marker).unwrap();
                #[cfg(unix)]
                live_writer.unlink_lock().unwrap();
                drop(live_writer);
                check.join().unwrap()
            });
            let expired = settled["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "CQL_CAPTURE_PENDING");
            (!expired).then_some((code, settled))
        })
        .expect("every check stopped waiting before the capture was published");
    assert_eq!(code, 0, "{settled}");
    assert_eq!(settled["outcome"], "ready", "{settled}");
    assert!(
        settled["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_CAPTURE_WAIT_SETTLED"),
        "{settled}"
    );
}

#[test]
fn guard_remains_strictly_read_only() {
    let dir = Temp::new();
    dir.confirm_with_pack();
    let before_state = fs::read(dir.state()).unwrap();

    for query in [
        "#type=synthetic | table([A, B])",
        "// cqlmatic accept CQL_UNMAPPED_FIELD: guard test\n#type=synthetic | table([A, B])",
    ] {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": format!("mcp__{SERVER}__execute_tool"),
            "tool_input": {
                "name": "falcon_search_ngsiem",
                "arguments": {
                    "repository": "third-party",
                    "query_string": query,
                    "start": hours_ago(2),
                    "end": hours_ago(1)
                }
            }
        });
        let output = dir.capture_raw(&payload.to_string());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }

    assert_eq!(fs::read(dir.state()).unwrap(), before_state);
    assert!(!dir.feedback_dir().exists());
    assert!(!dir.captures_dir().exists());
}

#[test]
fn accepted_field_form_advice_records_the_requested_fields() {
    let dir = Temp::new();
    dir.confirm_with_tag_forms(&["A", "B"]);
    let query = "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect the plain fields\n#type=synthetic | table([known, A, B])";
    let (code, checked) = dir.check_json(query);
    assert_eq!(code, 0, "{checked}");
    dir.capture_silent(post_search(query, rows_body(json!([{"known": "example"}]))));

    let status = dir.status_json(&[]);
    let outcome = &status["capture"]["accepted_field_outcomes"][0];
    assert_eq!(outcome["field_source"], "check-record", "{status}");
    let fields: Vec<_> = outcome["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field["field"].as_str().unwrap())
        .collect();
    assert_eq!(fields, ["A", "B"]);
    let (_, rechecked) = dir.check_json(query);
    assert!(
        rechecked["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| {
                diagnostic["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
                    && diagnostic["message"]
                        .as_str()
                        .unwrap()
                        .contains("Accepted field B")
            }),
        "{rechecked}"
    );
}

#[test]
fn status_shows_the_names_of_a_sample_as_a_query_takes_them() {
    let dir = Temp::new();
    dir.confirm_with_pack();
    let query = r#"// cqlmatic accept CQL_UNMAPPED_FIELD: inspect them
#type=synthetic #repo="synthetic\u00A0repo" | table(["user\u00A0name", "zero\u200Bwidth", "two words", plain])"#;
    let rows = json!([{"user\u{a0}name": "example", "plain": "example"}]);
    dir.capture_silent(post_search(query, rows_body(rows)));
    let text = dir.status_text();
    let sample = text.lines().find(|line| line.contains("field sample"));
    let sample = sample.unwrap_or_else(|| panic!("{text}"));
    for name in [
        r#"#repo="synthetic\u00A0repo""#,
        r#" "user\u00A0name"="#,
        r#" "zero\u200Bwidth"="#,
        r#" "two words"="#,
        " plain=",
    ] {
        assert!(sample.contains(name), "{name}: {sample}");
    }
}

#[test]
fn a_saved_check_keeps_the_names_that_need_quotes() {
    let dir = Temp::new();
    dir.confirm_with_pack();
    let query = r#"// cqlmatic accept CQL_UNMAPPED_FIELD: inspect them
#type=synthetic | table(["one, two", "say \"hi\"", "a\", b", "user\u00A0name", "two words", plain])"#;
    let (code, checked) = dir.check_json(query);
    assert_eq!(code, 0, "{checked}");
    let rows = json!([{"one, two": "example", "two words": "example", "plain": "example"}]);
    dir.capture_silent(post_search(query, rows_body(rows)));

    let status = dir.status_json(&[]);
    let outcome = &status["capture"]["accepted_field_outcomes"][0];
    assert_eq!(outcome["field_source"], "check-record", "{outcome}");
    let fields: Vec<_> = outcome["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| {
            (
                field["field"].as_str().unwrap(),
                field["status"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            ("a\", b", "empty-in-sample"),
            ("one, two", "populated"),
            ("plain", "populated"),
            ("say \"hi\"", "empty-in-sample"),
            ("two words", "populated"),
            ("user\u{a0}name", "empty-in-sample"),
        ],
        "{outcome}"
    );

    let (_, rechecked) = dir.check_json(query);
    let rechecked = rechecked["diagnostics"].as_array().unwrap();
    for name in [r#""one, two""#, r#""user\u00A0name""#, "plain"] {
        let start = format!("Accepted field {name} (scope ");
        assert!(
            rechecked.iter().any(|diagnostic| {
                diagnostic["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
                    && diagnostic["message"].as_str().unwrap().starts_with(&start)
            }),
            "{name}: {rechecked:?}"
        );
    }
}

#[test]
fn matched_check_record_reports_each_accepted_field_separately_and_keeps_raw_values_out() {
    let dir = Temp::new();
    dir.confirm_with_pack();
    let canary = "CANARY_SECRET_ROW_VALUE_SAMPLE";

    let accepted_query = "// cqlmatic accept CQL_UNMAPPED_FIELD: test A and B together\n#type=synthetic | table([known, A, B])";
    let hints = || {
        let state: Value = serde_json::from_slice(&fs::read(dir.state()).unwrap()).unwrap();
        state["unverified_leads"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|lead| lead["field"].as_str().map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let (code, initial_check) = dir.check_json(accepted_query);
    assert_eq!(code, 0, "{initial_check}");
    assert_eq!(initial_check["outcome"], "ready");
    assert_eq!(hints(), ["A", "B"]);

    // 80-row response: known & A populated in all 80 rows, B omitted from every row.
    let rows_80: Vec<Value> = (0..80)
        .map(|i| json!({"known": "k", "A": format!("{canary}-{i}")}))
        .collect();
    dir.capture_silent(post_search(accepted_query, rows_body(json!(rows_80))));
    assert_eq!(hints(), ["B"]);

    // Status exposes the matched check record's exact accepted fields (A, B — not known).
    let status = dir.status_json(&[]);
    let outcomes = status["capture"]["accepted_field_outcomes"]
        .as_array()
        .unwrap();
    assert_eq!(outcomes.len(), 1, "{status}");
    let entry = &outcomes[0];
    assert_eq!(entry["field_source"], "check-record", "{entry}");
    assert_eq!(entry["evidence_changed"], false);
    assert_eq!(entry["sample_rows"], 80);
    let fields = entry["fields"].as_array().unwrap();
    let field_names: Vec<&str> = fields
        .iter()
        .map(|f| f["field"].as_str().unwrap())
        .collect();
    assert_eq!(field_names, vec!["A", "B"], "{entry}");
    assert_eq!(fields[0]["status"], "populated");
    assert_eq!(fields[0]["populated_rows"], 80);
    assert_eq!(fields[1]["status"], "empty-in-sample");
    assert_eq!(fields[1]["populated_rows"], 0);
    assert_eq!(fields[1]["sample_rows"], 80);

    // Raw row values never appear in feedback storage or status output.
    assert!(!status.to_string().contains(canary));
    for item in fs::read_dir(dir.feedback_dir()).unwrap() {
        let p = item.unwrap().path();
        if p.is_file() {
            assert!(
                !fs::read_to_string(&p).unwrap().contains(canary),
                "canary leaked into {p:?}"
            );
        }
    }

    // Next matching check credits A and STILL flags B, reporting both separately.
    let (next_code, next_check) = dir.check_json("#type=synthetic | table([known, A, B])");
    assert_eq!(next_code, 1, "{next_check}");
    assert_eq!(hints(), ["B"]);
    assert_eq!(next_check["outcome"], "needs-fix");
    let unmapped: Vec<&str> = next_check["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "CQL_UNMAPPED_FIELD" && d["severity"] == "warning")
        .map(|d| d["message"].as_str().unwrap())
        .collect();
    assert_eq!(unmapped.len(), 1, "{next_check}");
    assert!(
        unmapped[0].contains('B') && !unmapped[0].contains("A,"),
        "{unmapped:?}"
    );

    let samples: Vec<&str> = next_check["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "CQL_CAPTURE_FIELD_SAMPLE")
        .map(|d| d["message"].as_str().unwrap())
        .collect();
    assert_eq!(samples.len(), 2, "{next_check}");
    assert!(
        samples
            .iter()
            .any(|m| m.contains("Accepted field A") && m.contains("80/80")),
        "{samples:?}"
    );
    assert!(
        samples.iter().any(|m| m.contains("Accepted field B")
            && m.contains("0/80")
            && m.contains("does not prove source absence")),
        "{samples:?}"
    );
    assert!(!next_check.to_string().contains(canary));

    // Repeated valid directive once only resolved field A remains becomes a non-blocking advisory
    // (Outcome::Ready + non-blocking CQL_UNUSED_ACCEPT warning).
    let resolved_query = "// cqlmatic accept CQL_UNMAPPED_FIELD: A was already observed\n#type=synthetic | table([A])";
    let (repeat_code, repeat_check) = dir.check_json(resolved_query);
    assert_eq!(repeat_code, 0, "{repeat_check}");
    assert_eq!(repeat_check["outcome"], "ready", "{repeat_check}");
    assert!(
        repeat_check["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_UNUSED_ACCEPT" && d["severity"] == "warning"),
        "{repeat_check}"
    );
}

#[test]
fn pair_renames_do_not_credit_source_field_samples() {
    for pipeline in [
        "table([foo, bar, keep]) | rename([[bar, foo]])",
        "foo=* | rename([[bar, foo]]) | table([foo, keep])",
        "table([foo, bar, keep]) | rename(field=[[\"bar\", \"foo\"], [keep, other]])",
        "table([foo, bar, keep]) | rename(bar, as=foo)",
        "table([foo, bar, keep]) | foo := rename(bar)",
    ] {
        let dir = Temp::new();
        dir.confirm_with_pack();
        let query = format!(
            "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect requested columns\n#type=synthetic | {pipeline}"
        );
        let (code, initial) = dir.check_json(&query);
        assert_eq!(code, 0, "{pipeline}: {initial}");
        dir.capture_silent(post_search(
            &query,
            rows_body(json!([{"foo": "renamed", "keep": "original", "other": "renamed"}])),
        ));
        let status = dir.status_json(&[]);
        let entry = &status["capture"]["accepted_field_outcomes"][0];
        let fields = entry["fields"].as_array().unwrap();
        let foo = fields.iter().find(|field| field["field"] == "foo").unwrap();
        assert_eq!(foo["status"], "indeterminate", "{pipeline}: {entry}");
        assert_eq!(foo["reason"], "field-modified-or-aliased", "{entry}");
        let bar = fields.iter().find(|field| field["field"] == "bar").unwrap();
        assert_eq!(bar["status"], "indeterminate", "{pipeline}: {entry}");
        assert_eq!(
            bar["reason"], "outside-output-projection",
            "{pipeline}: {entry}"
        );
        let keep = fields
            .iter()
            .find(|field| field["field"] == "keep")
            .unwrap();
        if pipeline.contains("[keep, other]") {
            assert_eq!(keep["status"], "indeterminate", "{entry}");
        } else {
            assert_eq!(keep["status"], "populated", "{entry}");
        }
        let (_, check) = dir.check_json("#type=synthetic | table([foo, bar, keep])");
        let samples = check["diagnostics"].as_array().unwrap();
        assert!(
            samples
                .iter()
                .any(|d| d["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
                    && d["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("Accepted field foo")
                            && m.contains("indeterminate")
                            && m.contains("modified"))),
            "{pipeline}: {check}"
        );
        assert!(
            samples
                .iter()
                .any(|d| d["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
                    && d["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("Accepted field bar")
                            && m.contains("indeterminate")
                            && m.contains("outside the query's output projection"))),
            "{pipeline}: {check}"
        );
    }
}

#[test]
fn pair_rename_query_candidates_exclude_target_alias() {
    let dir = Temp::new();
    dir.confirm_with_pack();

    // Without a prior check, the query itself identifies the source inputs.
    let query = "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect renamed columns\n#type=synthetic | rename([[bar, foo]]) | table([foo, keep])";
    dir.capture_silent(post_search(
        query,
        rows_body(json!([{"foo": "renamed", "keep": "original"}])),
    ));
    let status = dir.status_json(&[]);
    let entry = &status["capture"]["accepted_field_outcomes"][0];
    assert_eq!(entry["field_source"], "query-candidates", "{entry}");
    let fields = entry["fields"].as_array().unwrap();
    let field_names: Vec<&str> = fields
        .iter()
        .map(|field| field["field"].as_str().unwrap())
        .collect();
    assert_eq!(field_names, ["bar", "keep"], "{entry}");
    let bar = &fields[0];
    assert_eq!(bar["status"], "indeterminate", "{entry}");
    assert_eq!(bar["reason"], "outside-output-projection", "{entry}");
    let keep = &fields[1];
    assert_eq!(keep["status"], "populated", "{entry}");
    assert_eq!(keep["populated_rows"], 1, "{entry}");

    // Even if a separate accepted search sampled source field `foo`, a later query using
    // `foo` only as a pair-rename target must not inherit `foo`'s sample.
    let source_foo_query =
        "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect source foo\n#type=synthetic | table([foo])";
    dir.capture_silent(post_search(
        source_foo_query,
        rows_body(json!([{"known": "k"}])),
    ));
    let has_foo_sample = |query: &str| {
        let (code, check) = dir.check_json(query);
        assert_eq!(code, 1, "{check}");
        check["diagnostics"].as_array().unwrap().iter().any(|d| {
            d["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
                && d["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("field foo"))
        })
    };
    assert!(has_foo_sample("#type=synthetic | table([foo])"));
    assert!(!has_foo_sample(
        "#type=synthetic | rename([[baz, foo]]) | table([foo])"
    ));
}

#[test]
fn groupby_without_check_record_and_changed_evidence_and_indeterminate_cases() {
    let dir = Temp::new();
    dir.confirm_with_pack();

    // No check ran beforehand (guard-only read-only path): groupBy([A, B]) single-row
    // omitted, null, and empty B all show B as 0/1 even before any ineligibility early return.
    let group_query = "// cqlmatic accept CQL_UNMAPPED_FIELD: verify A and B group keys\n#type=synthetic | groupBy([A, B], limit=max)";
    for row in [
        json!({"A": "x", "_count": 1}),
        json!({"A": "x", "B": null, "_count": 1}),
        json!({"A": "x", "B": "", "_count": 1}),
    ] {
        dir.capture_silent(post_search(group_query, rows_body(json!([row]))));
    }

    let status = dir.status_json(&[]);
    let outcomes = status["capture"]["accepted_field_outcomes"]
        .as_array()
        .unwrap();
    assert_eq!(outcomes.len(), 3, "{status}");
    for outcome in outcomes {
        assert_eq!(outcome["field_source"], "query-candidates", "{outcome}");
        assert_eq!(outcome["evidence_changed"], false);
        assert_eq!(outcome["sample_rows"], 1);
        let a = outcome["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["field"] == "A")
            .unwrap();
        let b = outcome["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["field"] == "B")
            .unwrap();
        assert_eq!(a["status"], "populated");
        assert_eq!(a["populated_rows"], 1);
        assert_eq!(b["status"], "empty-in-sample");
        assert_eq!(b["populated_rows"], 0);
        assert_eq!(b["sample_rows"], 1);
    }

    // Acceptance by diagnostic code grants no field evidence to B.
    let (code, check_after_group) = dir.check_json("#type=synthetic | table([B])");
    assert_eq!(code, 1, "{check_after_group}");
    assert!(
        check_after_group["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_UNMAPPED_FIELD" && d["severity"] == "warning")
    );
    assert!(
        check_after_group["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
                && d["message"]
                    .as_str()
                    .unwrap()
                    .contains("Query candidate field B")
                && d["message"].as_str().unwrap().contains("0/1"))
    );

    // Indeterminate cases: outside projection, filter-only count, zero rows, failed search.
    dir.capture_silent(post_search(
        "// cqlmatic accept CQL_UNMAPPED_FIELD: outside projection\n#type=synthetic B=* | table([A])",
        rows_body(json!([{"A": "ok"}])),
    ));
    dir.capture_silent(post_search(
        "// cqlmatic accept CQL_UNMAPPED_FIELD: filter count\n#type=synthetic A=foo | count()",
        rows_body(json!([{"_count": 4}])),
    ));
    dir.capture_silent(post_search(
        "// cqlmatic accept CQL_UNMAPPED_FIELD: zero rows\n#type=synthetic | table([A, B])",
        rows_body(json!([])),
    ));
    let mut failed_hook = post_search(
        "// cqlmatic accept CQL_UNMAPPED_FIELD: failed search\n#type=synthetic | table([A, B])",
        Value::Null,
    );
    failed_hook["hook_event_name"] = json!("PostToolUseFailure");
    failed_hook.as_object_mut().unwrap().remove("tool_response");
    dir.capture_silent(failed_hook);

    let after_indet = dir.status_json(&[]);
    let list = after_indet["capture"]["accepted_field_outcomes"]
        .as_array()
        .unwrap();
    assert_eq!(list.len(), 7);
    // [3] outside projection: A populated, B indeterminate.
    let outside_fields = list[3]["fields"].as_array().unwrap();
    assert_eq!(
        outside_fields.iter().find(|f| f["field"] == "A").unwrap()["status"],
        "populated"
    );
    assert_eq!(
        outside_fields.iter().find(|f| f["field"] == "B").unwrap()["status"],
        "indeterminate"
    );
    // [4] filter-only count: A indeterminate.
    assert_eq!(list[4]["fields"][0]["status"], "indeterminate");
    // [5] zero-row search: all indeterminate.
    assert_eq!(list[5]["sample_status"], "zero-rows");
    assert!(
        list[5]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["status"] == "indeterminate")
    );
    // [6] failed search: all indeterminate.
    assert_eq!(list[6]["sample_status"], "search-failed");
    assert!(
        list[6]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["status"] == "indeterminate")
    );

    // Evidence changing between check and capture falls back to query-candidates with evidence_changed=true.
    let change_query = "// cqlmatic accept CQL_UNMAPPED_FIELD: check before evidence change\n#type=synthetic | table([C, D])";
    let (c_code, _) = dir.check_json(change_query);
    assert_eq!(c_code, 0);
    // Another capture commits new field evidence before change_query's capture runs.
    dir.capture_silent(post_search(
        "#type=synthetic | head(1)",
        rows_body(json!([{"unrelated_new": "v"}])),
    ));
    dir.capture_silent(post_search(change_query, rows_body(json!([{"C": "v"}]))));
    let final_status = dir.status_json(&[]);
    let latest = final_status["capture"]["accepted_field_outcomes"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    assert_eq!(latest["field_source"], "query-candidates", "{latest}");
    assert_eq!(latest["evidence_changed"], true, "{latest}");
    assert_eq!(
        latest["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["field"] == "C")
            .unwrap()["status"],
        "populated"
    );
    assert_eq!(
        latest["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["field"] == "D")
            .unwrap()["status"],
        "empty-in-sample"
    );
}

#[test]
fn wildcard_drop_marks_accepted_fields_outside_output_projection() {
    for (pipeline, row, projects_removed) in [
        (
            r#"table([foo, bar]) | drop("foo*", mode=glob)"#,
            json!({"bar": "kept"}),
            false,
        ),
        (
            r#"foo=* bar=* | drop("foo*", mode=glob) | head(5)"#,
            json!({"bar": "kept"}),
            false,
        ),
        (
            r#"foo=* | drop(["foo*"], mode=glob) | table([foo, bar])"#,
            json!({"bar": "kept"}),
            true,
        ),
        (
            r#"foo=* | drop("foo*", mode=glob) | select([foo, bar])"#,
            json!({"bar": "kept"}),
            true,
        ),
        (
            r#"foo=* | drop(["foo*"], mode=glob) | groupBy([foo, bar], limit=max)"#,
            json!({"bar": "kept", "_count": 1}),
            true,
        ),
    ] {
        let dir = Temp::new();
        dir.confirm_with_pack();
        let accept_drop = if projects_removed {
            "// cqlmatic accept CQL_DROPPED_FIELD: observe the deliberately removed field\n"
        } else {
            ""
        };
        let query = format!(
            "{accept_drop}// cqlmatic accept CQL_UNMAPPED_FIELD: inspect wildcard drop\n#type=synthetic | {pipeline}"
        );
        let (code, initial) = dir.check_json(&query);
        assert_eq!(code, 0, "{pipeline}: {initial}");
        dir.capture_silent(post_search(&query, rows_body(json!([row]))));

        let status = dir.status_json(&[]);
        let entry = &status["capture"]["accepted_field_outcomes"][0];
        assert_eq!(entry["field_source"], "check-record", "{pipeline}: {entry}");
        let fields = entry["fields"].as_array().unwrap();
        let foo = fields.iter().find(|field| field["field"] == "foo").unwrap();
        assert_eq!(foo["status"], "indeterminate", "{pipeline}: {entry}");
        assert_eq!(
            foo["reason"], "outside-output-projection",
            "{pipeline}: {entry}"
        );
        assert!(foo["populated_rows"].is_null(), "{pipeline}: {entry}");

        let bar = fields.iter().find(|field| field["field"] == "bar").unwrap();
        assert_eq!(bar["status"], "populated", "{pipeline}: {entry}");
        assert_eq!(bar["populated_rows"], 1, "{pipeline}: {entry}");
        assert_eq!(bar["sample_rows"], 1, "{pipeline}: {entry}");

        let (follow_up_code, follow_up) = dir.check_json("#type=synthetic | table([foo, bar])");
        assert_eq!(follow_up_code, 1, "{pipeline}: {follow_up}");
        let diagnostics = follow_up["diagnostics"].as_array().unwrap();
        assert!(
            diagnostics.iter().any(|d| {
                d["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
                    && d["message"].as_str().is_some_and(|m| {
                        m.contains("Accepted field foo")
                            && m.contains("indeterminate")
                            && m.contains("outside the query's output projection")
                            && !m.contains("empty in the returned sample")
                    })
            }),
            "{pipeline}: {follow_up}"
        );
        assert!(
            diagnostics.iter().any(|d| {
                d["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
                    && d["message"].as_str().is_some_and(|m| {
                        m.contains("Accepted field bar") && m.contains("populated in 1/1")
                    })
            }),
            "{pipeline}: {follow_up}"
        );
    }
}

#[test]
fn generated_aliases_and_derived_names_are_excluded_from_source_field_feedback() {
    let field_names = |status: &Value| -> Vec<String> {
        status["capture"]["accepted_field_outcomes"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["field"].as_str().unwrap().to_owned())
            .collect()
    };

    // Compare bare groupBy(..., count(as=n)) against trailing consumers of `n`
    // in fallback (guard-only / no check record), evidence-changed, and matched-check paths.
    for pipeline in [
        "groupBy([A, B], function=count(as=n), limit=max)",
        "groupBy([A, B], function=count(as=n), limit=max) | sort(n, order=desc, limit=max)",
        "groupBy([A, B], function=count(as=n), limit=max) | table([A, B, n])",
        "groupBy([A, B], function=count(as=n), limit=max) | n > 2",
        "groupBy([A, B], function=count(as=n), limit=max) | n > 2 | select([A])",
        "groupBy([A, B], function=count(as=n), limit=max) | rename(n, as=total) | sort(total)",
    ] {
        let query = format!(
            "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect grouped inputs\n#type=synthetic | {pipeline}"
        );
        let row = json!({"A": "seen", "n": "5", "total": "5"});

        // 1. Fallback path (no prior check record).
        let fallback = Temp::new();
        fallback.confirm_with_pack();
        fallback.capture_silent(post_search(&query, rows_body(json!([row]))));
        let status = fallback.status_json(&[]);
        let entry = &status["capture"]["accepted_field_outcomes"][0];
        assert_eq!(
            entry["field_source"], "query-candidates",
            "{pipeline}: {entry}"
        );
        assert_eq!(field_names(&status), ["A", "B"], "{pipeline}: {entry}");
        let fields = entry["fields"].as_array().unwrap();
        assert_eq!(fields[0]["status"], "populated", "{pipeline}: {entry}");
        assert_eq!(fields[0]["populated_rows"], 1, "{pipeline}: {entry}");
        if pipeline.ends_with("select([A])") {
            assert_eq!(fields[1]["status"], "indeterminate", "{pipeline}: {entry}");
            assert_eq!(
                fields[1]["reason"], "outside-output-projection",
                "{pipeline}: {entry}"
            );
        } else {
            assert_eq!(
                fields[1]["status"], "empty-in-sample",
                "{pipeline}: {entry}"
            );
            assert_eq!(fields[1]["populated_rows"], 0, "{pipeline}: {entry}");
        }

        let (_, follow_up) = fallback.check_json(&format!("#type=synthetic | {pipeline}"));
        let samples: Vec<&str> = follow_up["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["code"] == "CQL_CAPTURE_FIELD_SAMPLE")
            .map(|d| d["message"].as_str().unwrap())
            .collect();
        assert!(
            samples
                .iter()
                .all(|m| !m.contains("field n ") && !m.contains("field total ")),
            "{pipeline}: {samples:?}"
        );
        let saved: Value = serde_json::from_slice(&fs::read(fallback.state()).unwrap()).unwrap();
        let lead_names: Vec<&str> = saved["unverified_leads"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|l| l["field"].as_str())
            .collect();
        assert!(
            !lead_names.contains(&"n") && !lead_names.contains(&"total"),
            "{pipeline}: {lead_names:?}"
        );

        // 2. Matched check-record path.
        let matched = Temp::new();
        matched.confirm_with_pack();
        let (code, check_res) = matched.check_json(&query);
        assert_eq!(code, 0, "{pipeline}: {check_res}");
        matched.capture_silent(post_search(&query, rows_body(json!([row]))));
        let status = matched.status_json(&[]);
        assert_eq!(
            status["capture"]["accepted_field_outcomes"][0]["field_source"], "check-record",
            "{pipeline}: {status}"
        );
        assert_eq!(field_names(&status), ["A", "B"], "{pipeline}: {status}");

        // 3. Evidence-changed fallback path.
        let changed = Temp::new();
        changed.confirm_with_pack();
        let (code, _) = changed.check_json(&query);
        assert_eq!(code, 0, "{pipeline}");
        changed.capture_silent(post_search(
            "#type=synthetic | head(1)",
            rows_body(json!([{"other_obs": "v"}])),
        ));
        changed.capture_silent(post_search(&query, rows_body(json!([row]))));
        let status = changed.status_json(&[]);
        let latest = status["capture"]["accepted_field_outcomes"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        assert_eq!(
            latest["field_source"], "query-candidates",
            "{pipeline}: {latest}"
        );
        assert_eq!(latest["evidence_changed"], true, "{pipeline}: {latest}");
        assert_eq!(field_names(&status), ["A", "B"], "{pipeline}: {latest}");
    }

    // Genuine read before overwrite is preserved and kept indeterminate.
    {
        let dir = Temp::new();
        dir.confirm_with_pack();
        let query = "// cqlmatic accept CQL_UNMAPPED_FIELD: n read before alias\n#type=synthetic | n=* | groupBy([A, B], function=count(as=n), limit=max) | sort(n, order=desc, limit=max)";
        dir.capture_silent(post_search(
            query,
            rows_body(json!([{"A": "seen", "n": "4"}])),
        ));
        let status = dir.status_json(&[]);
        assert_eq!(field_names(&status), ["A", "B", "n"], "{status}");
        let fields = status["capture"]["accepted_field_outcomes"][0]["fields"]
            .as_array()
            .unwrap();
        assert_eq!(fields[0]["status"], "populated", "{status}");
        assert_eq!(fields[1]["status"], "empty-in-sample", "{status}");
        assert_eq!(fields[2]["status"], "indeterminate", "{status}");
    }

    // Matrix of assignments, eval, branches, nested functions, structured outputs,
    // regex, dropped-only/default names, mixed scopes, unresolved calls and wildcard projections.
    for (query_body, expected_fields) in [
        // Assignment RHS reads & self-overwrite vs write-before-read.
        ("x := lower(raw_in) | table([x])", vec!["raw_in"]),
        ("x := lower(x) | table([x])", vec!["x"]),
        ("x := \"const\" | x := lower(x) | table([x])", vec![]),
        ("x := lower(y) | y := \"const\" | table([x, y])", vec!["y"]),
        // eval ordered RHS/LHS.
        (
            "#type=synthetic | eval(computed = raw_a + 1, chained = computed + raw_b) | table([A, computed, chained])",
            vec!["A", "raw_a", "raw_b"],
        ),
        // Branches (case / match).
        (
            "#type=synthetic | case { A=1 | lbl := raw_x; * | lbl := \"other\" } | table([A, lbl])",
            vec!["A", "raw_x"],
        ),
        (
            "#type=synthetic | A match { \"x\" => lbl := \"yes\"; * => lbl := \"no\" } | table([A, lbl])",
            vec!["A"],
        ),
        // Nested functions & default output names.
        (
            "#type=synthetic | groupBy([A, B], function=[count(as=n), sum(bytes, as=total)], limit=max) | sort(n, order=desc, limit=max) | table([A, B, n, total])",
            vec!["A", "B", "bytes"],
        ),
        (
            "#type=synthetic | groupBy([A, B], function={ count(as=n) }, limit=max) | sort(n, order=desc, limit=max)",
            vec!["A", "B"],
        ),
        (
            "#type=synthetic | groupBy([A, B], function={ n := count() }, limit=max) | sort(n, order=desc, limit=max)",
            vec!["A", "B"],
        ),
        (
            "#type=synthetic | stats(function=count(as=n)) | sort(n, order=desc, limit=max)",
            vec![],
        ),
        (
            "#type=synthetic | bucket(span=1h, field=A, function=count(as=n)) | sort(n, order=desc, limit=max)",
            vec!["A"],
        ),
        (
            "#type=synthetic | top(A, percent=true) | sort(percent, order=desc, limit=max)",
            vec!["A"],
        ),
        (
            "#type=synthetic | top(A, sum=bytes) | sort(_sum, order=desc, limit=max)",
            vec!["A", "bytes"],
        ),
        ("#type=synthetic | lower(A) | table([A, _lower])", vec!["A"]),
        (
            "#type=synthetic | format(\"%s\", field=[A]) | table([A, _format])",
            vec!["A"],
        ),
        // Structured outputs and scalar regex captures, including repeated matches.
        (
            "#type=synthetic | parseUrl(raw_url, as=u) | table([u.host, raw_url])",
            vec!["raw_url"],
        ),
        (
            "#type=synthetic | u := parseUrl(raw_url) | table([u.host])",
            vec!["raw_url"],
        ),
        (
            "#type=synthetic | parseCsv(raw_csv, columns=[c1, c2]) | table([c1, c2])",
            vec!["raw_csv"],
        ),
        (
            "#type=synthetic | parseJson(@rawstring, prefix=\"j.\") | table([j.user, raw_extra])",
            vec!["raw_extra"],
        ),
        (
            "#type=synthetic | parts := splitString(raw_str, by=\",\") | table([parts[0]])",
            vec!["raw_str"],
        ),
        (
            "#type=synthetic | regex(\"(?<extracted>\\\\w+)\", field=raw_msg) | table([raw_msg, extracted])",
            vec!["raw_msg"],
        ),
        (
            "#type=synthetic | regex(\"(?<extracted>\\\\w+)\", field=raw_msg, repeat=true) | table([raw_msg, extracted])",
            vec!["raw_msg"],
        ),
        (
            "#type=synthetic | regex(\"(?<extracted>\\\\w+)\", field=raw_msg, repeat=true) | table([raw_msg, extracted[0]])",
            vec!["extracted[0]", "raw_msg"],
        ),
        (
            "#type=synthetic | raw_msg = /(?<extracted>\\w+)/ | table([raw_msg, extracted])",
            vec!["raw_msg"],
        ),
        // Dropped-only & default-after-drop.
        (
            "#type=synthetic | drop([unused_dropped]) | table([A])",
            vec!["A"],
        ),
        (
            "#type=synthetic | drop([foo]) | default(field=foo, value=\"x\") | table([A, foo])",
            vec!["A"],
        ),
        // Mixed / uncertain source scopes keep genuine inputs while excluding aliases.
        (
            "(#type=synthetic OR #type=other) | groupBy([A, B], function=count(as=n), limit=max) | sort(n, order=desc, limit=max)",
            vec!["A", "B"],
        ),
        (
            "#repo=synthetic_repo (#type=alpha OR #type=beta) | groupBy([A, B], function=count(as=n), limit=max) | sort(n, order=desc, limit=max)",
            vec!["A", "B"],
        ),
        (
            "groupBy([A], function=sum(bytes, as=total), limit=max) | sort(total, order=desc, limit=max)",
            vec!["A", "bytes"],
        ),
        // Unresolved call preserves prior reads and stays conservative afterward.
        (
            "#type=synthetic | A=* | customUnknownFunc(as=n) | sort(n, order=desc, limit=max)",
            vec!["A"],
        ),
        // Wildcard projections exclude wildcard tokens and preserve prior derived exclusions.
        (
            "#type=synthetic | groupBy([A, B], function=count(as=n), limit=max) | table([A, B, n]) | sort(n, order=desc, limit=max)",
            vec!["A", "B"],
        ),
        ("#type=synthetic | A=* | table([\"?\", B])", vec!["A", "B"]),
    ] {
        let dir = Temp::new();
        dir.confirm_with_pack();
        let query =
            format!("// cqlmatic accept CQL_UNMAPPED_FIELD: verify candidates\n{query_body}");
        dir.capture_silent(post_search(
            &query,
            rows_body(json!([{"A": "v", "B": "v", "n": "1", "x": "v", "raw_in": "v"}])),
        ));
        let status = dir.status_json(&[]);
        assert_eq!(
            field_names(&status),
            expected_fields,
            "{query_body}: {status}"
        );
        // Wildcard projections and unresolved calls must keep output shape indeterminate.
        if query_body.contains("customUnknownFunc") || query_body.contains("table([\"") {
            let fields = status["capture"]["accepted_field_outcomes"][0]["fields"]
                .as_array()
                .unwrap();
            assert!(
                fields.iter().all(|f| f["status"] == "indeterminate"
                    && f["reason"] == "output-shape-indeterminate"),
                "{query_body}: {fields:?}"
            );
        }
    }
}
