#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::EnvironmentId,
    environment::{Pack, PackData},
    inventory::{InventoryState, PackReference, TargetScope},
    storage::Writer,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

const SERVER: &str = "synthetic-server";
const VIEW: &str = "synthetic-view";
const CID: &str = "00000000000000000000000000000000";
const EVENT_FORMAT: &str = "cqlmatic-guard-events-v1";
const SORT_HEAD: &str =
    "#type=synthetic | groupBy([alpha_field], limit=max) | sort(_count) | head(3)";
const INVALID_QUERY: &str = "#type=synthetic | join({#type=other})";

struct Temp(PathBuf);

impl Temp {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-guard-rel-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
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

    fn run_guard(
        &self,
        client: &str,
        server: &str,
        state: Option<&Path>,
        payload: &[u8],
    ) -> Output {
        let mut cmd = cli_support::command_in(&self.0);
        cmd.args(["env", "capture", "--client", client, "--server", server]);
        if let Some(state) = state {
            cmd.arg("--state").arg(state);
        }
        run_stdin(&mut cmd, payload)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_stdin(cmd: &mut Command, payload: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(payload);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(
        output.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_ascii(), "{output:?}");
    output
}

fn parse_hook_output(output: &Output) -> Option<Value> {
    (!output.stdout.is_empty()).then(|| serde_json::from_slice(&output.stdout).unwrap())
}

fn assert_additional_context_only(answer: Option<Value>) -> String {
    let answer = answer.expect("expected additionalContext notice");
    let map = answer["hookSpecificOutput"]
        .as_object()
        .expect("hookSpecificOutput object");
    assert_eq!(
        map.keys().collect::<Vec<_>>(),
        ["additionalContext", "hookEventName"],
        "must not emit a permissionDecision: {answer}"
    );
    assert_eq!(map["hookEventName"], "PreToolUse");
    map["additionalContext"].as_str().unwrap().to_owned()
}

fn assert_denied(answer: Option<Value>) -> String {
    let answer = answer.expect("expected denial");
    let map = answer["hookSpecificOutput"]
        .as_object()
        .expect("hookSpecificOutput object");
    assert_eq!(
        map.keys().collect::<Vec<_>>(),
        [
            "hookEventName",
            "permissionDecision",
            "permissionDecisionReason"
        ],
        "{answer}"
    );
    assert_eq!(map["hookEventName"], "PreToolUse");
    assert_eq!(map["permissionDecision"], "deny");
    map["permissionDecisionReason"].as_str().unwrap().to_owned()
}

fn pre_search(client: &str, server: &str, gateway: bool, repository: &str, query: &str) -> Value {
    let token = if client == "codex" {
        server.replace('-', "_")
    } else {
        server.to_owned()
    };
    let search_args = json!({
        "repository": repository,
        "query_string": query,
        "start": "2026-01-01T00:00:00Z",
        "end": "2026-01-02T00:00:00Z"
    });
    let (tool_name, tool_input) = if gateway {
        (
            format!("mcp__{token}__execute_tool"),
            json!({"name": "falcon_search_ngsiem", "arguments": search_args}),
        )
    } else {
        (format!("mcp__{token}__falcon_search_ngsiem"), search_args)
    };
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": "synthetic-session",
        "tool_use_id": "synthetic-call",
        "tool_name": tool_name,
        "tool_input": tool_input
    })
}

fn post_search(mut payload: Value, phase: &str, session: &str, call: &str) -> Value {
    payload["hook_event_name"] = json!(phase);
    payload["session_id"] = json!(session);
    payload["tool_use_id"] = json!(call);
    if phase == "PostToolUse" {
        payload["tool_response"] = json!({"result": [{"alpha_field": "ok"}]})
            .to_string()
            .into();
    } else {
        payload["error"] = json!("Synthetic tool failure");
    }
    payload
}

fn environment() -> EnvironmentId {
    serde_json::from_value(json!({
        "cloud": "us1",
        "tenant": CID,
        "view": VIEW
    }))
    .unwrap()
}

fn write_state_with_pack(dir: &Temp) -> (PathBuf, PathBuf) {
    let workflow = dir.0.join("workflow");
    fs::create_dir_all(&workflow).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&workflow, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let pack = Pack::new(
        environment(),
        "2026-01-02T00:10:00Z".into(),
        PackData {
            provenance: vec![json!({
                "id": "prov:synth:fixture:0:main:ok",
                "source_type": "mcp-observation",
                "canonical_source": "synthetic://observation",
                "notes": "Completed field listing",
                "retrieved_at": "2026-01-02T00:05:00Z",
                "redaction_status": "none",
                "coverage_status": "observed-only",
                "observation_window": "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z"
            })],
            sources: vec![json!({
                "id": "env:source:synthetic",
                "kind": "source",
                "name": "synthetic",
                "inventory_status": "observed-only",
                "provenance_ids": ["prov:synth:fixture:0:main:ok"],
                "selectors": {"type": "synthetic"},
                "evidence": {"observed": true}
            })],
            fields: vec![json!({
                "id": "env:field:synthetic:alpha",
                "source_id": "env:source:synthetic",
                "path": "alpha_field",
                "data_type": "string",
                "evidence_kind": "observed",
                "provenance_ids": ["prov:synth:fixture:0:main:ok"],
                "is_tag": false,
                "coverage": {"observed": true}
            })],
            values: vec![],
            annotations: vec![],
        },
    )
    .unwrap();
    let pack_path = workflow.join("pack.json");
    Writer::acquire(&pack_path)
        .unwrap()
        .commit_bytes(
            &serde_json::to_vec(&pack).unwrap(),
            cqlmatic::environment::MAX_PACK_BYTES,
        )
        .unwrap();

    let state_path = dir.state();
    let mut state = InventoryState::new("2026-01-01T00:00:00Z").unwrap();
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic guard reliability target".into(),
            vec![cqlmatic::contracts::Scope {
                repo: None,
                type_: Some("synthetic".into()),
                event: None,
            }],
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    let reference = PackReference {
        path: pack_path.to_string_lossy().into_owned(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-02T00:11:00Z".into(),
        discovery_run: None,
        pruned_at: None,
        cleanup_pending: false,
    };
    state.active_pack = Some(reference.clone());
    state.packs.push(reference);
    state.validate().unwrap();
    Writer::acquire(&state_path)
        .unwrap()
        .commit_bytes(
            &serde_json::to_vec_pretty(&state).unwrap(),
            cqlmatic::inventory::MAX_STATE_BYTES,
        )
        .unwrap();
    (state_path, pack_path)
}

fn snapshot_tree(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            if path.is_dir() {
                stack.push(path);
                out.push((rel, Vec::new()));
            } else if path.is_file() {
                out.push((rel, fs::read(&path).unwrap()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn invalid_state_path_preserves_static_blocks_and_reports_lost_map_coverage() {
    let dir = Temp::new("invalid-state");
    let state_dir = dir.0.join("state-as-directory");
    fs::create_dir_all(&state_dir).unwrap();
    let root_path = PathBuf::from(if cfg!(windows) { r"C:\" } else { "/" });

    for client in ["claude-code", "codex"] {
        for gateway in [false, true] {
            for bad_state in [state_dir.as_path(), root_path.as_path()] {
                // Static blocking warning MUST STILL deny (not bypassed by invalid state path!).
                let blocked = parse_hook_output(
                    &dir.run_guard(
                        client,
                        SERVER,
                        Some(bad_state),
                        pre_search(client, SERVER, gateway, VIEW, SORT_HEAD)
                            .to_string()
                            .as_bytes(),
                    ),
                );
                let reason = assert_denied(blocked);
                assert!(reason.contains("CQL_SORT_HEAD"), "{reason}");
                assert!(
                    reason.contains("could not be loaded") && reason.contains("static"),
                    "denial should also note lost map coverage: {reason}"
                );

                // Clean static query MUST report lost map coverage via additionalContext with no permissionDecision.
                let clean = parse_hook_output(
                    &dir.run_guard(
                        client,
                        SERVER,
                        Some(bad_state),
                        pre_search(
                            client,
                            SERVER,
                            gateway,
                            VIEW,
                            "#type=synthetic alpha_field=\"ok\" | head(10)",
                        )
                        .to_string()
                        .as_bytes(),
                    ),
                );
                let ctx = assert_additional_context_only(clean);
                assert!(
                    ctx.contains("inventory map") && ctx.contains("static"),
                    "{ctx}"
                );
                assert!(
                    !ctx.contains(&state_dir.display().to_string()),
                    "notice must stay redacted: {ctx}"
                );

                // Syntax/validation error MUST preserve the error AND identify lost map coverage.
                let invalid = parse_hook_output(
                    &dir.run_guard(
                        client,
                        SERVER,
                        Some(bad_state),
                        pre_search(client, SERVER, gateway, VIEW, INVALID_QUERY)
                            .to_string()
                            .as_bytes(),
                    ),
                );
                let invalid_ctx = assert_additional_context_only(invalid);
                assert!(
                    invalid_ctx.contains("CQL_ARGUMENT_REQUIRED"),
                    "{invalid_ctx}"
                );
                assert!(invalid_ctx.contains("inventory map"), "{invalid_ctx}");

                // Accepted blocking warning MUST preserve the acceptance note AND identify lost map coverage.
                let accepted_query = format!(
                    "{SORT_HEAD}\n// cqlmatic accept CQL_SORT_HEAD: top three groups are acceptable here"
                );
                let accepted = parse_hook_output(
                    &dir.run_guard(
                        client,
                        SERVER,
                        Some(bad_state),
                        pre_search(client, SERVER, gateway, VIEW, &accepted_query)
                            .to_string()
                            .as_bytes(),
                    ),
                );
                let accepted_ctx = assert_additional_context_only(accepted);
                assert!(
                    accepted_ctx
                        .contains("Accepted blocking warnings in this query: CQL_SORT_HEAD"),
                    "{accepted_ctx}"
                );
                assert!(accepted_ctx.contains("inventory map"), "{accepted_ctx}");

                // Advisory issue MUST preserve the advisory AND identify lost map coverage.
                let advisory = parse_hook_output(
                    &dir.run_guard(
                        client,
                        SERVER,
                        Some(bad_state),
                        pre_search(
                            client,
                            SERVER,
                            gateway,
                            VIEW,
                            "#type=synthetic | groupBy([alpha_field])",
                        )
                        .to_string()
                        .as_bytes(),
                    ),
                );
                let advisory_ctx = assert_additional_context_only(advisory);
                assert!(advisory_ctx.contains("CQL_GROUPBY_LIMIT"), "{advisory_ctx}");
                assert!(advisory_ctx.contains("inventory map"), "{advisory_ctx}");

                // Unrelated call MUST remain completely silent even with invalid state path.
                let mut unrelated = pre_search(client, "other-server", gateway, VIEW, SORT_HEAD);
                assert_eq!(
                    parse_hook_output(&dir.run_guard(
                        client,
                        SERVER,
                        Some(bad_state),
                        unrelated.to_string().as_bytes(),
                    )),
                    None
                );
                unrelated = pre_search(client, SERVER, false, VIEW, SORT_HEAD);
                unrelated["tool_name"] = json!("Bash");
                assert_eq!(
                    parse_hook_output(&dir.run_guard(
                        client,
                        SERVER,
                        Some(bad_state),
                        unrelated.to_string().as_bytes(),
                    )),
                    None
                );
            }
        }
    }

    // Unresolvable default state (no HOME / XDG_DATA_HOME / LOCALAPPDATA) must still run static checks.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
    for key in cli_support::PROFILE_DIR_VARS {
        cmd.env_remove(key);
    }
    for key in cli_support::REMOVED_OVERRIDE_VARS {
        cmd.env_remove(key);
    }
    cmd.args([
        "env",
        "capture",
        "--client",
        "claude-code",
        "--server",
        SERVER,
    ]);
    let blocked = parse_hook_output(&run_stdin(
        &mut cmd,
        pre_search("claude-code", SERVER, true, VIEW, SORT_HEAD)
            .to_string()
            .as_bytes(),
    ));
    let reason = assert_denied(blocked);
    assert!(reason.contains("CQL_SORT_HEAD"), "{reason}");
}

#[test]
fn corrupt_state_and_pack_report_lost_coverage_while_packless_and_wrong_view_stay_quiet() {
    let dir = Temp::new("corrupt-state-pack");
    let missing_state = dir.state();

    // 1. Intentional packless use (missing state file) stays quiet on clean query.
    assert_eq!(
        parse_hook_output(
            &dir.run_guard(
                "claude-code",
                SERVER,
                Some(&missing_state),
                pre_search(
                    "claude-code",
                    SERVER,
                    false,
                    VIEW,
                    "#type=synthetic alpha_field=\"ok\" | head(5)"
                )
                .to_string()
                .as_bytes(),
            )
        ),
        None
    );

    // 2. Valid state + valid pack: clean pass quiet, unmapped field denied, syntax error has no lost-map note.
    let (state_path, pack_path) = write_state_with_pack(&dir);
    let before = snapshot_tree(&dir.0);
    assert_eq!(
        parse_hook_output(
            &dir.run_guard(
                "claude-code",
                SERVER,
                Some(&state_path),
                pre_search(
                    "claude-code",
                    SERVER,
                    false,
                    VIEW,
                    "#type=synthetic alpha_field=\"ok\" | head(5)"
                )
                .to_string()
                .as_bytes(),
            )
        ),
        None
    );
    let denied = assert_denied(parse_hook_output(
        &dir.run_guard(
            "claude-code",
            SERVER,
            Some(&state_path),
            pre_search(
                "claude-code",
                SERVER,
                false,
                VIEW,
                "#type=synthetic unmapped_field=\"ok\" | head(5)",
            )
            .to_string()
            .as_bytes(),
        ),
    ));
    assert!(denied.contains("CQL_UNMAPPED_FIELD"), "{denied}");
    assert!(!denied.contains("could not be loaded"), "{denied}");

    // Parse error with healthy pack must NOT emit a false lost-map notice.
    let parse_err = assert_additional_context_only(parse_hook_output(
        &dir.run_guard(
            "claude-code",
            SERVER,
            Some(&state_path),
            pre_search(
                "claude-code",
                SERVER,
                false,
                VIEW,
                "#type=synthetic | head(5",
            )
            .to_string()
            .as_bytes(),
        ),
    ));
    assert!(parse_err.contains("CQL_SYNTAX"), "{parse_err}");
    assert!(
        !parse_err.contains("inventory map"),
        "healthy pack must not report lost map coverage on parse error: {parse_err}"
    );
    assert_eq!(snapshot_tree(&dir.0), before);

    // 3. Corrupt active pack on matching view -> reports lost map coverage, preserves static blocks;
    //    wrong view stays quiet!
    let saved_pack = fs::read(&pack_path).unwrap();
    fs::write(&pack_path, b"{corrupt").unwrap();
    let corrupt_pack_clean = assert_additional_context_only(parse_hook_output(
        &dir.run_guard(
            "claude-code",
            SERVER,
            Some(&state_path),
            pre_search(
                "claude-code",
                SERVER,
                false,
                VIEW,
                "#type=synthetic unmapped_field=\"ok\" | head(5)",
            )
            .to_string()
            .as_bytes(),
        ),
    ));
    assert!(
        corrupt_pack_clean.contains("inventory map") && corrupt_pack_clean.contains("static"),
        "{corrupt_pack_clean}"
    );
    let corrupt_pack_parse_err = assert_additional_context_only(parse_hook_output(
        &dir.run_guard(
            "claude-code",
            SERVER,
            Some(&state_path),
            pre_search(
                "claude-code",
                SERVER,
                false,
                VIEW,
                "#type=synthetic | head(5",
            )
            .to_string()
            .as_bytes(),
        ),
    ));
    assert!(
        corrupt_pack_parse_err.contains("CQL_SYNTAX"),
        "{corrupt_pack_parse_err}"
    );
    assert!(
        corrupt_pack_parse_err.contains("inventory map"),
        "{corrupt_pack_parse_err}"
    );
    // Wrong view does not use this map -> stays quiet even when pack is corrupt.
    assert_eq!(
        parse_hook_output(
            &dir.run_guard(
                "codex",
                SERVER,
                Some(&state_path),
                pre_search(
                    "codex",
                    SERVER,
                    true,
                    "other-view",
                    "#type=synthetic unmapped_field=\"ok\" | head(5)"
                )
                .to_string()
                .as_bytes(),
            )
        ),
        None
    );
    fs::write(&pack_path, saved_pack).unwrap();

    // 4. Corrupt state.json -> reports lost map coverage and keeps static denials; writes nothing.
    fs::write(&state_path, b"{").unwrap();
    let corrupt_before = snapshot_tree(&dir.0);
    let corrupt_state_ctx = assert_additional_context_only(parse_hook_output(
        &dir.run_guard(
            "claude-code",
            SERVER,
            Some(&state_path),
            pre_search(
                "claude-code",
                SERVER,
                false,
                VIEW,
                "#type=synthetic alpha_field=\"ok\" | head(5)",
            )
            .to_string()
            .as_bytes(),
        ),
    ));
    assert!(
        corrupt_state_ctx.contains("inventory map") && corrupt_state_ctx.contains("static"),
        "{corrupt_state_ctx}"
    );
    let corrupt_state_deny = assert_denied(parse_hook_output(
        &dir.run_guard(
            "claude-code",
            SERVER,
            Some(&state_path),
            pre_search("claude-code", SERVER, false, VIEW, SORT_HEAD)
                .to_string()
                .as_bytes(),
        ),
    ));
    assert!(
        corrupt_state_deny.contains("CQL_SORT_HEAD"),
        "{corrupt_state_deny}"
    );
    assert_eq!(snapshot_tree(&dir.0), corrupt_before);

    // 5. Symlink state path on Unix -> non-regular state is unreadable, preserves static blocks
    //    and reports lost map coverage.
    #[cfg(unix)]
    {
        let link_state = dir.0.join("workflow/link-state.json");
        std::os::unix::fs::symlink(&state_path, &link_state).unwrap();
        let sym_deny = assert_denied(parse_hook_output(
            &dir.run_guard(
                "claude-code",
                SERVER,
                Some(&link_state),
                pre_search("claude-code", SERVER, false, VIEW, SORT_HEAD)
                    .to_string()
                    .as_bytes(),
            ),
        ));
        assert!(sym_deny.contains("CQL_SORT_HEAD"), "{sym_deny}");
        let sym_ctx = assert_additional_context_only(parse_hook_output(
            &dir.run_guard(
                "claude-code",
                SERVER,
                Some(&link_state),
                pre_search(
                    "claude-code",
                    SERVER,
                    false,
                    VIEW,
                    "#type=synthetic alpha_field=\"ok\" | head(5)",
                )
                .to_string()
                .as_bytes(),
            ),
        ));
        assert!(
            sym_ctx.contains("inventory map") && sym_ctx.contains("static"),
            "{sym_ctx}"
        );
    }

    // 6. Discovery probe exemption remains quiet even when the active pack is corrupted.
    let probe_dir = Temp::new("probe-corrupt-pack");
    let (probe_state, probe_pack) = write_state_with_pack(&probe_dir);
    let act = |action: Value| {
        let req = probe_dir.0.join("req.json");
        fs::write(
            &req,
            json!({"schema_version": 1, "action": action}).to_string(),
        )
        .unwrap();
        let out = cli_support::command_in(&probe_dir.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(&probe_state)
            .arg("--request")
            .arg(&req)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    act(json!({
        "kind": "prepare-discovery",
        "start": "2026-01-01T00:00:00Z",
        "end": "2026-01-02T00:00:00Z",
        "max_queries": 4,
        "max_seconds": 120
    }));
    let next_out = cli_support::command_in(&probe_dir.0)
        .args(["env", "inventory", "--json", "--next-probe", "--state"])
        .arg(&probe_state)
        .output()
        .unwrap();
    assert!(next_out.status.success(), "{next_out:?}");
    let next_json: Value = serde_json::from_slice(&next_out.stdout).unwrap();
    assert_eq!(next_json["action"]["dispatched"], true, "{next_json}");
    let probe_args = next_json["action"]["probe"]["mcp"]["arguments"].clone();
    // Corrupt the bound active pack while the discovery probe is outstanding.
    fs::write(&probe_pack, b"{corrupt").unwrap();
    let probe_payload = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "synthetic-session",
        "tool_use_id": "synthetic-probe",
        "tool_name": format!("mcp__{SERVER}__execute_tool"),
        "tool_input": {
            "name": "falcon_search_ngsiem",
            "arguments": probe_args
        }
    });
    assert_eq!(
        parse_hook_output(&probe_dir.run_guard(
            "claude-code",
            SERVER,
            Some(&probe_state),
            probe_payload.to_string().as_bytes(),
        )),
        None,
        "matched discovery probe must stay exempt and quiet even with a corrupt active pack"
    );
}

#[test]
fn guard_health_never_infers_complete_from_headerless_passthrough_or_incomplete_logs() {
    let dir = Temp::new("health-coverage");
    let tool = format!("mcp__{SERVER}__falcon_search_ngsiem");
    let args = json!({
        "repository": VIEW,
        "query_string": "#type=synthetic | head(5)",
        "start": "2026-01-01T00:00:00Z",
        "end": "2026-01-02T00:00:00Z"
    });

    // 1. Headerless JSONL with only versioned records must never claim complete coverage.
    let headerless = dir.0.join("headerless.jsonl");
    let headerless_body = [
        json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "event": "tool_call",
            "session_id": "s1",
            "call_id": "c1",
            "timestamp": "2026-01-01T00:01:00Z",
            "tool_name": tool,
            "arguments": args,
            "executed": true
        })
        .to_string(),
        json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "event": "guard_outcome",
            "session_id": "s1",
            "call_id": "c1",
            "timestamp": "2026-01-01T00:01:00Z",
            "tool_name": tool,
            "arguments": args,
            "outcome": "advisory"
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";
    fs::write(&headerless, headerless_body).unwrap();
    let out = cli_support::command_in(&dir.0)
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
        .arg(&headerless)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["source"]["log_incomplete"], true, "{report}");
    assert_ne!(report["coverage"]["status"], "complete", "{report}");
    assert_eq!(
        report["coverage"]["can_determine_all_missed_checks"], false,
        "{report}"
    );

    // 2. Pass-through scope with 0 executed calls must never claim complete guard coverage.
    let empty_pt = dir.0.join("empty-passthrough.json");
    fs::write(
        &empty_pt,
        json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "pass-through",
            "hook_scope": "pass-through",
            "events": []
        })
        .to_string(),
    )
    .unwrap();
    let out = cli_support::command_in(&dir.0)
        .args(["status", "--json", "--state"])
        .arg(dir.state())
        .arg("--guard-events")
        .arg(&empty_pt)
        .args(["--guard-client", "pass-through"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let pt: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_ne!(pt["guard_health"]["coverage"]["status"], "complete", "{pt}");
    assert_eq!(
        pt["guard_health"]["coverage"]["can_determine_all_missed_checks"], false,
        "{pt}"
    );

    // 3. Non-executed search call without guard denial must not claim complete coverage.
    let non_exec = dir.0.join("non-exec.json");
    fs::write(
        &non_exec,
        json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "hook_scope": "paired-hooks",
            "events": [{
                "event": "tool_call",
                "session_id": "s1",
                "call_id": "c-cancel",
                "timestamp": "2026-01-01T00:02:00Z",
                "tool_name": tool,
                "arguments": args,
                "executed": false
            }]
        })
        .to_string(),
    )
    .unwrap();
    let out = cli_support::command_in(&dir.0)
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
        .arg(&non_exec)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["unknowns"]["non_executed_without_guard_deny"], 1);
    assert_ne!(report["coverage"]["status"], "complete", "{report}");
    assert_eq!(
        report["coverage"]["can_determine_all_missed_checks"], false,
        "{report}"
    );

    // 4. silent_pass_observable=true cannot remain true when explicit unknown outcomes occurred;
    //    brief view must separate explicit_unknown_executed_calls from actual failures.
    let unknown_obs = dir.0.join("unknown-obs.json");
    fs::write(
        &unknown_obs,
        json!({
            "format": EVENT_FORMAT,
            "schema_version": 1,
            "client": "claude-code",
            "hook_scope": "paired-hooks",
            "silent_pass_observable": true,
            "events": [
                {
                    "event": "tool_call",
                    "session_id": "s1",
                    "call_id": "c-unk",
                    "timestamp": "2026-01-01T00:03:00Z",
                    "tool_name": tool,
                    "arguments": args,
                    "executed": true
                },
                {
                    "event": "guard_outcome",
                    "session_id": "s1",
                    "call_id": "c-unk",
                    "timestamp": "2026-01-01T00:03:00Z",
                    "tool_name": tool,
                    "arguments": args,
                    "outcome": "unknown"
                },
                {
                    "event": "tool_call",
                    "session_id": "s1",
                    "call_id": "c-fail",
                    "timestamp": "2026-01-01T00:04:00Z",
                    "tool_name": tool,
                    "arguments": args,
                    "executed": true
                },
                {
                    "event": "guard_outcome",
                    "session_id": "s1",
                    "call_id": "c-fail",
                    "timestamp": "2026-01-01T00:04:00Z",
                    "tool_name": tool,
                    "arguments": args,
                    "outcome": "hook_failed"
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let full_out = cli_support::command_in(&dir.0)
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
        .arg(&unknown_obs)
        .output()
        .unwrap();
    assert!(full_out.status.success(), "{full_out:?}");
    let full: Value = serde_json::from_slice(&full_out.stdout).unwrap();
    assert_eq!(full["coverage"]["silent_pass_observable"], false, "{full}");
    assert_eq!(full["coverage"]["status"], "partial", "{full}");
    assert_eq!(full["counts"]["explicit_unknown_executed_calls"], 1);
    assert_eq!(
        full["counts"]["explicit_guard_other_failures"]["hook_failed"],
        1
    );

    let brief_out = cli_support::command_in(&dir.0)
        .args(["status", "--json", "--brief", "--state"])
        .arg(dir.state())
        .arg("--guard-events")
        .arg(&unknown_obs)
        .output()
        .unwrap();
    assert!(brief_out.status.success(), "{brief_out:?}");
    assert!(brief_out.stdout.len() <= 4096);
    let brief: Value = serde_json::from_slice(&brief_out.stdout).unwrap();
    assert_eq!(
        brief["guard_health"]["explicit_guard_other_failures"], 1,
        "{brief}"
    );
    assert_eq!(
        brief["guard_health"]["explicit_unknown_executed_calls"], 1,
        "{brief}"
    );
}

#[test]
fn real_guard_observer_reconciles_end_to_end_with_cqlmatic_and_failure_phase() {
    let python = if cfg!(windows) { "python" } else { "python3" };
    if Command::new(python).arg("--version").output().is_err() {
        return;
    }
    let dir = Temp::new("observer-e2e");
    let observer = Path::new(env!("CARGO_MANIFEST_DIR")).join("integrations/guard_observer.py");
    let events = dir.0.join("observer-events.jsonl");
    let state = dir.state();

    // Initialize Codex observer log with hyphenated server name.
    let init = Command::new(python)
        .arg(&observer)
        .args(["--init"])
        .arg(&events)
        .arg("codex")
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");

    let run_obs = |payload: &Value| -> Output {
        let mut cmd = cli_support::binary_in(python, &dir.0);
        cmd.arg(&observer)
            .arg(&events)
            .arg(env!("CARGO_BIN_EXE_cqlmatic"))
            .args([
                "env", "capture", "--client", "codex", "--server", SERVER, "--state",
            ])
            .arg(&state);
        run_stdin(&mut cmd, payload.to_string().as_bytes())
    };

    // 1. Denied blocking query (direct tool name, Codex underscore normalization).
    let mut deny_pre = pre_search("codex", SERVER, false, VIEW, SORT_HEAD);
    deny_pre["session_id"] = json!("private-sess-1");
    deny_pre["tool_use_id"] = json!("private-call-deny");
    let denied = assert_denied(parse_hook_output(&run_obs(&deny_pre)));
    assert!(denied.contains("CQL_SORT_HEAD"), "{denied}");

    // 2. Clean silent pass -> unknown guard outcome + PostToolUse execution.
    let clean_q = "#type=synthetic | head(5)";
    let mut pass_pre = pre_search("codex", SERVER, true, VIEW, clean_q);
    pass_pre["session_id"] = json!("private-sess-1");
    pass_pre["tool_use_id"] = json!("private-call-pass");
    assert_eq!(parse_hook_output(&run_obs(&pass_pre)), None);
    let pass_post = post_search(
        pre_search("codex", SERVER, true, VIEW, clean_q),
        "PostToolUse",
        "private-sess-1",
        "private-call-pass",
    );
    assert_eq!(parse_hook_output(&run_obs(&pass_post)), None);

    // 3. Advisory query that executes and fails on server -> PostToolUseFailure records execution!
    let adv_q = "#type=synthetic | groupBy([alpha_field])";
    let mut adv_pre = pre_search("codex", SERVER, false, VIEW, adv_q);
    adv_pre["session_id"] = json!("private-sess-1");
    adv_pre["tool_use_id"] = json!("private-call-failphase");
    let adv_ctx = assert_additional_context_only(parse_hook_output(&run_obs(&adv_pre)));
    assert!(adv_ctx.contains("CQL_GROUPBY_LIMIT"), "{adv_ctx}");
    let adv_post_fail = post_search(
        pre_search("codex", SERVER, false, VIEW, adv_q),
        "PostToolUseFailure",
        "private-sess-1",
        "private-call-failphase",
    );
    assert_eq!(parse_hook_output(&run_obs(&adv_post_fail)), None);

    // Reconcile the real observer log through cqlmatic!
    let out = cli_support::command_in(&dir.0)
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
        .arg(&events)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["source"]["log_incomplete"], true, "{report}");
    assert_eq!(report["coverage"]["status"], "partial", "{report}");
    assert_eq!(
        report["coverage"]["can_determine_all_missed_checks"], false,
        "{report}"
    );
    assert_eq!(report["counts"]["blocked_calls"], 1, "{report}");
    assert_eq!(report["counts"]["executed_calls"], 2, "{report}");
    assert_eq!(
        report["counts"]["explicit_guard_outcomes"]["advisory"], 1,
        "{report}"
    );
    assert_eq!(
        report["counts"]["explicit_unknown_executed_calls"], 1,
        "{report}"
    );
    assert_eq!(report["counts"]["explicit_guard_timeouts"], 0, "{report}");
    assert_eq!(
        report["counts"]["explicit_guard_other_failures"]["total"], 0,
        "{report}"
    );
    assert_eq!(report["unknowns"]["unmatched_guard_events"], 0, "{report}");
    assert!(!out.stdout.windows(8).any(|w| w == b"private-"));
}

#[test]
fn search_guard_accepts_correlation_link_after_a_filter() {
    let dir = Temp::new("adjacent-correlation-link");
    let query = "correlate(origin:{kind=origin}, sample:{kind=sample join_id <=> origin.join_id})";
    let payload = pre_search("codex", SERVER, false, VIEW, query).to_string();
    let answer = parse_hook_output(&dir.run_guard("codex", SERVER, None, payload.as_bytes()));
    assert_eq!(answer, None);
}

#[test]
fn guard_advises_on_unused_accepts_and_still_blocks_unanswered_warnings() {
    let dir = Temp::new("unused-accept");
    let state = dir.state();
    for code in ["CQL_UNLISTED_VALUE", "CQL_EXAMPLE_MISSING"] {
        let comment = format!("// cqlmatic accept {code}: expected during sampling");
        let run = |query: &str| {
            let query = format!("{query}\n{comment}");
            parse_hook_output(
                &dir.run_guard(
                    "claude-code",
                    SERVER,
                    Some(&state),
                    pre_search("claude-code", SERVER, false, VIEW, &query)
                        .to_string()
                        .as_bytes(),
                ),
            )
        };
        let notice = assert_additional_context_only(run("kind=sample | count()"));
        assert!(notice.contains("CQL_UNUSED_ACCEPT"), "{notice}");
        let reason = assert_denied(run(SORT_HEAD));
        assert!(reason.contains("CQL_SORT_HEAD"), "{reason}");
    }
}
