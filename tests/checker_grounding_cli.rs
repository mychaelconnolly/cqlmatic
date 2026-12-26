#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Cloud, EnvironmentId, Scope},
    discovery,
    environment::{Pack, PackData},
    inventory::{DiscoveryMode, InventoryState, MAX_STATE_BYTES, PackReference, TargetScope},
    storage::Writer,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Output, Stdio},
};

const SERVER: &str = "synth";

fn env_id() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "synthetic-view".into(),
    }
}

fn write_pack(path: &Path, pack: &Pack) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    Writer::acquire(path).unwrap().commit(pack).unwrap();
}

fn write_inventory(state_path: &Path, pack_path: &Path, pack: &Pack, scopes: Vec<Scope>) {
    write_pack(pack_path, pack);
    let mut state = InventoryState::new("2026-01-01T00:00:00Z").unwrap();
    state.discovery_mode = DiscoveryMode::Quick;
    state
        .confirm(
            env_id(),
            TargetScope::SelectedSources,
            "Synthetic CLI checker regression".into(),
            scopes,
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    let reference = PackReference {
        path: pack_path.to_string_lossy().into_owned(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-02T00:00:00Z".into(),
        discovery_run: None,
        pruned_at: None,
        cleanup_pending: false,
    };
    state.packs.push(reference.clone());
    state.active_pack = Some(reference);
    state.validate().unwrap();
    fs::create_dir_all(state_path.parent().unwrap()).unwrap();
    Writer::acquire(state_path)
        .unwrap()
        .commit_bytes(&serde_json::to_vec(&state).unwrap(), MAX_STATE_BYTES)
        .unwrap();
}

fn run_cli(profile: &cli_support::IsolatedProfile, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut cmd = profile.command();
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn pre_tool_payload(client: &str, repository: &str, query: &str) -> Value {
    let tool_input = json!({
        "repository": repository,
        "query_string": query,
        "start": "2026-01-05T00:00:00Z",
        "end": "2026-01-06T00:00:00Z",
    });
    match client {
        "claude-code" => json!({
            "session_id": "00000000-0000-0000-0000-000000000000",
            "transcript_path": null,
            "cwd": "/",
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"),
            "tool_input": tool_input,
            "tool_use_id": "synthetic-call",
            "mcp_server": {"name": SERVER, "source": "dynamic"},
        }),
        "codex" => json!({
            "session_id": "00000000-0000-0000-0000-000000000000",
            "cwd": "/",
            "hook_event_name": "PreToolUse",
            "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"),
            "tool_input": tool_input,
        }),
        _ => unreachable!(),
    }
}

fn run_guard(
    profile: &cli_support::IsolatedProfile,
    client: &str,
    state_path: &Path,
    query: &str,
) -> Option<Value> {
    let payload = pre_tool_payload(client, "synthetic-view", query);
    let output = run_cli(
        profile,
        &[
            "env",
            "capture",
            "--client",
            client,
            "--server",
            SERVER,
            "--state",
            state_path.to_str().unwrap(),
        ],
        Some(payload.to_string().as_bytes()),
    );
    assert_eq!(output.status.code(), Some(0), "{client}: {output:?}");
    assert!(output.stderr.is_empty(), "{client}: {output:?}");
    (!output.stdout.is_empty()).then(|| serde_json::from_slice(&output.stdout).unwrap())
}

fn pack_with_short_provenance() -> Pack {
    let alpha_id = discovery::source_id(&Scope {
        repo: Some("alpha_repo".into()),
        type_: Some("alpha-json".into()),
        event: None,
    });
    let alpha_key = alpha_id.strip_prefix("env:repo:").unwrap();
    let complete_fieldset = format!("prov:api:20260101T000000Z:{alpha_key}:fieldset:1");
    Pack::new(
        env_id(),
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources: vec![json!({
                "id": alpha_id,
                "kind": "repo",
                "name": "alpha_repo",
                "inventory_status": "observed-only",
                "selectors": {"repo": "alpha_repo", "type": "alpha-json"},
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic", complete_fieldset]
            })],
            fields: vec![json!({
                "id": "env:field:alpha:src.ip",
                "source_id": alpha_id,
                "path": "src.ip",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            })],
            provenance: vec![
                json!({
                    "id": "prov:synthetic",
                    "source_type": "mcp-observation",
                    "canonical_source": "synthetic pack",
                    "retrieved_at": "2026-01-01T00:00:00Z",
                    "redaction_status": "none",
                    "coverage_status": "complete"
                }),
                json!({
                    "id": complete_fieldset,
                    "source_type": "ngsiem-api",
                    "canonical_source": "Falcon NG-SIEM search API",
                    "retrieved_at": "2026-01-01T00:00:00Z",
                    "redaction_status": "none",
                    "coverage_status": "complete"
                }),
                json!({
                    "id": "prov:mcp:extra",
                    "source_type": "mcp-observation",
                    "canonical_source": "synthetic short unlinked proof",
                    "retrieved_at": "2026-01-01T00:01:00Z",
                    "redaction_status": "none",
                    "coverage_status": "observed-only"
                }),
            ],
            ..PackData::default()
        },
    )
    .unwrap()
}

fn pack_with_unscoped_view() -> Pack {
    Pack::new(
        env_id(),
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources: vec![
                json!({
                    "id": "env:repo:alpha",
                    "kind": "repo",
                    "name": "alpha_repo",
                    "inventory_status": "observed-only",
                    "selectors": {"repo": "alpha_repo", "type": "alpha-json"},
                    "evidence": {"observed": true},
                    "provenance_ids": ["prov:synthetic"]
                }),
                json!({
                    "id": "env:view:synthetic-view",
                    "kind": "view",
                    "name": "synthetic-view",
                    "inventory_status": "observed-only",
                    "selectors": {"repo": Value::Null},
                    "evidence": {"observed": true},
                    "provenance_ids": ["prov:synthetic"]
                }),
            ],
            fields: vec![json!({
                "id": "env:field:alpha:src.ip",
                "source_id": "env:repo:alpha",
                "path": "src.ip",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            })],
            provenance: vec![json!({
                "id": "prov:synthetic",
                "source_type": "mcp-observation",
                "canonical_source": "synthetic view pack",
                "retrieved_at": "2026-01-01T00:00:00Z",
                "redaction_status": "none",
                "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap()
}

#[test]
fn short_provenance_cli_brief_jsonl_generate_and_both_guards_do_not_crash() {
    let profile = cli_support::IsolatedProfile::new("short-prov");
    let pack = pack_with_short_provenance();
    let pack_path = profile.path().join("pack.json");
    let state_path = profile.path().join("inventory/state.json");
    write_inventory(
        &state_path,
        &pack_path,
        &pack,
        vec![Scope {
            repo: Some("alpha_repo".into()),
            type_: Some("alpha-json".into()),
            event: None,
        }],
    );

    // check --json and check --json --brief both exit 1 with needs-fix and CQL_UNMAPPED_FIELD.
    for extra in [&[][..], &["--brief"][..]] {
        let mut args = vec![
            "check",
            "#repo=alpha_repo | missing.field=* | count()",
            "--pack",
            pack_path.to_str().unwrap(),
            "--json",
        ];
        args.extend_from_slice(extra);
        let out = run_cli(&profile, &args, None);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["outcome"], "needs-fix", "{parsed}");
        assert!(
            parsed["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "CQL_UNMAPPED_FIELD"),
            "{parsed}"
        );
    }

    // 3-row JSONL batch (ready / needs-fix / ready) completes all 3 rows in both plain and brief modes.
    let batch = [
        json!({"schema_version": 1, "id": "r1", "query": "#repo=alpha_repo | src.ip=* | count()"}),
        json!({"schema_version": 1, "id": "r2", "query": "#repo=alpha_repo | missing.field=* | count()"}),
        json!({"schema_version": 1, "id": "r3", "query": "#repo=alpha_repo | src.ip=\"10.0.0.1\" | count()"}),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");

    for extra in [&[][..], &["--brief"][..]] {
        let mut args = vec!["check", "--jsonl", "--pack", pack_path.to_str().unwrap()];
        args.extend_from_slice(extra);
        let out = run_cli(&profile, &args, Some(batch.as_bytes()));
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        let rows: Vec<Value> = out
            .stdout
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 3, "{args:?}: {rows:?}");
        assert_eq!(rows[0]["outcome"], "ready");
        assert_eq!(rows[1]["outcome"], "needs-fix");
        assert_eq!(rows[2]["outcome"], "ready");
    }

    // generate --plan exits 1 and withholds query instead of crashing.
    let plan = json!({
        "source": {"repo": "alpha_repo"},
        "filters": [{"op": "exists", "field": "missing.field"}],
        "steps": [{"op": "count", "as": "_count"}]
    });
    let plan_path = profile.path().join("plan.json");
    fs::write(&plan_path, plan.to_string()).unwrap();
    let gen_out = run_cli(
        &profile,
        &[
            "generate",
            "--plan",
            plan_path.to_str().unwrap(),
            "--pack",
            pack_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(gen_out.status.code(), Some(1), "{gen_out:?}");
    let gen_json: Value = serde_json::from_slice(&gen_out.stdout).unwrap();
    assert_eq!(gen_json["outcome"], "needs-fix");
    assert!(gen_json["query"].is_null());

    // Both claude-code and codex PreToolUse guards deny unknown field and stay silent on known field.
    for client in ["claude-code", "codex"] {
        let denied = run_guard(
            &profile,
            client,
            &state_path,
            "#repo=alpha_repo | missing.field=* | count()",
        )
        .expect("guard deny");
        assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(
            denied["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("CQL_UNMAPPED_FIELD")
        );

        let allowed = run_guard(
            &profile,
            client,
            &state_path,
            "#repo=alpha_repo | src.ip=* | count()",
        );
        assert_eq!(allowed, None, "{client} known field should stay silent");

        let accepted = run_guard(
            &profile,
            client,
            &state_path,
            "// cqlmatic accept CQL_UNMAPPED_FIELD: intentional unmapped check\n#repo=alpha_repo | missing.field=* | count()",
        )
        .expect("accepted warning emits advisory context");
        assert_eq!(
            accepted["hookSpecificOutput"].get("permissionDecision"),
            None
        );
        assert!(
            accepted["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .contains("CQL_UNMAPPED_FIELD")
        );
    }
}

#[test]
fn unscoped_view_unknown_repo_blocks_check_generate_and_both_guards() {
    let profile = cli_support::IsolatedProfile::new("unscoped-view");
    let pack = pack_with_unscoped_view();
    let pack_path = profile.path().join("pack.json");
    let state_path = profile.path().join("inventory/state.json");
    write_inventory(
        &state_path,
        &pack_path,
        &pack,
        vec![Scope {
            repo: Some("alpha_repo".into()),
            type_: Some("alpha-json".into()),
            event: None,
        }],
    );

    // Built-in @timestamp on unknown repo returns needs-fix + CQL_UNMAPPED_SOURCE, exit 1.
    let chk = run_cli(
        &profile,
        &[
            "check",
            "#repo=missing_repo | select([@timestamp])",
            "--pack",
            pack_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(chk.status.code(), Some(1), "{chk:?}");
    let parsed: Value = serde_json::from_slice(&chk.stdout).unwrap();
    assert_eq!(parsed["outcome"], "needs-fix");
    assert!(
        parsed["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_UNMAPPED_SOURCE"),
        "{parsed}"
    );

    // generate withholds query for unknown repo.
    let plan = json!({
        "source": {"repo": "missing_repo"},
        "filters": [{"op": "exists", "field": "src.ip"}],
        "steps": [{"op": "count", "as": "_count"}]
    });
    let plan_path: PathBuf = profile.path().join("plan.json");
    fs::write(&plan_path, plan.to_string()).unwrap();
    let generated = run_cli(
        &profile,
        &[
            "generate",
            "--plan",
            plan_path.to_str().unwrap(),
            "--pack",
            pack_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(generated.status.code(), Some(1), "{generated:?}");
    let gen_json: Value = serde_json::from_slice(&generated.stdout).unwrap();
    assert_eq!(gen_json["outcome"], "needs-fix");
    assert!(gen_json["query"].is_null());

    // Both claude-code and codex guards deny unknown repo and allow known repo.
    for client in ["claude-code", "codex"] {
        let denied = run_guard(
            &profile,
            client,
            &state_path,
            "#repo=missing_repo | select([@timestamp])",
        )
        .expect("guard deny");
        assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(
            denied["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("CQL_UNMAPPED_SOURCE")
        );
        let new_type = run_guard(
            &profile,
            client,
            &state_path,
            "#repo=alpha_repo #type=new-parser | select([@timestamp])",
        )
        .expect("guard deny");
        let reason = new_type["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap();
        assert!(
            reason.contains("#type is the name of the parser")
                && reason.contains("does not name it: `#repo=alpha_repo`"),
            "{reason}"
        );

        let allowed = run_guard(
            &profile,
            client,
            &state_path,
            "#repo=alpha_repo | select([@timestamp])",
        );
        assert_eq!(allowed, None, "{client} known repo should stay silent");
    }
}

#[test]
fn partial_overlap_and_wide_notices_stay_consistent_across_human_json_brief_jsonl_generate_and_guard()
 {
    let profile = cli_support::IsolatedProfile::new("partial-wide");
    let wide_ds: Vec<String> = (0..120)
        .map(|i| format!("service.dataset.{i:03}"))
        .collect();
    let wide_id = discovery::source_id(&Scope {
        repo: Some("wide_repo".into()),
        ..Scope::default()
    });
    let type_id = discovery::source_id(&Scope {
        type_: Some("shared_type".into()),
        ..Scope::default()
    });
    let pack = Pack::new(
        env_id(),
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources: vec![
                json!({
                    "id": wide_id,
                    "kind": "repo",
                    "name": "wide_repo",
                    "inventory_status": "observed-only",
                    "selectors": {"repo": "wide_repo"},
                    "evidence": {"observed": true},
                    "relationship": {"datasets": wide_ds},
                    "provenance_ids": ["prov:synthetic"]
                }),
                json!({
                    "id": type_id,
                    "kind": "source",
                    "name": "shared_type",
                    "inventory_status": "observed-only",
                    "selectors": {"type": "shared_type"},
                    "evidence": {"observed": true},
                    "relationship": {"datasets": ["unrelated.a", "unrelated.b"]},
                    "provenance_ids": ["prov:synthetic"]
                }),
            ],
            fields: vec![
                json!({
                    "id": "env:field:wide:user",
                    "source_id": wide_id,
                    "path": "user",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "provenance_ids": ["prov:synthetic"]
                }),
                json!({
                    "id": "env:field:type:host",
                    "source_id": type_id,
                    "path": "host",
                    "data_type": "string",
                    "is_tag": false,
                    "evidence_kind": "observed",
                    "coverage": {"observed": true},
                    "provenance_ids": ["prov:synthetic"]
                }),
            ],
            provenance: vec![json!({
                "id": "prov:synthetic",
                "source_type": "mcp-observation",
                "canonical_source": "synthetic wide pack",
                "retrieved_at": "2026-01-01T00:00:00Z",
                "redaction_status": "none",
                "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap();
    let pack_path = profile.path().join("pack.json");
    let state_path = profile.path().join("inventory/state.json");
    write_inventory(
        &state_path,
        &pack_path,
        &pack,
        vec![
            Scope {
                repo: Some("wide_repo".into()),
                ..Scope::default()
            },
            Scope {
                type_: Some("shared_type".into()),
                ..Scope::default()
            },
        ],
    );

    // 1. Human output on wide_repo stays compact (no 3 KB wall of datasets, no unrelated.a).
    let human = run_cli(
        &profile,
        &[
            "check",
            "#repo=wide_repo | user=* | count()",
            "--pack",
            pack_path.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        stderr.len() < 1_024,
        "human stderr too long ({}): {stderr}",
        stderr.len()
    );
    assert!(!stderr.contains("unrelated.a"), "{stderr}");
    assert!(stderr.contains("CQL_RECORD_KIND_NOTICE"), "{stderr}");

    // 2. Brief JSON on wide_repo stays <= 4 KiB and preserves full visible_count=120 from basis.
    let brief = run_cli(
        &profile,
        &[
            "check",
            "#repo=wide_repo | user=* | count()",
            "--pack",
            pack_path.to_str().unwrap(),
            "--json",
            "--brief",
        ],
        None,
    );
    assert_eq!(brief.status.code(), Some(0), "{brief:?}");
    assert!(
        brief.stdout.len() <= 4_096,
        "brief len={}",
        brief.stdout.len()
    );
    let brief_json: Value = serde_json::from_slice(&brief.stdout).unwrap();
    assert_eq!(brief_json["record_kinds"][0]["visible_count"], 120);
    assert_eq!(brief_json["record_kinds"][0]["omitted_count"], 115);

    // 3. Partial overlap (#repo=missing_repo) emits CQL_PARTIAL_SOURCE_MATCH across human, JSON,
    //    brief, JSONL, generate, and causes NO guard denial.
    let partial_q = "#repo=missing_repo | select([@timestamp])";
    let p_human = run_cli(
        &profile,
        &["check", partial_q, "--pack", pack_path.to_str().unwrap()],
        None,
    );
    assert_eq!(p_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&p_human.stderr).contains("CQL_PARTIAL_SOURCE_MATCH"));

    for extra in [&[][..], &["--brief"][..]] {
        let mut args = vec![
            "check",
            partial_q,
            "--pack",
            pack_path.to_str().unwrap(),
            "--json",
        ];
        args.extend_from_slice(extra);
        let out = run_cli(&profile, &args, None);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["outcome"], "ready");
        assert!(
            v["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "CQL_PARTIAL_SOURCE_MATCH" && d["severity"] == "info"),
            "{v}"
        );
    }

    for client in ["claude-code", "codex"] {
        assert_eq!(
            run_guard(&profile, client, &state_path, partial_q),
            None,
            "possible overlap alone must not trigger guard denial"
        );
    }

    let plan = json!({
        "source": {"repo": "missing_repo"},
        "filters": [],
        "steps": [{"op": "count", "as": "_count"}]
    });
    let plan_path = profile.path().join("partial-plan.json");
    fs::write(&plan_path, plan.to_string()).unwrap();
    let generated = run_cli(
        &profile,
        &[
            "generate",
            "--plan",
            plan_path.to_str().unwrap(),
            "--pack",
            pack_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(generated.status.code(), Some(0), "{generated:?}");
    let gen_json: Value = serde_json::from_slice(&generated.stdout).unwrap();
    assert_eq!(gen_json["outcome"], "ready");
    assert!(gen_json["query"].is_string());
    assert!(
        gen_json["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_PARTIAL_SOURCE_MATCH" && d["severity"] == "info"),
        "{gen_json}"
    );
}
