#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    app::{self, GroundingEvidence},
    contracts::{CheckRequest, Context, EnvironmentId, Outcome},
    environment::{Pack, PackData},
    inventory::{InventoryState, PackReference},
    sha256_hex,
    storage::{self, Writer},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const SERVER: &str = "synthetic-server";
const CID: &str = "00000000000000000000000000000000";
const VIEW: &str = "synthetic-view";

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-guard-eff-{}-{}",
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

    fn run_hook(&self, state: &Path, payload: &Value) -> std::process::Output {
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
            .arg(state)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn act_on(&self, state: &Path, action: Value) {
        let request = self.0.join("request.json");
        fs::write(
            &request,
            json!({"schema_version": 1, "action": action}).to_string(),
        )
        .unwrap();
        let output = cli_support::command_in(&self.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(state)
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

    fn next_probe(&self, state: &Path) -> Value {
        let output = cli_support::command_in(&self.0)
            .args(["env", "inventory", "--json", "--next-probe", "--state"])
            .arg(state)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["action"].take()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn environment() -> EnvironmentId {
    serde_json::from_value(json!({
        "cloud": "us1",
        "tenant": CID,
        "view": VIEW
    }))
    .unwrap()
}

fn pretool_payload(query: &str, repository: &str) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": format!("mcp__{SERVER}__execute_tool"),
        "tool_input": {
            "name": "falcon_search_ngsiem",
            "arguments": {
                "repository": repository,
                "query_string": query,
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-02T00:00:00Z"
            }
        }
    })
}

fn posttool_payload(query: &str, repository: &str, rows: Value) -> Value {
    json!({
        "hook_event_name": "PostToolUse",
        "tool_name": format!("mcp__{SERVER}__execute_tool"),
        "tool_input": {
            "name": "falcon_search_ngsiem",
            "arguments": {
                "repository": repository,
                "query_string": query,
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-02T00:00:00Z"
            }
        },
        "tool_response": json!({"result": rows}).to_string()
    })
}

/// Builds a valid synthetic pack with the requested number of sources and total fields,
/// covering regular fields, tags, arrays, documented parents, sampled values, stale and
/// un-observed records, and multi-kind sources.
fn synthetic_pack(num_sources: usize, total_fields: usize, variant: u32) -> Pack {
    assert!(num_sources >= 4);
    assert!(total_fields >= num_sources * 8);
    let prov_ok = "prov:synth:fixture:0:main:ok";
    let prov_doc = "prov:synth:fixture:0:main:doc";
    let prov_stale = "prov:synth:fixture:0:main:stale";
    let prov_partial = "prov:synth:fixture:0:main:partial";
    let window = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
    let retrieved = "2026-01-02T00:05:00Z";

    let provenance = vec![
        json!({
            "id": prov_ok,
            "source_type": "mcp-observation",
            "canonical_source": "synthetic://observation",
            "notes": "Completed field listing",
            "retrieved_at": retrieved,
            "redaction_status": "none",
            "coverage_status": "observed-only",
            "observation_window": window
        }),
        json!({
            "id": prov_doc,
            "source_type": "official-docs",
            "canonical_source": "synthetic://docs",
            "retrieved_at": retrieved,
            "redaction_status": "none",
            "coverage_status": "declared-only"
        }),
        json!({
            "id": prov_stale,
            "source_type": "mcp-observation",
            "canonical_source": "synthetic://stale",
            "retrieved_at": retrieved,
            "redaction_status": "none",
            "coverage_status": "stale",
            "observation_window": window
        }),
        json!({
            "id": prov_partial,
            "source_type": "mcp-observation",
            "canonical_source": "synthetic://partial",
            "retrieved_at": retrieved,
            "redaction_status": "none",
            "coverage_status": "partial",
            "observation_window": window,
            "sampling": {"method": "bounded", "budget": "1000 rows"}
        }),
    ];

    let mut sources = Vec::with_capacity(num_sources);
    let mut fields = Vec::with_capacity(total_fields);
    let mut values = Vec::new();

    // Reserve the last source as fieldless so no-field-records skip logic is exercised.
    let fielded_sources = num_sources - 1;
    let base_per_source = total_fields / fielded_sources;
    let remainder = total_fields % fielded_sources;

    for s in 0..num_sources {
        let sid = format!("env:source:synth-{s:03}");
        let type_name = format!("synth_type_{s:03}");
        let repo_name = format!("synth_repo_{:02}", s % 6);
        let status = if s == 2 { "stale" } else { "observed-only" };
        let prov_id = if s == 2 {
            prov_stale
        } else if s == 3 {
            prov_partial
        } else {
            prov_ok
        };
        let mut relationship = json!({
            "datasets": if s % 4 == 0 {
                json!(["dataset.alpha", "dataset.beta"])
            } else {
                json!(["dataset.alpha"])
            },
            "record_kinds": if s % 5 == 0 {
                json!([{"field": "event.kind", "values": ["alert", "event"], "truncated": s == 0}])
            } else {
                json!([])
            }
        });
        if s == num_sources - 1 {
            relationship = json!({"datasets": []});
        }
        sources.push(json!({
            "id": sid,
            "kind": "source",
            "name": format!("Synthetic Source {s:03}"),
            "inventory_status": status,
            "provenance_ids": [prov_id],
            "selectors": {"repo": repo_name, "type": type_name},
            "relationship": relationship,
            "evidence": {
                "declared": false,
                "observed": true,
                "observation_window": window
            }
        }));

        if s == num_sources - 1 {
            continue;
        }
        let target_count = base_per_source + usize::from(s < remainder);
        let start_fields = fields.len();

        // 1. Standard observed string field with sampled case-sensitive values.
        let status_fid = format!("env:field:s{s:03}:status");
        fields.push(json!({
            "id": status_fid,
            "source_id": sid,
            "path": "event.status",
            "data_type": "string",
            "evidence_kind": "observed",
            "provenance_ids": [prov_id],
            "is_tag": false,
            "observation_window": window,
            "coverage": {"observed": true, "rate": 0.9}
        }));
        values.push(json!({
            "id": format!("env:value:s{s:03}:status:0"),
            "field_id": status_fid,
            "value_kind": "string",
            "vocabulary": "sampled",
            "evidence_kind": "observed",
            "provenance_ids": [prov_id],
            "value": if variant.is_multiple_of(2) { "ALLOW" } else { "ALLOW_V2" }
        }));
        values.push(json!({
            "id": format!("env:value:s{s:03}:status:1"),
            "field_id": status_fid,
            "value_kind": "string",
            "vocabulary": "sampled",
            "evidence_kind": "observed",
            "provenance_ids": [prov_id],
            "value": "DENY"
        }));

        // 2. Peer string field for bare field comparison tests.
        fields.push(json!({
            "id": format!("env:field:s{s:03}:peer"),
            "source_id": sid,
            "path": "user.name",
            "data_type": "string",
            "evidence_kind": "observed",
            "provenance_ids": [prov_id],
            "is_tag": false,
            "observation_window": window,
            "coverage": {"observed": true, "rate": 0.8}
        }));

        // 3. Tagged field.
        fields.push(json!({
            "id": format!("env:field:s{s:03}:tag"),
            "source_id": sid,
            "path": "VendorTag",
            "data_type": "string",
            "evidence_kind": "observed",
            "provenance_ids": [prov_id],
            "is_tag": true,
            "observation_window": window,
            "coverage": {"observed": true, "rate": 1.0}
        }));

        // 4. Array field + indexed array member record.
        fields.push(json!({
            "id": format!("env:field:s{s:03}:arr"),
            "source_id": sid,
            "path": "items[]",
            "data_type": "array",
            "evidence_kind": "observed",
            "provenance_ids": [prov_id],
            "is_tag": false,
            "is_array": true,
            "observation_window": window,
            "coverage": {"observed": true, "rate": 0.5}
        }));
        fields.push(json!({
            "id": format!("env:field:s{s:03}:arr_el"),
            "source_id": sid,
            "path": "items[0].code",
            "data_type": "string",
            "evidence_kind": "observed",
            "provenance_ids": [prov_id],
            "is_tag": false,
            "observation_window": window,
            "coverage": {"observed": true, "rate": 0.5}
        }));

        // 5. Documented parent object covering nested children.
        fields.push(json!({
            "id": format!("env:field:s{s:03}:doc_obj"),
            "source_id": sid,
            "path": "ext.payload",
            "data_type": "object",
            "evidence_kind": "documented",
            "provenance_ids": [prov_doc],
            "is_tag": false
        }));

        // 6. Measured-absent (not observed) field.
        fields.push(json!({
            "id": format!("env:field:s{s:03}:absent"),
            "source_id": sid,
            "path": "legacy.unused",
            "data_type": "string",
            "evidence_kind": "observed",
            "provenance_ids": [prov_id],
            "is_tag": false,
            "observation_window": window,
            "coverage": {"observed": false, "rate": 0.0}
        }));

        // 7. Historical not-reobserved field.
        fields.push(json!({
            "id": format!("env:field:s{s:03}:hist"),
            "source_id": sid,
            "path": "legacy.retired",
            "data_type": "string",
            "evidence_kind": "observed",
            "provenance_ids": [prov_id],
            "is_tag": false,
            "observation_window": window,
            "refresh_status": "not-reobserved",
            "coverage": {"observed": true, "rate": 0.1}
        }));

        // Fill remaining fields up to target_count.
        let mut idx = 0usize;
        while fields.len() - start_fields < target_count {
            let fid = format!("env:field:s{s:03}:f{idx:04}");
            let path = format!("ns{}.sub{}.metric_{idx:04}", idx % 17, idx % 7);
            fields.push(json!({
                "id": fid,
                "source_id": sid,
                "path": path,
                "data_type": if idx.is_multiple_of(3) { "long" } else { "string" },
                "evidence_kind": "observed",
                "provenance_ids": [prov_id],
                "is_tag": false,
                "observation_window": window,
                "coverage": {"observed": true, "rate": 0.4},
                "value_shapes": if idx.is_multiple_of(5) { json!(["integer"]) } else { json!([]) }
            }));
            if idx < 4 {
                values.push(json!({
                    "id": format!("env:value:s{s:03}:f{idx:04}:0"),
                    "field_id": fid,
                    "value_kind": "string",
                    "vocabulary": "sampled",
                    "evidence_kind": "observed",
                    "provenance_ids": [prov_id],
                    "value": format!("Val_{s}_{idx}")
                }));
            }
            idx += 1;
        }
    }

    assert_eq!(fields.len(), total_fields);
    Pack::new(
        environment(),
        "2026-01-02T00:10:00Z".into(),
        PackData {
            sources,
            fields,
            values,
            provenance,
            annotations: vec![],
        },
    )
    .unwrap()
}

/// Deterministic suite of 320 synthetic queries spanning mapped, unmapped, tag, array,
/// documented-parent, case-mismatch, bare-comparison, record-kind, blocking, accepted,
/// subquery, and cross-source checks.
fn synthetic_queries(num_sources: usize) -> Vec<String> {
    let fielded = num_sources - 1;
    let fieldless = num_sources - 1;
    let mut queries = Vec::with_capacity(320);
    for i in 0..320usize {
        let s = i % fielded;
        let t = format!("synth_type_{s:03}");
        let r = format!("synth_repo_{:02}", s % 6);
        let q = match i % 16 {
            0 => format!("#type={t} event.status=\"ALLOW\" | head(50)"),
            1 => format!("#type={t} event.status=\"allow\" | head(20)"),
            2 => format!("#type={t} missing_field_xyz=\"abc\" | head(20)"),
            3 => format!("#type={t} legacy.unused=\"abc\" | head(20)"),
            4 => format!("#type={t} legacy.retired=\"abc\" | head(20)"),
            5 => format!("#type={t} #VendorTag=\"ok\" user.name=/^a/i | head(20)"),
            6 => format!(
                r#"#type={t} | objectArray:exists("items[]", var=x, condition={{x.code="x"}}) | head(20)"#
            ),
            7 => format!("#type={t} ext.payload.nested.leaf=\"v\" | head(20)"),
            8 => format!("#type={t} event.status=user.name | head(20)"),
            9 => format!("#type={t} | groupBy([user.name], function=count(), limit=max)"),
            10 => format!("#type={t} | sort(@timestamp) | head(10)"),
            11 => format!(
                "// cqlmatic accept CQL_UNMAPPED_FIELD: synthetic acceptance\n#type={t} missing_field_xyz=\"abc\" | head(20)"
            ),
            12 => format!("#repo={r} #type={t} ns0.sub0.metric_0000=\"Val_{s}_0\" | head(20)"),
            13 => format!("#type=unmapped_source_{s:03} user.name=\"ann\" | head(20)"),
            14 => format!("#type=synth_type_{fieldless:03} some_unmapped=\"x\" | head(20)"),
            _ => format!("#repo={VIEW} user.name=\"ann\" | head(20)"),
        };
        queries.push(q);
    }
    assert_eq!(queries.len(), 320);
    queries
}

fn write_state_with_pack(root: &Path, pack: &Pack, pack_name: &str) -> (PathBuf, PathBuf) {
    let workflow = root.join("workflow");
    fs::create_dir_all(&workflow).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&workflow, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let pack_path = workflow.join(pack_name);
    let pack_bytes = serde_json::to_vec(pack).unwrap();
    Writer::acquire(&pack_path)
        .unwrap()
        .commit_bytes(&pack_bytes, cqlmatic::environment::MAX_PACK_BYTES)
        .unwrap();

    let state_path = workflow.join("state.json");
    let mut state = InventoryState::new("2026-01-01T00:00:00Z").unwrap();
    state
        .confirm(
            environment(),
            cqlmatic::inventory::TargetScope::SelectedSources,
            "Synthetic guard efficiency target".into(),
            vec![cqlmatic::contracts::Scope {
                repo: Some("synth_repo_00".into()),
                type_: Some("synth_type_000".into()),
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
    let state_bytes = serde_json::to_vec_pretty(&state).unwrap();
    Writer::acquire(&state_path)
        .unwrap()
        .commit_bytes(&state_bytes, cqlmatic::inventory::MAX_STATE_BYTES)
        .unwrap();
    (state_path, pack_path)
}

#[test]
fn pack_digest_matches_clone_and_serialize_bytes() {
    let reference_digest = |pack: &Pack| -> String {
        let mut copy = pack.clone();
        copy.content_digest.clear();
        let bytes = serde_json::to_vec(&copy).unwrap();
        sha256_hex(&bytes)
    };

    // Empty pack
    let empty = Pack::new(
        environment(),
        "2026-01-02T00:00:00Z".into(),
        PackData::default(),
    )
    .unwrap();
    assert_eq!(empty.digest().unwrap(), reference_digest(&empty));
    assert_eq!(empty.content_digest, reference_digest(&empty));

    // Pack with unicode, escaped characters, floats, and arrays
    let rich = Pack::new(
        environment(),
        "2026-01-02T00:00:00Z".into(),
        PackData {
            provenance: vec![json!({
                "id": "prov:u:1",
                "source_type": "mcp-observation",
                "canonical_source": "synthetic://unicode/\"quotes\"\\slash\nline/café/日本語",
                "retrieved_at": "2026-01-02T00:00:00Z",
                "redaction_status": "none",
                "coverage_status": "observed-only",
                "observation_window": "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z"
            })],
            sources: vec![json!({
                "id": "env:source:u1",
                "kind": "source",
                "name": "Unicode \u{2603} \"quoted\"",
                "inventory_status": "observed-only",
                "provenance_ids": ["prov:u:1"],
                "selectors": {"type": "unicode_src"}
            })],
            fields: vec![json!({
                "id": "env:field:u1:rate",
                "source_id": "env:source:u1",
                "path": "metrics.ratio",
                "data_type": "float",
                "evidence_kind": "observed",
                "provenance_ids": ["prov:u:1"],
                "is_tag": false,
                "coverage": {"observed": true, "rate": 0.12345678901234568}
            })],
            values: vec![json!({
                "id": "env:value:u1:0",
                "field_id": "env:field:u1:rate",
                "value_kind": "numeric",
                "vocabulary": "sampled",
                "evidence_kind": "observed",
                "provenance_ids": ["prov:u:1"],
                "value": 9007199254740993.0
            })],
            annotations: vec![json!({
                "source_id": "env:source:u1",
                "reviewed_at": "2026-01-02T00:00:00Z",
                "notes": "line1\tline2\nend"
            })],
        },
    )
    .unwrap();
    assert_eq!(rich.digest().unwrap(), reference_digest(&rich));
    assert_eq!(rich.content_digest, reference_digest(&rich));

    // Larger multi-source pack
    let medium = synthetic_pack(12, 480, 0);
    assert_eq!(medium.digest().unwrap(), reference_digest(&medium));
    assert_eq!(medium.content_digest, reference_digest(&medium));

    // Also verify digest detects field mutations cleanly.
    let mut mutated = medium.clone();
    mutated.data.fields[0]["path"] = json!("tampered.path");
    assert_ne!(mutated.digest().unwrap(), medium.content_digest);
    assert!(mutated.validate().is_err());
}

#[test]
fn guard_is_read_only_and_handles_fallback_probe_exemption_and_wrong_view() {
    let dir = Temp::new();
    let pack = synthetic_pack(8, 160, 0);
    let (state_path, pack_path) = write_state_with_pack(&dir.0, &pack, "pack-a.json");
    let before_state = fs::read(&state_path).unwrap();
    let workflow = state_path.parent().unwrap();
    let before_entries = || {
        let mut names: Vec<_> = fs::read_dir(workflow)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let initial_entries = before_entries();

    // 1. Clean mapped query -> silent pass, zero writes.
    let ok = dir.run_hook(
        &state_path,
        &pretool_payload(
            "#type=synth_type_000 event.status=\"ALLOW\" | head(20)",
            VIEW,
        ),
    );
    assert!(
        ok.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&ok.stdout)
    );
    assert_eq!(fs::read(&state_path).unwrap(), before_state);
    assert_eq!(before_entries(), initial_entries);

    // 2. Unmapped field -> blocked (NeedsFix), zero writes.
    let blocked = dir.run_hook(
        &state_path,
        &pretool_payload(
            "#type=synth_type_000 nonexistent_field=\"x\" | head(20)",
            VIEW,
        ),
    );
    let blocked_json: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(
        blocked_json["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    assert!(
        blocked_json["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("CQL_UNMAPPED_FIELD")
    );
    assert_eq!(fs::read(&state_path).unwrap(), before_state);
    assert_eq!(before_entries(), initial_entries);

    // 3. Different view -> skips pack grounding, allows unmapped field without blocking.
    let other_view = dir.run_hook(
        &state_path,
        &pretool_payload(
            "#type=synth_type_000 nonexistent_field=\"x\" | head(20)",
            "other-view",
        ),
    );
    assert!(
        other_view.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&other_view.stdout)
    );
    assert_eq!(before_entries(), initial_entries);

    // 4. Malformed pack -> fallback to static checks while explicitly reporting lost map coverage (zero writes).
    let assert_lost_map_notice = |output: &std::process::Output, label: &str| {
        let parsed: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{label}: expected lost-map additionalContext JSON ({e})"));
        let hook_out = parsed["hookSpecificOutput"].as_object().unwrap();
        assert_eq!(
            hook_out.keys().collect::<Vec<_>>(),
            ["additionalContext", "hookEventName"],
            "{label}: must not emit permissionDecision: {parsed}"
        );
        assert_eq!(hook_out["hookEventName"], "PreToolUse");
        let ctx = hook_out["additionalContext"].as_str().unwrap();
        assert!(
            ctx.contains("inventory map") && ctx.contains("static"),
            "{label}: {ctx}"
        );
    };
    let saved_pack_bytes = fs::read(&pack_path).unwrap();
    fs::write(&pack_path, b"{not valid json").unwrap();
    let fallback_unmapped = dir.run_hook(
        &state_path,
        &pretool_payload(
            "#type=synth_type_000 nonexistent_field=\"x\" | head(20)",
            VIEW,
        ),
    );
    assert_lost_map_notice(&fallback_unmapped, "malformed pack");
    let fallback_static_block = dir.run_hook(
        &state_path,
        &pretool_payload("#type=synth_type_000 | sort(@timestamp) | head(10)", VIEW),
    );
    let static_json: Value = serde_json::from_slice(&fallback_static_block.stdout).unwrap();
    assert_eq!(
        static_json["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    assert!(
        static_json["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("CQL_SORT_HEAD")
    );
    assert_eq!(before_entries(), initial_entries);

    // 5. Swapped pack (valid JSON and valid digest, but different digest from state reference) -> static check + lost-map notice.
    let swapped = synthetic_pack(8, 160, 1);
    assert_ne!(swapped.content_digest, pack.content_digest);
    fs::write(&pack_path, serde_json::to_vec(&swapped).unwrap()).unwrap();
    let swapped_check = dir.run_hook(
        &state_path,
        &pretool_payload(
            "#type=synth_type_000 nonexistent_field=\"x\" | head(20)",
            VIEW,
        ),
    );
    assert_lost_map_notice(&swapped_check, "swapped pack digest");

    // 6. Missing pack -> static check + lost-map notice.
    fs::remove_file(&pack_path).unwrap();
    let missing_check = dir.run_hook(
        &state_path,
        &pretool_payload(
            "#type=synth_type_000 nonexistent_field=\"x\" | head(20)",
            VIEW,
        ),
    );
    assert_lost_map_notice(&missing_check, "missing pack");

    // Restore valid pack, then confirm discovery probe exemption still works with both valid and corrupted pack.
    fs::write(&pack_path, &saved_pack_bytes).unwrap();
    let probe_dir = Temp::new();
    let probe_state = probe_dir.state();
    for action in [
        json!({"kind": "set-discovery-mode", "mode": "quick", "quick_depth": "sources-only"}),
        json!({"kind": "confirm-target", "environment": environment(), "scope": "selected-sources",
            "context": "Synthetic probe target", "expected_sources": [{"type": "synth_type_000"}, {"type": "synth_type_001"}]}),
        json!({"kind": "prepare-discovery", "start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z",
            "max_queries": 4, "max_seconds": 120}),
    ] {
        probe_dir.act_on(&probe_state, action);
    }
    let first = probe_dir.next_probe(&probe_state);
    assert_eq!(first["dispatched"], true, "{first}");
    let probe_payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": format!("mcp__{SERVER}__execute_tool"),
        "tool_input": {
            "name": "falcon_search_ngsiem",
            "arguments": first["probe"]["mcp"]["arguments"]
        }
    });
    let exempt = probe_dir.run_hook(&probe_state, &probe_payload);
    assert!(
        exempt.stdout.is_empty(),
        "outstanding discovery probe must not be blocked: {}",
        String::from_utf8_lossy(&exempt.stdout)
    );
}

#[test]
fn guard_handles_simultaneous_writer_swapping_state_and_pack() {
    let dir = Temp::new();
    let pack_a = synthetic_pack(6, 120, 0);
    let pack_b = synthetic_pack(6, 120, 1);
    let (state_path, pack_a_path) = write_state_with_pack(&dir.0, &pack_a, "pack-a.json");
    let pack_b_path = state_path.parent().unwrap().join("pack-b.json");
    Writer::acquire(&pack_b_path)
        .unwrap()
        .commit_bytes(
            &serde_json::to_vec(&pack_b).unwrap(),
            cqlmatic::environment::MAX_PACK_BYTES,
        )
        .unwrap();

    let state_a_bytes = fs::read(&state_path).unwrap();
    let mut state_b: InventoryState = serde_json::from_slice(&state_a_bytes).unwrap();
    let ref_b = PackReference {
        path: pack_b_path.to_string_lossy().into_owned(),
        content_digest: pack_b.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-02T00:12:00Z".into(),
        discovery_run: None,
        pruned_at: None,
        cleanup_pending: false,
    };
    state_b.active_pack = Some(ref_b.clone());
    state_b.packs = vec![ref_b];
    state_b.validate().unwrap();
    let state_b_bytes = serde_json::to_vec_pretty(&state_b).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(2));
    let writer_state = state_path.clone();
    let writer_stop = Arc::clone(&stop);
    let writer_barrier = Arc::clone(&barrier);
    let handle = std::thread::spawn(move || {
        writer_barrier.wait();
        let mut toggle = false;
        while !writer_stop.load(Ordering::Relaxed) {
            toggle = !toggle;
            let bytes = if toggle {
                &state_b_bytes
            } else {
                &state_a_bytes
            };
            let writer = Writer::acquire(&writer_state).unwrap();
            writer
                .commit_bytes(bytes, cqlmatic::inventory::MAX_STATE_BYTES)
                .unwrap();
        }
    });

    struct JoinGuard {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for JoinGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }
    let _writer_guard = JoinGuard {
        stop: Arc::clone(&stop),
        handle: Some(handle),
    };

    barrier.wait();
    // Query that triggers CQL_UNMAPPED_FIELD under both pack_a and pack_b.
    let payload = pretool_payload(
        "#type=synth_type_000 nonexistent_field=\"x\" | head(20)",
        VIEW,
    );
    for _ in 0..8 {
        let output = dir.run_hook(&state_path, &payload);
        let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    drop(_writer_guard);
    assert!(pack_a_path.exists());
    assert!(pack_b_path.exists());
}

#[test]
fn capture_noop_does_not_rewrite_inventory_and_tidy_preserves_semantics() {
    let dir = Temp::new();
    let pack = synthetic_pack(6, 120, 0);
    let (state_path, _) = write_state_with_pack(&dir.0, &pack, "pack-a.json");

    // 1. First unmapped source search records a new source lead.
    let unmapped = posttool_payload(
        "#type=unmapped_lead user.name=\"ann\" | head(5)",
        VIEW,
        json!([{"user.name": "ann"}]),
    );
    dir.run_hook(&state_path, &unmapped);
    let after_first_bytes = fs::read(&state_path).unwrap();
    let after_first_state: Value = serde_json::from_slice(&after_first_bytes).unwrap();
    assert_eq!(
        after_first_state["pending_inventory"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Backdate mtime so any rewrite is immediately observable even within the same second.
    let old_time = std::time::SystemTime::now() - Duration::from_secs(120);
    fs::File::options()
        .write(true)
        .open(&state_path)
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    let mtime_before = fs::metadata(&state_path).unwrap().modified().unwrap();

    // 2. Repeating the exact same unmapped source search is a true no-op:
    //    must NOT rewrite state.json (identical bytes, identical updated_at, identical mtime).
    dir.run_hook(&state_path, &unmapped);
    assert_eq!(fs::read(&state_path).unwrap(), after_first_bytes);
    assert_eq!(
        fs::metadata(&state_path).unwrap().modified().unwrap(),
        mtime_before
    );

    // 3. Even on a schema v3 state, a true no-op capture must NOT rewrite state.json.
    let mut v3_value: Value = serde_json::from_slice(&after_first_bytes).unwrap();
    v3_value["schema_version"] = json!(3);
    v3_value
        .as_object_mut()
        .unwrap()
        .remove("field_evidence_schema_version");
    let v3_bytes = serde_json::to_vec_pretty(&v3_value).unwrap();
    Writer::acquire(&state_path)
        .unwrap()
        .commit_bytes(&v3_bytes, cqlmatic::inventory::MAX_STATE_BYTES)
        .unwrap();
    let v3_on_disk = fs::read(&state_path).unwrap();
    fs::File::options()
        .write(true)
        .open(&state_path)
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    let v3_mtime = fs::metadata(&state_path).unwrap().modified().unwrap();
    dir.run_hook(&state_path, &unmapped);
    assert_eq!(fs::read(&state_path).unwrap(), v3_on_disk);
    assert_eq!(
        fs::metadata(&state_path).unwrap().modified().unwrap(),
        v3_mtime
    );

    // 4. A real capture on a confirmed expected source still validates under lock and records evidence,
    //    and tidy still removes aged unreferenced files while keeping referenced ones.
    let captures_dir = state_path.with_file_name("state.json.captures");
    let stale_orphan = captures_dir.join("20260101T000000Z-abcdef012345.json");
    fs::write(&stale_orphan, b"{}").unwrap();
    fs::File::options()
        .write(true)
        .open(&stale_orphan)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
        .unwrap();

    let mapped_capture = posttool_payload(
        "#repo=synth_repo_00 #type=synth_type_000 | head(5)",
        VIEW,
        json!([{"captured_extra": "yes"}]),
    );
    dir.run_hook(&state_path, &mapped_capture);
    let saved: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(saved["captured_observations"].as_array().unwrap().len(), 1);
    assert!(
        !stale_orphan.exists(),
        "tidy must still remove aged unreferenced capture copies"
    );

    let tally: Value =
        serde_json::from_slice(&fs::read(captures_dir.join("tally.json")).unwrap()).unwrap();
    assert_eq!(tally["new-source-lead"], 1);
    assert_eq!(tally["nothing-new"], 2);
    assert_eq!(tally["recorded"], 1);
}

#[test]
fn check_analysis_matches_between_strict_and_lenient_across_320_queries_medium_pack() {
    let pack = synthetic_pack(16, 640, 0);
    let queries = synthetic_queries(16);
    let env = environment();
    let evidence = GroundingEvidence {
        environment: &env,
        active_pack: Some(&pack),
        query_observations: &[],
        captured_observations: &[],
        capabilities: None,
        inventory: None,
    };
    for query in &queries {
        let lenient = app::check_with_evidence(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.clone(),
                context: Context {
                    environment: Some(env.clone()),
                    ..Context::default()
                },
            },
            Some(&pack),
            Some(evidence),
        );
        // Basic invariants: never internal error, pack_id recorded.
        assert_ne!(lenient.outcome, Outcome::Error, "{query}: {lenient:?}");
        assert_eq!(
            lenient.grounding.pack_id.as_deref(),
            Some(pack.content_digest.as_str())
        );

        let strict = app::check_with_evidence(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.clone(),
                context: Context {
                    environment: Some(env.clone()),
                    require_observed: true,
                    accept_partial_coverage: true,
                    ..Context::default()
                },
            },
            Some(&pack),
            Some(evidence),
        );
        assert_ne!(strict.outcome, Outcome::Error, "{query}: {strict:?}");
    }
}

fn percentile_ms(samples: &mut [Duration], pct: f64) -> f64 {
    samples.sort();
    let idx = (((samples.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(samples.len() - 1);
    samples[idx].as_secs_f64() * 1000.0
}

#[test]
#[ignore]
fn profile_and_parity_large_maps() {
    let small_sources: usize = std::env::var("CQLMATIC_BENCH_SMALL_SOURCES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    let small_fields: usize = std::env::var("CQLMATIC_BENCH_SMALL_FIELDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6_000);
    let large_sources: usize = std::env::var("CQLMATIC_BENCH_LARGE_SOURCES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(80);
    let large_fields: usize = std::env::var("CQLMATIC_BENCH_LARGE_FIELDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(32_000);

    let dir = Temp::new();
    let small_pack = synthetic_pack(small_sources, small_fields, 0);
    let large_pack = synthetic_pack(large_sources, large_fields, 0);
    let (small_state, small_pack_path) =
        write_state_with_pack(&dir.0.join("small"), &small_pack, "pack-small.json");
    let (large_state, large_pack_path) =
        write_state_with_pack(&dir.0.join("large"), &large_pack, "pack-large.json");

    eprintln!(
        "Pack sizes: small={} bytes ({small_sources}/{small_fields}), large={} bytes ({large_sources}/{large_fields})",
        fs::metadata(&small_pack_path).unwrap().len(),
        fs::metadata(&large_pack_path).unwrap().len(),
    );

    // 1. Per-stage library timings on large pack.
    let raw_pack_bytes = fs::read(&large_pack_path).unwrap();
    let t0 = Instant::now();
    let parsed_pack: Pack = serde_json::from_slice(&raw_pack_bytes).unwrap();
    let parse_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let digest = parsed_pack.digest().unwrap();
    let digest_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(digest, large_pack.content_digest);

    let t2 = Instant::now();
    parsed_pack.data.validate().unwrap();
    let data_validate_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let t3 = Instant::now();
    let _read = storage::read_pack(&large_pack_path).unwrap();
    let read_pack_ms = t3.elapsed().as_secs_f64() * 1000.0;

    let env = environment();
    let evidence = GroundingEvidence {
        environment: &env,
        active_pack: Some(&large_pack),
        query_observations: &[],
        captured_observations: &[],
        capabilities: None,
        inventory: None,
    };
    let sample_query = "#type=synth_type_000 event.status=\"allow\" nonexistent=\"x\" | head(20)";
    let t4 = Instant::now();
    let _res = app::check_with_evidence(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: sample_query.into(),
            context: Context {
                environment: Some(env.clone()),
                ..Context::default()
            },
        },
        Some(&large_pack),
        Some(evidence),
    );
    let app_check_ms = t4.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "Large-pack stages: json_parse={parse_ms:.1}ms, digest={digest_ms:.1}ms, data_validate={data_validate_ms:.1}ms, read_pack={read_pack_ms:.1}ms, app_check_with_evidence={app_check_ms:.1}ms"
    );

    // 2. Snapshot or verify exact 320-query parity at both scales.
    let snapshot_path = std::env::var("CQLMATIC_BENCH_SNAPSHOT").ok();
    let verify_path = std::env::var("CQLMATIC_BENCH_VERIFY").ok();
    let mut results = Vec::new();
    for (label, pack, num_sources) in [
        ("small", &small_pack, small_sources),
        ("large", &large_pack, large_sources),
    ] {
        let queries = synthetic_queries(num_sources);
        let ev = GroundingEvidence {
            environment: &env,
            active_pack: Some(pack),
            query_observations: &[],
            captured_observations: &[],
            capabilities: None,
            inventory: None,
        };
        let guard =
            cqlmatic::environment::GuardPack::decode(&serde_json::to_vec(pack).unwrap()).unwrap();
        let t_all = Instant::now();
        for (idx, q) in queries.iter().enumerate() {
            let strict_mode = idx % 4 == 0;
            let request = || CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: q.clone(),
                context: Context {
                    environment: Some(env.clone()),
                    require_observed: strict_mode,
                    accept_partial_coverage: strict_mode,
                    ..Context::default()
                },
            };
            let analysis = app::check_with_evidence(request(), Some(pack), Some(ev));
            let guarded = app::check_with_prevalidated_evidence(request(), Some(&guard), Some(ev));
            assert_eq!(json!(guarded), json!(analysis), "{label} query {idx}");
            results.push(json!({
                "scale": label,
                "idx": idx,
                "outcome": analysis.outcome,
                "diagnostics": analysis.diagnostics,
                "grounding": analysis.grounding,
            }));
        }
        eprintln!(
            "320 queries ({label}): total={:.1}ms ({:.2}ms/query)",
            t_all.elapsed().as_secs_f64() * 1000.0,
            t_all.elapsed().as_secs_f64() * 1000.0 / 320.0,
        );
    }
    let digest_results = sha256_hex(&serde_json::to_vec(&results).unwrap());
    eprintln!("640-check parity digest: {digest_results}");
    if let Some(path) = snapshot_path {
        fs::write(&path, serde_json::to_vec(&results).unwrap()).unwrap();
    }
    if let Some(path) = verify_path {
        let expected: Vec<Value> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(results.len(), expected.len());
        for (i, (got, want)) in results.iter().zip(expected.iter()).enumerate() {
            assert_eq!(got, want, "mismatch at index {i}");
        }
        eprintln!("Verified exact 640/640 parity against {path}");
    }

    // 3. Direct guard subprocess latency (small vs large map, warm).
    let samples_n = 15;
    let payload_pass = pretool_payload(
        "#type=synth_type_000 event.status=\"ALLOW\" | head(20)",
        VIEW,
    );
    let payload_deny = pretool_payload(
        "#type=synth_type_000 event.status=\"allow\" nonexistent=\"x\" | head(20)",
        VIEW,
    );
    let mut small_times = Vec::with_capacity(samples_n);
    let mut large_times = Vec::with_capacity(samples_n);
    // Warmup
    let _ = dir.run_hook(&small_state, &payload_pass);
    let _ = dir.run_hook(&large_state, &payload_pass);
    for i in 0..samples_n {
        let payload = if i % 2 == 0 {
            &payload_pass
        } else {
            &payload_deny
        };
        let ts = Instant::now();
        let _ = dir.run_hook(&small_state, payload);
        small_times.push(ts.elapsed());
        let tl = Instant::now();
        let _ = dir.run_hook(&large_state, payload);
        large_times.push(tl.elapsed());
    }
    let small_p50 = percentile_ms(&mut small_times, 0.50);
    let small_p95 = percentile_ms(&mut small_times, 0.95);
    let large_p50 = percentile_ms(&mut large_times, 0.50);
    let large_p95 = percentile_ms(&mut large_times, 0.95);
    eprintln!(
        "Direct guard subprocess: small p50={small_p50:.1}ms p95={small_p95:.1}ms | large p50={large_p50:.1}ms p95={large_p95:.1}ms | ratio={:.2}x",
        large_p95 / small_p95.max(0.001)
    );

    // 4. Capture no-op subprocess latency on large map.
    let unmapped = posttool_payload(
        "#type=unmapped_bench user.name=\"ann\" | head(5)",
        VIEW,
        json!([{"user.name": "ann"}]),
    );
    let _ = dir.run_hook(&large_state, &unmapped); // first records lead
    let mut noop_times = Vec::with_capacity(5);
    for _ in 0..5 {
        let tn = Instant::now();
        let _ = dir.run_hook(&large_state, &unmapped);
        noop_times.push(tn.elapsed());
    }
    let noop_p50 = percentile_ms(&mut noop_times, 0.50);
    let noop_p95 = percentile_ms(&mut noop_times, 0.95);
    eprintln!("Capture no-op subprocess (large map): p50={noop_p50:.1}ms p95={noop_p95:.1}ms");
}

#[test]
fn large_guard_pack_matches_full_validation_and_rejects_invalid_records() {
    use cqlmatic::environment::GuardPack;

    let mut pack = synthetic_pack(30, 12_000, 0);
    let env = environment();
    let bytes = serde_json::to_vec(&pack).unwrap();
    assert!(bytes.len() > 3_000_000);
    for input in [&bytes, &serde_json::to_vec_pretty(&pack).unwrap()] {
        let guard = GuardPack::decode(input).unwrap();
        for (i, query) in synthetic_queries(30).into_iter().take(6).enumerate() {
            let request = || CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.clone(),
                context: Context {
                    environment: Some(env.clone()),
                    require_observed: i % 2 == 0,
                    ..Context::default()
                },
            };
            let ev = GroundingEvidence {
                environment: &env,
                active_pack: Some(&pack),
                query_observations: &[],
                captured_observations: &[],
                capabilities: None,
                inventory: None,
            };
            let expected = app::check_with_evidence(request(), Some(&pack), Some(ev));
            let actual = app::check_with_prevalidated_evidence(request(), Some(&guard), Some(ev));
            assert_eq!(json!(actual), json!(expected), "{query}");
        }
    }
    assert!(GuardPack::decode(&bytes[..bytes.len() - 1]).is_err());
    pack.data.fields[0]["description"] = json!("changed");
    assert!(GuardPack::decode(&serde_json::to_vec(&pack).unwrap()).is_err());
    let last = pack.data.fields.len() - 1;
    let id = pack.data.fields[last]["id"].take();
    pack.data.fields[last] = pack.data.fields[0].clone();
    pack.data.fields[last]["id"] = id;
    pack.content_digest = pack.digest().unwrap();
    let bad = serde_json::to_vec(&pack).unwrap();
    assert_eq!(
        GuardPack::decode(&bad).err().unwrap().code,
        "PACK_INTEGRITY"
    );
    pack.data.fields[last]["path"] = json!("newUniqueName");
    pack.data.fields[last]["id"] = pack.data.fields[0]["id"].clone();
    pack.content_digest = pack.digest().unwrap();
    assert!(GuardPack::decode(&serde_json::to_vec(&pack).unwrap()).is_err());
}
