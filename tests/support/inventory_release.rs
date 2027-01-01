use super::*;

const RELEASED_WRITER_ALGORITHM: &str = "bounded-discovery-v8";
const RELEASED_WRITER_KNOWLEDGE_REVISION: &str =
    "68934852af025c8a762ff3787a8316d4e7b7045a63a2d4dc1d8a7613afa68d59";
const RELEASE_0120_KNOWLEDGE_REVISION: &str =
    "7b539e4d1a9e535c1dfa4cd1a6d9996696761647a97607f978d0011c1586ee14";

const RELEASE_PHASES: [&str; 5] = [
    "activated",
    "paused",
    "cancel-requested",
    "cleanup-pending",
    "failed",
];

#[test]
#[ignore = "Set CQLMATIC_V0120_BINARY to the unmodified CQLmatic 0.1.20 executable"]
fn genuine_version_0120_activated_map_survives_a_knowledge_upgrade() {
    let writer = release_binary("CQLMATIC_V0120_BINARY", "0.1.20");
    let reader = current_binary();
    let directory = Temp::new();
    let path = &directory.0;
    setup_with(&writer, path);
    let prepared = prepare(&writer, path, 5);
    let completed = release_answer(&writer, path, &prepared, json!({"result":[{"events":10}]}));
    assert_eq!(completed["action"]["relay"]["status"], "complete");

    let inventory = read(&state(path));
    let active_path = Path::new(inventory["active_pack"]["path"].as_str().unwrap());
    let pack = cqlmatic::storage::read_pack(active_path).unwrap();
    assert_eq!(pack.knowledge_revision, RELEASE_0120_KNOWLEDGE_REVISION);
    assert_eq!(
        pack.content_digest,
        inventory["active_pack"]["content_digest"]
    );
    let retained = snapshot(path);
    let status = cli_support::binary_in(reader, path)
        .args(["status", "--json", "--state"])
        .arg(state(path))
        .output()
        .unwrap();
    assert!(status.status.success(), "{status:?}");
    let checked = cli_support::binary_in(reader, path)
        .args(["check", "--json", "--pack"])
        .arg(active_path)
        .arg("#type=synthetic | count()")
        .output()
        .unwrap();
    assert!(checked.status.success(), "{checked:?}");
    let check: Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(check["outcome"], "ready", "{check:?}");
    unchanged(&retained);

    let prepared = call(
        reader,
        path,
        json!({"kind":"prepare-discovery","start":"2026-01-02T00:00:00Z","end":"2026-01-03T00:00:00Z",
            "max_queries":5,"max_seconds":120}),
    );
    assert_eq!(prepared["action"]["run_index"], 1);
    let completed = answer(reader, path, &prepared, json!({"result":[{"events":20}]}));
    assert_eq!(completed["action"]["relay"]["status"], "complete");
    let updated = read(&state(path));
    let new_pack =
        cqlmatic::storage::read_pack(Path::new(updated["active_pack"]["path"].as_str().unwrap()))
            .unwrap();
    assert_eq!(
        new_pack.knowledge_revision,
        cqlmatic::environment::KNOWLEDGE_REVISION
    );
    assert_eq!(new_pack.data.sources.len(), 1);
    unchanged(&retained[1..]);
}

#[test]
#[ignore = "Set CQLMATIC_PREVIOUS_KNOWLEDGE_BINARY to a build from the same package version and discovery plan with the previous knowledge revision"]
fn same_plan_resumes_across_knowledge_revisions() {
    let writer = release_binary(
        "CQLMATIC_PREVIOUS_KNOWLEDGE_BINARY",
        env!("CARGO_PKG_VERSION"),
    );
    let reader = current_binary();
    let plan_fixture = Temp::new();
    setup_with(reader, &plan_fixture.0);
    prepare(reader, &plan_fixture.0, 5);
    let current_plan = read(&checkpoint(&plan_fixture.0, 0))["discovery_algorithm"].clone();
    assert!(current_plan.is_string());
    for legacy_without_active in [false, true] {
        let dir = Temp::new();
        let path = &dir.0;
        setup_with(&writer, path);
        let request = |start: &str, end: &str| {
            json!({"kind":"prepare-discovery","start":start,"end":end,
                "max_queries":5,"max_seconds":120})
        };
        for (start, end) in [
            ("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"),
            ("2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z"),
        ] {
            let prepared = call(&writer, path, request(start, end));
            let completed =
                release_answer(&writer, path, &prepared, json!({"result":[{"events":10}]}));
            assert_eq!(completed["action"]["relay"]["status"], "complete");
        }
        let mut inventory = read(&state(path));
        let packs: Vec<_> = inventory["packs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let path = PathBuf::from(entry["path"].as_str().unwrap());
                let bytes = fs::read(&path).unwrap();
                let pack: cqlmatic::environment::Pack = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(pack.knowledge_revision, RELEASE_0120_KNOWLEDGE_REVISION);
                assert_eq!(
                    pack.content_digest,
                    entry["content_digest"].as_str().unwrap()
                );
                (path, bytes)
            })
            .collect();
        assert_eq!(packs.len(), 2);
        if legacy_without_active {
            inventory["active_pack"] = Value::Null;
            write(&state(path), &inventory);
        }

        confirm_release_target(&writer, path, true);
        let request = request("2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z");
        let prepared = call(&writer, path, request.clone());
        assert_eq!(prepared["action"]["run_index"], 2);
        let next = release_answer(&writer, path, &prepared, json!({"result":[{"events":10}]}));
        assert_eq!(next["action"]["relay"]["status"], "needs-probes");
        let paused = call(&writer, path, json!({"kind":"pause-discovery"}));
        assert_eq!(paused["action"]["relay"]["status"], "paused");
        let saved = read(&checkpoint(path, 2));
        assert_eq!(
            saved["discovery_algorithm"], current_plan,
            "Use a writer with the reader's discovery plan."
        );
        let next_probe = next["action"]["relay"]["probes"][0]["probe_id"].clone();
        assert_ne!(
            next_probe,
            prepared["action"]["relay"]["probes"][0]["probe_id"]
        );
        assert_eq!(saved["answers"].as_object().unwrap().len(), 1);
        assert!(!saved["session"]["predecessor_sha256"].is_null());
        assert_eq!(
            read(&state(path))["active_pack"].is_null(),
            legacy_without_active
        );

        let status = cli_support::binary_in(reader, path)
            .args(["status", "--json", "--state"])
            .arg(state(path))
            .output()
            .unwrap();
        assert!(status.status.success(), "{status:?}");
        let before = snapshot(path);
        reject(reader, path, request, "INVENTORY_INPUT");
        unchanged(&before);
        let resumed = call(
            reader,
            path,
            json!({"kind":"resume-discovery","run_index":2}),
        );
        assert_eq!(resumed["action"]["relay"]["status"], "needs-probes");
        assert_eq!(
            resumed["action"]["relay"]["probes"][0]["probe_id"],
            next_probe
        );
        let resumed_state = read(&checkpoint(path, 2));
        assert_eq!(resumed_state["answers"], saved["answers"]);
        assert_eq!(resumed_state["request"], saved["request"]);
        assert_eq!(
            resumed_state["session"]["predecessor_sha256"],
            saved["session"]["predecessor_sha256"]
        );

        let before_promotion = fs::read(state(path)).unwrap();
        let completed = answer(reader, path, &resumed, json!({"result":[{"events":20}]}));
        assert_eq!(completed["action"]["relay"]["status"], "complete");
        let inventory = read(&state(path));
        assert_eq!(inventory["discovery_runs"].as_array().unwrap().len(), 3);
        assert_eq!(inventory["discovery_runs"][2]["answered"], 2);
        let active = Path::new(inventory["active_pack"]["path"].as_str().unwrap());
        let pack = cqlmatic::storage::read_pack(active).unwrap();
        assert_eq!(
            pack.knowledge_revision,
            cqlmatic::environment::KNOWLEDGE_REVISION
        );
        assert_eq!(pack.data.sources.len(), 2);
        if legacy_without_active {
            // An interrupted promotion leaves the completed checkpoint and pack on disk.
            fs::write(state(path), before_promotion).unwrap();
            let recovered = call(
                reader,
                path,
                json!({"kind":"resume-discovery","run_index":2}),
            );
            assert_eq!(recovered["action"]["relay"]["status"], "complete");
            assert_eq!(
                recovered["status"]["active_pack"]["content_digest"],
                inventory["active_pack"]["content_digest"]
            );
        }
        unchanged(&packs);
    }
}

fn confirm_release_target(writer: &Path, dir: &Path, two_sources: bool) {
    let sources = if two_sources {
        json!([{"type":"synthetic"},{"type":"synthetic-second"}])
    } else {
        json!([{"type":"synthetic"}])
    };
    call(
        writer,
        dir,
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources","context":"Synthetic discovery target","expected_sources":sources}),
    );
}

fn release_answer(writer: &Path, dir: &Path, prepared: &Value, response: Value) -> Value {
    assert!(prepared["action"]["run_index"].is_number());
    let probe = prepared["action"]["relay"]["probes"][0]["probe_id"].clone();
    assert!(probe.is_string());
    call(
        writer,
        dir,
        json!({"kind":"dispatch-discovery","probe_id":probe}),
    );
    let file = dir.join("release-answer.json");
    write(&file, &response);
    call(
        writer,
        dir,
        json!({"kind":"discovery-step","answers":[{"probe_id":probe,"result_file":file}]}),
    )
}

fn release_fixture(writer: &Path, dir: &Path, phase: &str) -> usize {
    call(
        writer,
        dir,
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}),
    );
    confirm_release_target(writer, dir, false);
    // Every fixture starts with a real completed release pack, including failed histories.
    let baseline = prepare(writer, dir, 4);
    let completed = release_answer(writer, dir, &baseline, json!({"result":[{"events":10}]}));
    assert_eq!(completed["action"]["relay"]["status"], "complete");
    if phase == "failed" {
        confirm_release_target(writer, dir, true);
    }
    // The release refuses a limit below one search per source, so its failed history is a run
    // in which every selected source had no events.
    let prepared = prepare(writer, dir, if phase == "failed" { 2 } else { 5 });
    let index = read(&state(dir))["discovery_runs"]
        .as_array()
        .unwrap()
        .len()
        - 1;
    match phase {
        "activated" | "failed" | "cleanup-pending" => {
            let result = match phase {
                "cleanup-pending" => release_answer(
                    writer,
                    dir,
                    &prepared,
                    json!({"result":[],"error":"Synthetic timeout"}),
                ),
                "failed" => {
                    let quiet = json!({"result":[{"events":0}]});
                    let first = release_answer(writer, dir, &prepared, quiet.clone());
                    assert_eq!(first["action"]["relay"]["status"], "needs-probes");
                    release_answer(writer, dir, &first, quiet)
                }
                _ => release_answer(writer, dir, &prepared, json!({"result":[{"events":10}]})),
            };
            assert_eq!(
                result["action"]["relay"]["status"],
                if phase == "activated" {
                    "complete"
                } else {
                    phase
                }
            );
        }
        "paused" | "cancel-requested" => {
            if phase == "cancel-requested" {
                call(
                    writer,
                    dir,
                    json!({"kind":"dispatch-discovery","probe_id":prepared["action"]["relay"]["probes"][0]["probe_id"]}),
                );
            }
            let result = call(writer, dir, json!({"kind":"pause-discovery"}));
            assert_eq!(result["action"]["relay"]["status"], phase);
        }
        _ => unreachable!(),
    }
    assert_eq!(read(&state(dir))["schema_version"], 4);
    for run in 0..=index {
        let raw = read(&checkpoint(dir, run));
        assert_eq!(raw["producer_version"], PREVIOUS_PRODUCER);
        assert_eq!(raw["discovery_algorithm"], RELEASED_WRITER_ALGORITHM);
        assert_eq!(raw["schema_version"], 3);
        assert!(raw["session"]["inventory_owner"].is_string());
    }
    let retained = read(&checkpoint(dir, index));
    assert_eq!(retained["status"], phase);
    if phase == "failed" {
        assert_eq!(retained["request"]["max_queries"], 2);
        assert_eq!(retained["request"]["sources"].as_array().unwrap().len(), 2);
        assert_eq!(retained["failure"]["code"], "DISCOVERY_EVIDENCE");
    }
    let inventory = read(&state(dir));
    let pack = read(Path::new(
        inventory["active_pack"]["path"].as_str().unwrap(),
    ));
    assert_eq!(pack["producer_version"], PREVIOUS_PRODUCER);
    assert_eq!(pack["profile_id"], "cqlmatic-ngsiem-core-v3");
    assert_eq!(
        pack["knowledge_revision"],
        RELEASED_WRITER_KNOWLEDGE_REVISION
    );
    assert_eq!(
        inventory["active_pack"]["content_digest"],
        pack["content_digest"]
    );
    let attempts = retained["session"]["attempts"].as_array().unwrap();
    match phase {
        "paused" => assert!(attempts.is_empty()),
        "activated" | "failed" => {
            assert_eq!(attempts.len(), if phase == "failed" { 2 } else { 1 });
            assert!(
                attempts
                    .iter()
                    .all(|attempt| attempt["outcome"] == "complete")
            );
        }
        "cancel-requested" => assert_eq!(attempts[0]["outcome"], "dispatched"),
        "cleanup-pending" => assert_eq!(attempts[0]["outcome"], "cleanup-pending"),
        _ => unreachable!(),
    }
    index
}

fn release_status_and_pack(reader: &Path, dir: &Path) -> Value {
    let before = snapshot(dir);
    let inventory = read(&state(dir));
    let pack_path = PathBuf::from(inventory["active_pack"]["path"].as_str().unwrap());
    let bytes = fs::read(&pack_path).unwrap();
    let pack = read(&pack_path);
    assert_eq!(pack["producer_version"], PREVIOUS_PRODUCER);
    assert_eq!(pack["profile_id"], "cqlmatic-ngsiem-core-v3");
    assert_eq!(
        pack["knowledge_revision"],
        RELEASED_WRITER_KNOWLEDGE_REVISION
    );
    assert_eq!(
        inventory["active_pack"]["content_digest"],
        pack["content_digest"]
    );
    let output = cli_support::binary_in(reader, dir)
        .args(["env", "inventory", "--json", "--state"])
        .arg(state(dir))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let status: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["active_pack"], inventory["active_pack"]);
    let output = cli_support::binary_in(reader, dir)
        .args(["env", "inspect"])
        .arg(&pack_path)
        .arg("--full")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let inspected: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(inspected, pack);
    unchanged(&before);
    assert_eq!(fs::read(&pack_path).unwrap(), bytes);
    pack
}

fn release_migrated(dir: &Path, retained: &[(PathBuf, Vec<u8>)]) {
    assert_eq!(read(&state(dir))["schema_version"], 4);
    assert!(matches!(
        read(&state(dir))["field_evidence_schema_version"].as_u64(),
        None | Some(3)
    ));
    unchanged(&retained[1..]);
    for (path, _) in &retained[1..] {
        let raw = read(path);
        assert_eq!(raw["producer_version"], PREVIOUS_PRODUCER);
        assert_eq!(raw["discovery_algorithm"], RELEASED_WRITER_ALGORITHM);
        assert_eq!(raw["schema_version"], 3);
        assert!(raw["session"]["inventory_owner"].is_string());
    }
}

fn release_allowed_route(reader: &Path, dir: &Path, kind: &str) {
    assert!(matches!(
        read(&state(dir))["schema_version"].as_u64(),
        Some(3 | 4)
    ));
    let retained = snapshot(dir);
    let action = match kind {
        "dispatch-discovery" | "resume-discovery" => {
            let prepared = prepare(reader, dir, 6);
            release_migrated(dir, &retained);
            let index = prepared["action"]["run_index"].clone();
            assert!(index.is_number());
            if kind == "resume-discovery" {
                call(
                    reader,
                    dir,
                    json!({"kind":"pause-discovery","run_index":index}),
                );
                json!({"kind":kind,"run_index":index})
            } else {
                json!({"kind":kind,"run_index":index,"probe_id":prepared["action"]["relay"]["probes"][0]["probe_id"]})
            }
        }
        "dispatch-refresh" => {
            let prepared = call(
                reader,
                dir,
                json!({"kind":"prepare-refresh","session_id":"synthetic-session","host_evidence_file":host(dir),"automatic":false}),
            );
            release_migrated(dir, &retained);
            json!({"kind":kind,"attempt_id":prepared["action"]["attempt_id"],"session_id":"synthetic-session"})
        }
        "dispatch-capability" | "resume-capabilities" => {
            let prepared = call(reader, dir, capability(dir));
            release_migrated(dir, &retained);
            let run_id = prepared["action"]["capability"]["run_id"].clone();
            assert!(run_id.is_string());
            if kind == "resume-capabilities" {
                call(
                    reader,
                    dir,
                    json!({"kind":"pause-capabilities","run_id":run_id}),
                );
                json!({"kind":kind,"run_id":run_id,"execution_context_id":"synthetic-auth"})
            } else {
                json!({"kind":kind,"run_id":run_id,"case_id":"array-union","execution_context_id":"synthetic-auth","session_id":"synthetic-session"})
            }
        }
        _ => route(reader, dir, kind),
    };
    // Dispatch/resume start from v4 only after their required current preparation above.
    call(reader, dir, action);
    release_migrated(dir, &retained);
}

#[test]
#[ignore = "Requires CQLMATIC_PREVIOUS_WRITER_MANIFEST and builds the preserved release offline"]
fn genuine_previous_release() {
    let writer = released_writer();
    let reader = upgraded();
    let mut selected = 0;
    let mut guarded = 0;
    for phase in RELEASE_PHASES {
        let dir = Temp::new();
        let index = release_fixture(writer, &dir.0, phase);
        release_status_and_pack(reader, &dir.0);
        for kind in [
            "dispatch-discovery",
            "resume-discovery",
            "discovery-step",
            "pause-discovery",
        ] {
            let mut action = json!({"kind":kind,"run_index":index});
            if kind == "dispatch-discovery" {
                action["probe_id"] = json!("p-0000000000000000");
            } else if kind == "discovery-step" {
                action["answers"] = json!([]);
            }
            reject(reader, &dir.0, action, "MCP_STATE_PRODUCER");
            selected += 1;
        }
        for kind in ROUTES {
            let dir = Temp::new();
            release_fixture(writer, &dir.0, phase);
            let retained = snapshot(&dir.0);
            if matches!(phase, "activated" | "failed" | "paused") {
                release_allowed_route(reader, &dir.0, kind);
                unchanged(&retained[1..]);
            } else if kind.starts_with("prepare-") {
                reject(
                    reader,
                    &dir.0,
                    route(reader, &dir.0, kind),
                    "INVENTORY_INPUT",
                );
            } else {
                // An unresolved release search prevents preparing dispatch/resume work.
                continue;
            }
            guarded += 1;
        }
    }
    assert_eq!(selected, 20);
    assert_eq!(guarded, 35);
    eprintln!(
        "PASS genuine release: 20 selected actions, 35 guarded routes, 5 status/pack inspections; 10 dispatch/resume routes unavailable while termination is unresolved"
    );
}

#[test]
#[ignore = "Requires CQLMATIC_PREVIOUS_WRITER_MANIFEST and builds the preserved release offline"]
fn genuine_previous_release_resumes_with_its_inventory_owner() {
    let writer = released_writer();
    let reader = upgraded();
    let dir = Temp::new();
    let index = release_fixture(writer, &dir.0, "paused");
    let path = checkpoint(&dir.0, index);
    let before = snapshot(&dir.0);
    let output = cli_support::binary_in(writer, &dir.0)
        .args(["env", "discover", "--mcp", "--state"])
        .arg(&path)
        .arg("--resume")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("DISCOVERY_INVENTORY_OWNER"));
    unchanged(&before);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":index}),
        "MCP_STATE_PRODUCER",
    );
    let resumed = call(
        writer,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":index}),
    );
    let completed = release_answer(writer, &dir.0, &resumed, json!({"result":[{"events":20}]}));
    assert_eq!(completed["action"]["relay"]["status"], "complete");
    release_status_and_pack(reader, &dir.0);
}

#[test]
#[ignore = "Requires CQLMATIC_PREVIOUS_WRITER_MANIFEST and builds the preserved release offline"]
fn genuine_previous_release_rejects_duplicate_completed_retry() {
    let writer = released_writer();
    let reader = upgraded();
    let dir = Temp::new();
    call(
        writer,
        &dir.0,
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}),
    );
    confirm_release_target(writer, &dir.0, false);
    let prepared = prepare(writer, &dir.0, 4);
    assert!(prepared["action"]["run_index"].is_number());
    let probe = prepared["action"]["relay"]["probes"][0]["probe_id"].clone();
    call(
        writer,
        &dir.0,
        json!({"kind":"dispatch-discovery","probe_id":probe}),
    );
    let paused = call(writer, &dir.0, json!({"kind":"pause-discovery"}));
    assert_eq!(paused["action"]["relay"]["status"], "cancel-requested");
    let path = checkpoint(&dir.0, 0);
    let dispatched = read(&path);
    let attempt = &dispatched["session"]["attempts"][0];
    let proof = dir.0.join("cancel.json");
    write(
        &proof,
        &json!({
            "schema_version":1,
            "request_sha256":dispatched["request_sha256"],
            "probe_id":probe,
            "repository":dispatched["request"]["environment"]["view"],
            "query_sha256":cqlmatic::sha256_hex(attempt["probe"]["query"].as_str().unwrap().as_bytes()),
            "start":attempt["probe"]["start"],
            "end":attempt["probe"]["end"],
            "dispatched_at":attempt["dispatched_at"],
            "outcome":"cancelled",
            "cleanup":"confirmed",
            "caller_assertion":"exact-host-attempt-terminal-cleanup"
        }),
    );
    let settled = cli_support::binary_in(writer, &dir.0)
        .args(["env", "discover", "--mcp", "--state"])
        .arg(&path)
        .arg("--settle-cancelled")
        .arg(format!("{}={}", probe.as_str().unwrap(), proof.display()))
        .output()
        .unwrap();
    assert_eq!(settled.status.code(), Some(3), "{settled:?}");
    let settled: Value = serde_json::from_slice(&settled.stdout).unwrap();
    assert_eq!(settled["status"], "paused");
    let resumed = call(writer, &dir.0, json!({"kind":"resume-discovery"}));
    assert!(resumed["action"]["run_index"].is_number());
    assert_eq!(resumed["action"]["relay"]["probes"][0]["probe_id"], probe);
    let completed = release_answer(writer, &dir.0, &resumed, json!({"result":[{"events":10}]}));
    assert_eq!(completed["action"]["relay"]["status"], "complete");

    let retained = snapshot(&dir.0);
    let original = read(&path);
    assert_eq!(original["producer_version"], PREVIOUS_PRODUCER);
    assert_eq!(original["discovery_algorithm"], RELEASED_WRITER_ALGORITHM);
    assert_eq!(original["schema_version"], 3);
    assert_eq!(original["status"], "activated");
    assert_eq!(original["request"]["max_queries"], 4);
    assert_eq!(original["session"]["attempts"].as_array().unwrap().len(), 2);
    assert_eq!(original["session"]["attempts"][0]["outcome"], "cancelled");
    assert!(original["session"]["attempts"][0]["terminal"].is_object());
    assert_eq!(original["session"]["attempts"][1]["outcome"], "complete");
    assert_eq!(original["answers"].as_object().unwrap().len(), 1);
    let periods = original["session"]["periods"].as_array().unwrap();
    assert_eq!(periods.len(), 2);
    assert!(periods.iter().all(|period| period["end"].is_string()));
    let inventory = read(&state(&dir.0));
    assert_eq!(inventory["schema_version"], 4);
    assert_eq!(inventory["discovery_runs"][0]["max_queries"], 4);
    assert_eq!(inventory["discovery_runs"][0]["answered"], 1);
    assert!(inventory["active_pack"]["path"].is_string());
    release_status_and_pack(reader, &dir.0);
    call(reader, &dir.0, scout());
    release_migrated(&dir.0, &retained);
    assert_eq!(read(&path), original);

    // Preserve the released inventory schema for the rejected retained-history read.
    fs::write(state(&dir.0), &retained[0].1).unwrap();
    let mut altered = original;
    altered["session"]["attempts"][0]["outcome"] = json!("complete");
    altered["session"]["attempts"][0]["terminal"] = Value::Null;
    write(&path, &altered);
    let before = snapshot(&dir.0);
    let output = command(reader, &dir.0, scout());
    assert_eq!(
        output.status.code(),
        Some(2),
        "Duplicate completed attempts for one saved answer must be rejected: {output:?}"
    );
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], "MCP_STATE_TAMPERED");
    unchanged(&before);
    assert_eq!(read(&state(&dir.0))["schema_version"], 4);
}

#[test]
#[ignore = "Requires CQLMATIC_PREVIOUS_WRITER_MANIFEST and builds the preserved release offline"]
fn genuine_previous_release_reads_rewritten_inventory_and_guard_checks() {
    use std::{io::Write, process::Stdio};
    let writer = released_writer();
    let reader = upgraded();
    let dir = Temp::new();
    release_fixture(writer, &dir.0, "activated");
    let released_bytes = fs::read(state(&dir.0)).unwrap();
    call(
        reader,
        &dir.0,
        json!({"kind":"reconcile", "reviewed_at":cqlmatic::discovery::timestamp()}),
    );
    assert_ne!(fs::read(state(&dir.0)).unwrap(), released_bytes);
    let before = snapshot(&dir.0);
    let output = cli_support::binary_in(writer, &dir.0)
        .args(["status", "--json", "--state"])
        .arg(state(&dir.0))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let status: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        !status["sources"].as_array().unwrap().is_empty(),
        "{status}"
    );
    let payload = json!({
        "hook_event_name":"PreToolUse",
        "tool_name":"mcp__synthetic__execute_tool",
        "tool_input":{"name":"falcon_search_ngsiem","arguments":{
            "repository":"search-all", "query_string":"#type=unmapped_synthetic | count()",
            "start":"2026-01-01T00:00:00Z", "end":"2026-01-02T00:00:00Z"
        }}
    });
    let run_guard = |directory: &Path| {
        let mut child = cli_support::binary_in(writer, directory)
            .args([
                "env",
                "capture",
                "--client",
                "claude-code",
                "--server",
                "synthetic",
                "--state",
            ])
            .arg(state(directory))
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
        assert!(output.status.success(), "{output:?}");
        output
    };
    let output = run_guard(&dir.0);
    let decision: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        decision["hookSpecificOutput"]["hookEventName"],
        "PreToolUse"
    );
    assert!(
        decision.to_string().contains("CQL_UNMAPPED_SOURCE"),
        "{decision}"
    );
    let packless = Temp::new();
    setup_with(writer, &packless.0);
    let without_pack = run_guard(&packless.0);
    assert!(without_pack.stdout.is_empty(), "{without_pack:?}");
    unchanged(&before);
    release_status_and_pack(reader, &dir.0);
}
