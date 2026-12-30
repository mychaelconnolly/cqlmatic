#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Cloud, EnvironmentId, Scope},
    discovery,
    environment::{Pack, PackData},
    inventory::{
        DiscoveryMode, InventoryState, MAX_STATE_BYTES, PackReference, QueryObservation,
        QueryResultAssertion, TargetScope,
    },
    storage::Writer,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-inventory-reuse-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_directory(&path);
        Self(path)
    }

    fn default_state(&self) -> PathBuf {
        self.0.join("data/cqlmatic/inventory/state.json")
    }

    fn binary(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
        command.env_clear().envs(
            std::env::vars_os().filter(|(key, _)| {
                matches!(key.to_str(), Some("PATH" | "SystemRoot" | "SYSTEMROOT"))
            }),
        );
        cli_support::isolate(&mut command, &self.0)
            .env("LOCALAPPDATA", self.0.join("data"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("TMPDIR", &self.0)
            .env("TMP", &self.0)
            .env("TEMP", &self.0);
        command
    }

    fn run(&self, args: &[&str], input: &[u8]) -> (i32, Vec<Value>) {
        let mut child = self
            .binary()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rows = output
            .stdout
            .split(|byte| *byte == b'\n')
            .filter(|row| !row.is_empty())
            .map(|row| serde_json::from_slice(row).unwrap())
            .collect();
        (output.status.code().unwrap_or(-1), rows)
    }

    fn one(&self, args: &[&str]) -> (i32, Value) {
        let (code, mut rows) = self.run(args, b"");
        assert_eq!(rows.len(), 1);
        (code, rows.remove(0))
    }

    fn document(&self, args: &[&str]) -> (i32, Value) {
        let output = self.binary().args(args).output().unwrap();
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        (
            output.status.code().unwrap(),
            serde_json::from_slice(&output.stdout).unwrap(),
        )
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private_directory(path: &Path) {
    fs::create_dir_all(path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn environment() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    }
}

fn source() -> Scope {
    Scope {
        repo: Some("sample".into()),
        ..Scope::default()
    }
}

fn pack(observed: bool, date: &str) -> Pack {
    let source_id = discovery::source_id(&source());
    Pack::new(
        environment(),
        date.into(),
        PackData {
            sources: vec![json!({"id":source_id,"kind":"repo","name":"sample",
                "selectors":{"repo":"sample"},"inventory_status":"observed-only",
                "evidence":{"observed":true},"provenance_ids":["prov:sample"]})],
            fields: vec![json!({"id":"env:field:sample:user","source_id":source_id,
                "path":"user","data_type":"string","is_tag":false,"evidence_kind":"observed",
                "coverage":{"observed":observed},"provenance_ids":["prov:sample"]})],
            provenance: vec![json!({"id":"prov:sample","source_type":"ngsiem-api",
                "canonical_source":"Synthetic source measurement","retrieved_at":date,
                "redaction_status":"none","coverage_status":"complete"})],
            ..PackData::default()
        },
    )
    .unwrap()
}

fn save_pack(path: &Path, pack: &Pack) {
    private_directory(path.parent().unwrap());
    Writer::acquire(path).unwrap().commit(pack).unwrap();
}

fn state(mode: DiscoveryMode) -> InventoryState {
    let mut state = InventoryState::new("2026-01-01T00:00:00Z").unwrap();
    state.discovery_mode = mode;
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic source".into(),
            vec![source()],
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    state
}

fn attach(state: &mut InventoryState, path: &Path, digest: String) {
    let reference = PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: path.to_string_lossy().into_owned(),
        content_digest: digest,
        input_content_digest: None,
        imported_at: "2026-01-03T00:00:00Z".into(),
        discovery_run: None,
    };
    state.packs.push(reference.clone());
    state.active_pack = Some(reference);
}

fn save_state(path: &Path, state: &InventoryState) {
    state.validate().unwrap();
    private_directory(path.parent().unwrap());
    Writer::acquire(path)
        .unwrap()
        .commit_bytes(&serde_json::to_vec(state).unwrap(), MAX_STATE_BYTES)
        .unwrap();
}

fn diagnostic(result: &Value, code: &str, severity: &str) -> bool {
    result["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == code && d["severity"] == severity)
}

fn finding(result: &Value, code: &str) -> bool {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == code)
}

fn assert_inventory_target_message(result: &Value, key: &str, mode: DiscoveryMode) {
    let diagnostic = result[key]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["code"] == "CQL_QUICK_TARGET")
        .unwrap_or_else(|| panic!("{result}"));
    assert_eq!(diagnostic["severity"], "info", "{result}");
    if key == "findings" {
        assert_eq!(
            diagnostic["message"],
            format!(
                "Confirmed {mode:?} inventory supplied the otherwise unspecified assessment target."
            )
        );
    } else {
        assert!(
            diagnostic["message"]
                .as_str()
                .unwrap()
                .starts_with(&format!("Confirmed {mode:?} inventory target supplied: ")),
            "{result}"
        );
    }
}

#[test]
fn both_modes_reuse_default_and_explicit_active_packs_for_generate_and_check() {
    for mode in [DiscoveryMode::Full, DiscoveryMode::Quick] {
        for explicit in [false, true] {
            let dir = Temp::new();
            let path = if explicit {
                dir.0.join("chosen/state.json")
            } else {
                dir.default_state()
            };
            let pack_path = dir.0.join("snapshot/pack.json");
            let pack = pack(true, "2026-01-02T00:00:00Z");
            save_pack(&pack_path, &pack);
            let mut state = state(mode);
            attach(&mut state, &pack_path, pack.content_digest.clone());
            save_state(&path, &state);
            let before = fs::read(&path).unwrap();
            let request = dir.0.join("generate.json");
            fs::write(
                &request,
                json!({"schema_version":1,"input":{"mode":"plan",
                "plan":{"source":{"repo":"sample"},"filters":[{"op":"exists","field":"user"}]}}})
                .to_string(),
            )
            .unwrap();
            for mut args in [
                vec!["check", "#repo=sample | user=* | count()", "--json"],
                vec!["generate", "--request", request.to_str().unwrap(), "--json"],
            ] {
                if explicit {
                    args.extend(["--inventory-state", path.to_str().unwrap()]);
                }
                for strict in [false, true] {
                    if strict {
                        args.push("--require-observed");
                    }
                    let (code, result) = dir.one(&args);
                    assert_eq!(code, 0, "{result}");
                    assert_eq!(result["outcome"], "ready", "{result}");
                    assert_eq!(result["grounding"]["pack_id"], pack.content_digest);
                    assert_inventory_target_message(&result, "diagnostics", mode);
                    assert!(
                        !diagnostic(&result, "CQL_INVENTORY_PENDING", "info"),
                        "{result}"
                    );
                }
            }
            // Reusing a mapped field in either mode must leave the inventory unchanged.
            assert_eq!(fs::read(&path).unwrap(), before);
            let saved: InventoryState = serde_json::from_slice(&before).unwrap();
            assert!(saved.unverified_leads.is_empty());
            assert!(saved.pending_inventory.is_empty());
        }
    }
}

#[test]
fn a_map_and_a_saved_inventory_given_in_place_of_each_other_are_explained() {
    let dir = Temp::new();
    let (map, inventory, checkpoint) = (
        dir.0.join("saved/pack.json"),
        dir.0.join("saved/state.json"),
        dir.0.join("saved/relay-state.json"),
    );
    save_pack(&map, &pack(true, "2026-01-02T00:00:00Z"));
    save_state(&inventory, &state(DiscoveryMode::Quick));
    fs::write(
        &checkpoint,
        r#"{"format":"cqlmatic-mcp-state","schema_version":3}"#,
    )
    .unwrap();
    let query = "#repo=sample | count()";
    for (file, instead_of_a_map, instead_of_an_inventory) in [
        (
            &inventory,
            Some("This file is a saved inventory, not a map. Pass it with `--state` to"),
            None,
        ),
        (
            &checkpoint,
            Some("This file is the checkpoint of a discovery run, not a map."),
            Some("This file is the checkpoint of a discovery run, not a saved inventory."),
        ),
        (
            &map,
            None,
            Some("This file is a map, not a saved inventory. Pass it to `env inspect` without"),
        ),
    ] {
        let file = file.to_str().unwrap();
        for (expected, commands) in [
            (
                instead_of_a_map,
                [
                    vec!["env", "inspect", file, "--summary"],
                    vec!["check", query, "--json", "--pack", file],
                ],
            ),
            (
                instead_of_an_inventory,
                [
                    vec!["env", "inspect", "--state", file, "--summary"],
                    vec!["status", "--json", "--summary", "--state", file],
                ],
            ),
        ] {
            let Some(expected) = expected else { continue };
            for args in commands {
                let output = dir.binary().args(&args).output().unwrap();
                let text = String::from_utf8_lossy(&output.stdout)
                    + String::from_utf8_lossy(&output.stderr);
                assert!(!output.status.success(), "{args:?}: {text}");
                assert!(text.contains(expected), "{args:?}: {text}");
            }
        }
    }
    let map = map.to_str().unwrap();
    for (args, input) in [
        (vec!["check", query, "--json", "--inventory-state", map], ""),
        (
            vec![
                "env",
                "inventory",
                "--json",
                "--state",
                map,
                "--request",
                "-",
            ],
            r#"{"schema_version":1,"action":{"kind":"reconcile","reviewed_at":"2026-01-03T00:00:00Z"}}"#,
        ),
    ] {
        let mut child = dir
            .binary()
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let text =
            String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
        assert!(
            text.contains("This file is a map, not a saved inventory."),
            "{args:?}: {text}"
        );
    }
}

#[test]
fn both_modes_queue_source_only_hints_once_without_promoting_grounding() {
    for mode in [DiscoveryMode::Full, DiscoveryMode::Quick] {
        for (query, selectors) in [
            ("#repo=unseen | count()", json!({"repo":"unseen"})),
            ("#type=unseen-type | count()", json!({"type":"unseen-type"})),
            (
                "#repo=sample #type=unseen-type | count()",
                json!({"repo":"sample","type":"unseen-type"}),
            ),
        ] {
            let dir = Temp::new();
            let path = dir.default_state();
            let initial = state(mode);
            save_state(&path, &initial);
            let (code, result) = dir.one(&["check", query, "--json"]);
            assert_eq!(code, 0, "{result}");
            assert!(
                diagnostic(&result, "CQL_INVENTORY_PENDING", "info"),
                "{result}"
            );
            let saved: InventoryState = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(saved.pending_inventory.len(), 1);
            let work = &saved.pending_inventory[0];
            assert_eq!(serde_json::to_value(&work.source).unwrap(), selectors);
            assert!(work.fields.is_empty());
            assert!(work.new_source);
            assert_eq!(work.revision, 1);
            assert_eq!(work.notified_revision, 0);
            assert_eq!(saved.inventory_notifications().len(), 1);
            assert_eq!(
                serde_json::to_value(&saved.sources).unwrap(),
                serde_json::to_value(&initial.sources).unwrap()
            );
            assert!(saved.active_pack.is_none());
            assert!(saved.query_observations.is_empty());
            assert!(saved.unverified_leads.is_empty());
            let before = fs::read(&path).unwrap();
            let (_, again) = dir.one(&["check", query, "--json"]);
            assert!(
                diagnostic(&again, "CQL_INVENTORY_PENDING", "info"),
                "{again}"
            );
            assert_eq!(fs::read(&path).unwrap(), before);

            let request = dir.0.join("source-only.json");
            fs::write(&request, json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":selectors,"filters":[],"steps":[]}}}).to_string()).unwrap();
            let (_, generated) =
                dir.one(&["generate", "--request", request.to_str().unwrap(), "--json"]);
            assert_eq!(generated["validation"]["status"], "accepted", "{generated}");
            assert!(
                diagnostic(&generated, "CQL_INVENTORY_PENDING", "info"),
                "{generated}"
            );
            assert_eq!(fs::read(&path).unwrap(), before);

            let (code, strict) = dir.one(&["check", query, "--json", "--require-observed"]);
            assert_eq!(code, 1, "{strict}");
            assert_eq!(strict["outcome"], "needs-context", "{strict}");
            assert_eq!(fs::read(&path).unwrap(), before);
        }
    }
}

#[test]
fn deferred_on_use_work_survives_restart_without_renotifying_for_query_only_names() {
    for mode in [DiscoveryMode::Full, DiscoveryMode::Quick] {
        let dir = Temp::new();
        let path = dir.default_state();
        save_state(&path, &state(mode));
        let (_, result) = dir.one(&["check", "#repo=unseen | count()", "--json"]);
        assert!(diagnostic(&result, "CQL_INVENTORY_PENDING", "info"));
        let saved: InventoryState = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let work = &saved.pending_inventory[0];
        let request = dir.0.join("defer.json");
        fs::write(&request, json!({"schema_version":1,"action":{"kind":"acknowledge-inventory-work","work":[{"id":work.id,"revision":work.revision}],"defer":true}}).to_string()).unwrap();
        let (code, deferred) = dir.one(&[
            "env",
            "inventory",
            "--request",
            request.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "{deferred}");
        assert_eq!(deferred["status"]["settings_attention"], true);
        assert_eq!(deferred["status"]["pending_inventory"][0]["deferred"], true);
        let before = fs::read(&path).unwrap();

        let (_, status) = dir.one(&["status", "--json", "--summary"]);
        assert_eq!(status["settings_attention"], true);
        assert_eq!(status["counts"]["inventory_notifications"], 0);
        let text = dir.binary().arg("status").output().unwrap();
        assert!(text.status.success());
        assert!(String::from_utf8_lossy(&text.stdout).contains("Settings *"));
        let (_, replay) = dir.one(&["check", "#repo=unseen | count()", "--json"]);
        assert!(!diagnostic(&replay, "CQL_INVENTORY_PENDING", "info"));
        assert_eq!(fs::read(&path).unwrap(), before);

        let (_, novel) = dir.one(&["check", "#repo=unseen | new_field=* | count()", "--json"]);
        assert!(
            !diagnostic(&novel, "CQL_INVENTORY_PENDING", "info"),
            "{novel}"
        );
        let saved: InventoryState = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.pending_inventory[0].revision, 1);
        assert_eq!(saved.pending_inventory[0].notified_revision, 1);
        assert!(saved.pending_inventory[0].fields.is_empty());
        assert!(
            saved
                .unverified_leads
                .iter()
                .any(|lead| lead.field == "new_field")
        );
        assert!(saved.pending_inventory[0].deferred);
        assert!(saved.query_observations.is_empty());
        assert!(saved.packs.is_empty());
        assert!(saved.inventory_notifications().is_empty());
        let before = fs::read(&path).unwrap();
        let (_, replay) = dir.one(&["check", "#repo=unseen | new_field=* | count()", "--json"]);
        assert!(!diagnostic(&replay, "CQL_INVENTORY_PENDING", "info"));
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}

#[test]
fn jsonl_source_only_notices_remain_one_result_per_request_without_acknowledging_delivery() {
    for mode in [DiscoveryMode::Full, DiscoveryMode::Quick] {
        let dir = Temp::new();
        let path = dir.default_state();
        save_state(&path, &state(mode));
        let input = [
            "#repo=unseen | count()",
            "#repo=unseen | count()",
            "#type=unseen-type | count()",
        ]
        .iter()
        .enumerate()
        .map(|(id, query)| {
            json!({"schema_version":1,"id":id.to_string(),"query":query}).to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
        let (code, rows) = dir.run(&["check", "--jsonl"], input.as_bytes());
        assert_eq!(code, 0, "{rows:?}");
        assert_eq!(rows.len(), 3);
        for (index, row) in rows.iter().enumerate() {
            assert_eq!(row["id"], index.to_string());
            assert!(diagnostic(row, "CQL_INVENTORY_PENDING", "info"), "{row}");
        }
        let saved: InventoryState = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.pending_inventory.len(), 2);
        assert!(saved.pending_inventory.iter().all(|work| work.revision == 1
            && work.notified_revision == 0
            && work.fields.is_empty()));
        assert_eq!(saved.inventory_notifications().len(), 2);
        assert!(saved.query_observations.is_empty());
        assert!(saved.packs.is_empty());
    }
}

#[test]
fn generation_jsonl_and_failed_output_do_not_acknowledge_inventory_work() {
    for mode in [DiscoveryMode::Full, DiscoveryMode::Quick] {
        let dir = Temp::new();
        let path = dir.default_state();
        save_state(&path, &state(mode));
        let input = (0..2)
            .map(|index| {
                json!({"schema_version":1,"id":index.to_string(),
            "input":{"mode":"plan","plan":{"source":{"repo":"unseen"},"filters":[],"steps":[]}}})
                .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        let (code, rows) = dir.run(&["generate", "--jsonl"], input.as_bytes());
        assert_eq!(code, 0, "{rows:?}");
        assert_eq!(rows.len(), 2);
        for (index, row) in rows.iter().enumerate() {
            assert_eq!(row["id"], index.to_string());
            assert!(diagnostic(row, "CQL_INVENTORY_PENDING", "info"), "{row}");
        }
        let saved: InventoryState = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.pending_inventory.len(), 1);
        assert_eq!(saved.pending_inventory[0].notified_revision, 0);
        let before = fs::read(&path).unwrap();
        let (code, _) = dir.run(&["generate", "--jsonl"], input.as_bytes());
        assert_eq!(code, 0);
        assert_eq!(fs::read(&path).unwrap(), before);

        let request = dir.0.join("generate.json");
        fs::write(&request, json!({"schema_version":1,
            "input":{"mode":"plan","plan":{"source":{"repo":"output-failure"},"filters":[],"steps":[]}}}).to_string()).unwrap();
        for args in [
            vec!["generate", "--request", request.to_str().unwrap(), "--json"],
            vec!["check", "#repo=output-failure | count()", "--json"],
        ] {
            let writer = {
                use std::io::Write;
                (0..32)
                    .find_map(|_| {
                        let (reader, mut writer) = std::io::pipe().unwrap();
                        drop(reader);
                        matches!(writer.write(b"x"), Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe)
                            .then_some(writer)
                    })
                    .expect("could not obtain a closed pipe writer")
            };
            let failed = dir
                .binary()
                .args(args)
                .stdout(Stdio::from(writer))
                .output()
                .unwrap();
            assert_eq!(failed.status.code(), Some(2), "{failed:?}");
            let error: Value = serde_json::from_slice(&failed.stderr).unwrap();
            assert_eq!(error["code"], "OUTPUT_IO");
            let message = error["message"].as_str().unwrap();
            assert!(message.contains("The command after the pipe"), "{message}");
            let saved: InventoryState = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(saved.pending_inventory.len(), 2);
            assert!(
                saved
                    .pending_inventory
                    .iter()
                    .all(|work| work.notified_revision == 0)
            );
        }
    }
}

#[test]
fn foreground_queries_reuse_the_saved_pack_while_refresh_is_dispatched() {
    let dir = Temp::new();
    let mut state = state(DiscoveryMode::Full);
    let pack = pack(true, "2026-01-02T00:00:00Z");
    let pack_path = dir.0.join("snapshot/pack.json");
    save_pack(&pack_path, &pack);
    attach(&mut state, &pack_path, pack.content_digest.clone());
    let now = cqlmatic::discovery::timestamp();
    let host = serde_json::to_vec(&json!({"schema_version":1,"environment":environment(),
        "session_id":"synthetic-session","verified_at":now,
        "mechanism":"provider-enforced-search-lifetime","max_search_seconds":300,
        "capability_reference":"Synthetic provider capability",
        "verification_evidence":"Synthetic session verification of provider search lifetime"}))
    .unwrap();
    let id = state
        .prepare_refresh("synthetic-session".into(), &host, false, &now)
        .unwrap();
    state
        .dispatch_refresh(&id, "synthetic-session", &now)
        .unwrap();
    let path = dir.default_state();
    save_state(&path, &state);
    let before = fs::read(&path).unwrap();
    let (code, checked) = dir.one(&[
        "check",
        "#repo=sample | user=* | count()",
        "--json",
        "--require-observed",
    ]);
    assert_eq!(code, 0, "{checked}");
    assert_eq!(checked["outcome"], "ready");
    assert_eq!(checked["grounding"]["pack_id"], pack.content_digest);
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn source_only_inventory_supplies_mixed_kind_notices_to_normal_queries() {
    let dir = Temp::new();
    let mut pack = pack(true, "2026-01-02T00:00:00Z");
    pack.data.fields.clear();
    pack.data.sources[0]["relationship"] = json!({"datasets":["activity","network"]});
    pack.content_digest = pack.digest().unwrap();
    let pack_path = dir.0.join("snapshot/pack.json");
    save_pack(&pack_path, &pack);
    let mut state = state(DiscoveryMode::Full);
    attach(&mut state, &pack_path, pack.content_digest.clone());
    save_state(&dir.default_state(), &state);
    for query in ["#repo=sample | count()", "#repo=sample | top(user)"] {
        let (code, result) = dir.one(&["check", query, "--json"]);
        assert_eq!(code, 0, "{result}");
        assert_eq!(result["outcome"], "ready");
        assert!(
            diagnostic(&result, "CQL_RECORD_KIND_NOTICE", "info"),
            "{result}"
        );
        assert_eq!(result["grounding"]["pack_id"], pack.content_digest);
    }
}

#[test]
fn explicit_pack_stays_primary_and_cannot_bypass_newer_active_negative() {
    let dir = Temp::new();
    let explicit = pack(true, "2026-01-02T00:00:00Z");
    let explicit_path = dir.0.join("explicit/pack.json");
    save_pack(&explicit_path, &explicit);
    let active_path = dir.0.join("snapshot/pack.json");
    let mut state = state(DiscoveryMode::Full);
    for observed in [true, false] {
        let active = pack(observed, "2026-02-02T00:00:00Z");
        save_pack(&active_path, &active);
        state.packs.clear();
        attach(&mut state, &active_path, active.content_digest);
        save_state(&dir.default_state(), &state);
        let (code, result) = dir.one(&[
            "check",
            "#repo=sample | user=* | count()",
            "--pack",
            explicit_path.to_str().unwrap(),
            "--require-observed",
            "--json",
        ]);
        assert_eq!(result["grounding"]["pack_id"], explicit.content_digest);
        assert_eq!(code, if observed { 0 } else { 1 }, "{result}");
        assert_eq!(
            result["outcome"],
            if observed { "ready" } else { "needs-context" },
            "{result}"
        );
    }
}

#[test]
fn jsonl_skips_foreign_corrupt_snapshot_but_blocks_the_matching_row() {
    let dir = Temp::new();
    let active = dir.0.join("snapshot/pack.json");
    private_directory(active.parent().unwrap());
    Writer::acquire(&active)
        .unwrap()
        .commit_bytes(b"invalid", MAX_STATE_BYTES)
        .unwrap();
    let mut state = state(DiscoveryMode::Quick);
    attach(&mut state, &active, "0".repeat(64));
    let path = dir.default_state();
    save_state(&path, &state);
    let before = fs::read(&path).unwrap();
    let mut foreign = environment();
    foreign.view = "other-view".into();
    for command in ["check", "generate", "assess"] {
        let mut lines = Vec::new();
        for environment in [foreign.clone(), environment()] {
            let mut request = json!({"schema_version":1,"context":{"environment":environment}});
            if command == "check" {
                request["query"] = json!("#repo=sample | user=* | count()");
            } else if command == "generate" {
                request["input"] = json!({"mode":"plan","plan":{"source":{"repo":"sample"}}});
            } else {
                request["query"] = json!("#repo=sample | count()");
                request["result"] = json!({"result":[{"_count":1}]});
            }
            lines.extend(serde_json::to_vec(&request).unwrap());
            lines.push(b'\n');
        }
        let (code, rows) = dir.run(&[command, "--jsonl"], &lines);
        assert_eq!(code, if command == "assess" { 2 } else { 1 }, "{rows:?}");
        assert_eq!(rows.len(), 2);
        if command == "assess" {
            assert_eq!(rows[0]["outcome"], "advisory", "{}", rows[0]);
            assert!(finding(&rows[0], "CQL_QUICK_TARGET_MISMATCH"));
            assert_eq!(rows[1]["outcome"], "error", "{}", rows[1]);
            assert!(finding(&rows[1], "CQL_QUICK_INVENTORY"));
            continue;
        }
        assert_eq!(rows[0]["outcome"], "ready", "{}", rows[0]);
        assert!(diagnostic(&rows[0], "CQL_QUICK_TARGET_MISMATCH", "warning"));
        assert_eq!(rows[1]["outcome"], "needs-context", "{}", rows[1]);
        assert!(diagnostic(&rows[1], "CQL_QUICK_INVENTORY", "error"));
    }
    assert_eq!(fs::read(path).unwrap(), before);

    let mut explicit = pack(true, "2026-01-02T00:00:00Z");
    explicit.environment = foreign;
    explicit.content_digest = explicit.digest().unwrap();
    let explicit_path = dir.0.join("explicit/pack.json");
    save_pack(&explicit_path, &explicit);
    let (code, result) = dir.one(&[
        "check",
        "count()",
        "--pack",
        explicit_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{result}");
    assert_eq!(result["grounding"]["pack_id"], explicit.content_digest);
    assert!(diagnostic(&result, "CQL_QUICK_TARGET_MISMATCH", "warning"));
}

#[test]
fn unavailable_active_snapshot_blocks_lenient_queries_without_creating_directories() {
    let dir = Temp::new();
    let explicit_path = dir.0.join("explicit/pack.json");
    save_pack(&explicit_path, &pack(true, "2026-01-02T00:00:00Z"));
    let active = dir.0.join("absent/nested/pack.json");
    let mut state = state(DiscoveryMode::Full);
    attach(&mut state, &active, "0".repeat(64));
    save_state(&dir.default_state(), &state);
    for mut args in [
        vec!["check", "count()", "--json"],
        vec![
            "check",
            "count()",
            "--pack",
            explicit_path.to_str().unwrap(),
            "--json",
        ],
    ] {
        for strict in [false, true] {
            if strict {
                args.push("--require-observed");
            }
            let (code, result) = dir.one(&args);
            assert_eq!(code, 1, "{result}");
            assert_eq!(result["outcome"], "needs-context");
            assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
        }
    }
    assert!(!dir.0.join("absent").exists());
}

#[test]
fn missing_default_is_a_noop_but_missing_explicit_and_retained_without_active_fail() {
    let dir = Temp::new();
    let path = dir.default_state();
    let (code, result) = dir.one(&["check", "count()", "--json"]);
    assert_eq!(code, 0, "{result}");
    assert!(!dir.0.join("data").exists());
    let (code, result) = dir.one(&[
        "check",
        "count()",
        "--inventory-state",
        path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 1, "{result}");
    assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
    assert!(!dir.0.join("data").exists());
    let (code, result) = dir.one(&["check", "ComputerName=a", "--json"]);
    assert_eq!(code, 0, "{result}");
    let (code, result) = dir.one(&[
        "check",
        "ComputerName=a",
        "--inventory-state",
        path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 1, "{result}");
    assert_eq!(result["outcome"], "needs-context", "{result}");
    assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
    let mut state = state(DiscoveryMode::Full);
    attach(&mut state, &dir.0.join("missing/pack.json"), "0".repeat(64));
    state.active_pack = None;
    save_state(&path, &state);
    let (code, result) = dir.one(&["check", "count()", "--json"]);
    assert_eq!(code, 1, "{result}");
    assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
    assert!(!dir.0.join("missing").exists());
}

#[test]
fn only_a_malformed_default_can_be_ignored_for_an_explicit_pack() {
    let dir = Temp::new();
    let pack_path = dir.0.join("snapshot/pack.json");
    save_pack(&pack_path, &pack(true, "2026-01-02T00:00:00Z"));
    let path = dir.default_state();
    private_directory(path.parent().unwrap());
    Writer::acquire(&path)
        .unwrap()
        .commit_bytes(b"invalid", MAX_STATE_BYTES)
        .unwrap();
    let (code, result) = dir.one(&["check", "count()", "--json"]);
    assert_eq!(code, 1, "{result}");
    let (code, result) = dir.one(&[
        "check",
        "count()",
        "--pack",
        pack_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{result}");
    assert!(diagnostic(
        &result,
        "CQL_QUICK_INVENTORY_IGNORED",
        "warning"
    ));
    let (code, result) = dir.one(&[
        "check",
        "count()",
        "--pack",
        pack_path.to_str().unwrap(),
        "--inventory-state",
        path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 1, "{result}");
    assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
}

#[cfg(unix)]
#[test]
fn unreadable_default_inventory_blocks_explicit_pack_for_query_and_assessment() {
    use std::os::unix::fs::PermissionsExt;

    let dir = Temp::new();
    let pack_path = dir.0.join("snapshot/pack.json");
    save_pack(&pack_path, &pack(true, "2026-01-02T00:00:00Z"));
    let path = dir.default_state();
    save_state(&path, &state(DiscoveryMode::Full));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(
        fs::read(&path).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );

    for args in [
        vec![
            "check",
            "count()",
            "--pack",
            pack_path.to_str().unwrap(),
            "--json",
        ],
        vec![
            "generate",
            "--intent",
            "count events",
            "--repo",
            "sample",
            "--pack",
            pack_path.to_str().unwrap(),
            "--json",
        ],
    ] {
        let (code, result) = dir.one(&args);
        assert_eq!(code, 1, "{result}");
        assert_eq!(result["outcome"], "needs-context");
        assert!(result["query"].is_null());
        assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
        assert!(!diagnostic(
            &result,
            "CQL_QUICK_INVENTORY_IGNORED",
            "warning"
        ));
    }

    let request = json!({"schema_version":1,"query":"count()","result":{"result":[{"_count":1}]}});
    let (code, rows) = dir.run(
        &["assess", "--jsonl", "--pack", pack_path.to_str().unwrap()],
        format!("{request}\n").as_bytes(),
    );
    assert_eq!(code, 2, "{rows:?}");
    assert_eq!(rows[0]["outcome"], "error");
    assert!(finding(&rows[0], "CQL_QUICK_INVENTORY"));
    assert!(!finding(&rows[0], "CQL_QUICK_INVENTORY_IGNORED"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn oversized_default_inventory_cannot_be_ignored_for_an_explicit_pack() {
    let dir = Temp::new();
    let pack_path = dir.0.join("snapshot/pack.json");
    save_pack(&pack_path, &pack(true, "2026-01-02T00:00:00Z"));
    let path = dir.default_state();
    save_state(&path, &state(DiscoveryMode::Full));
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(MAX_STATE_BYTES + 1)
        .unwrap();
    let (code, result) = dir.one(&[
        "check",
        "count()",
        "--pack",
        pack_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 1, "{result}");
    assert_eq!(result["outcome"], "needs-context");
    assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
    assert!(!diagnostic(
        &result,
        "CQL_QUICK_INVENTORY_IGNORED",
        "warning"
    ));
}

#[test]
fn unconfirmed_inventory_is_ignored_at_the_default_location() {
    let dir = Temp::new();
    let path = dir.default_state();
    for mode in [DiscoveryMode::Full, DiscoveryMode::Quick] {
        let mut preferences = InventoryState::new("2026-01-01T00:00:00Z").unwrap();
        preferences.discovery_mode = mode;
        save_state(&path, &preferences);
        let before = fs::read(&path).unwrap();
        let (code, result) = dir.one(&["check", "count()", "--json"]);
        assert_eq!(code, 0, "{result}");
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    let mut contradictory = state(DiscoveryMode::Quick);
    contradictory.target = None;
    contradictory.refresh_reminder = None;
    save_state(&path, &contradictory);
    let (code, result) = dir.one(&["check", "count()", "--json"]);
    assert_eq!(code, 0, "{result}");
    let (code, result) = dir.one(&[
        "check",
        "count()",
        "--json",
        "--inventory-state",
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "{result}");
    assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
}

#[test]
fn missing_observation_input_does_not_create_its_parent() {
    let dir = Temp::new();
    let path = dir.default_state();
    save_state(&path, &state(DiscoveryMode::Full));
    let query = dir.0.join("absent/query.cql");
    let request = dir.0.join("request.json");
    fs::write(&request, json!({"schema_version":1,"action":{"kind":"import-query-observations",
        "query_file":query,"result_file":dir.0.join("absent/result.json"),"environment":environment(),
        "source":source(),"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z",
        "retrieved_at":"2026-01-03T00:00:00Z","caller_assertion":"exact-query-result-target-window"}}).to_string()).unwrap();
    let before = fs::read(&path).unwrap();
    let output = dir
        .binary()
        .args(["env", "inventory", "--json", "--state"])
        .arg(&path)
        .arg("--request")
        .arg(request)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!dir.0.join("absent").exists());
    assert_eq!(fs::read(path).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn dangling_snapshot_and_default_state_symlinks_are_errors() {
    use std::os::unix::fs::symlink;
    let dir = Temp::new();
    let active = dir.0.join("snapshot/pack.json");
    private_directory(active.parent().unwrap());
    symlink(dir.0.join("missing/pack.json"), &active).unwrap();
    let mut state = state(DiscoveryMode::Full);
    attach(&mut state, &active, "0".repeat(64));
    let path = dir.default_state();
    save_state(&path, &state);
    let (code, result) = dir.one(&["check", "count()", "--json"]);
    assert_eq!(code, 1, "{result}");
    assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
    assert!(!dir.0.join("missing").exists());
    fs::remove_file(&path).unwrap();
    symlink(dir.0.join("missing/state.json"), &path).unwrap();
    let (code, result) = dir.one(&["check", "count()", "--json"]);
    assert_eq!(code, 1, "{result}");
    assert!(diagnostic(&result, "CQL_QUICK_INVENTORY", "error"));
}

#[test]
fn assessment_reuses_pack_in_all_input_modes_without_writing_leads() {
    let dir = Temp::new();
    let mut pack = pack(true, "2026-01-02T00:00:00Z");
    pack.data.fields[0]["coverage"]["rate"] = json!(0.5);
    pack.content_digest = pack.digest().unwrap();
    let pack_path = dir.0.join("snapshot/pack.json");
    save_pack(&pack_path, &pack);
    let mut state = state(DiscoveryMode::Quick);
    attach(&mut state, &pack_path, pack.content_digest);
    let path = dir.default_state();
    save_state(&path, &state);
    let before = fs::read(&path).unwrap();
    let request = json!({"schema_version":1,"query":"#repo=sample | groupBy([user], limit=10)",
        "result":{"result":[{"user":"example","_count":1}]}});
    let request_path = dir.0.join("assess.json");
    fs::write(&request_path, request.to_string()).unwrap();
    let query_path = dir.0.join("query.cql");
    fs::write(&query_path, "#repo=sample | groupBy([user], limit=10)").unwrap();
    let result_path = dir.0.join("result.json");
    fs::write(&result_path, request["result"].to_string()).unwrap();
    for args in [
        vec![
            "assess",
            "--request",
            request_path.to_str().unwrap(),
            "--json",
        ],
        vec![
            "assess",
            "--query-file",
            query_path.to_str().unwrap(),
            "--result",
            result_path.to_str().unwrap(),
            "--inventory-state",
            path.to_str().unwrap(),
            "--json",
        ],
    ] {
        let (code, result) = dir.one(&args);
        assert_eq!(code, 1, "{result}");
        assert!(finding(&result, "RESULT_KEY_COVERAGE"), "{result}");
        assert_inventory_target_message(&result, "findings", DiscoveryMode::Quick);
    }
    let (code, rows) = dir.run(&["assess", "--jsonl"], format!("{request}\n").as_bytes());
    assert_eq!(code, 1, "{rows:?}");
    assert!(finding(&rows[0], "RESULT_KEY_COVERAGE"));
    assert_inventory_target_message(&rows[0], "findings", DiscoveryMode::Quick);
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn assessment_does_not_turn_the_query_ledger_into_population_rates() {
    let dir = Temp::new();
    let mut state = state(DiscoveryMode::Full);
    state.query_observations.push(
        QueryObservation::from_result(
            b"#repo=sample | select([user]) | head(2)",
            br#"{"result":[{"user":"example"}]}"#,
            environment(),
            source(),
            "2026-02-01T00:00:00Z".into(),
            "2026-02-02T00:00:00Z".into(),
            "2026-02-03T00:00:00Z".into(),
            QueryResultAssertion::ExactQueryResultTargetWindow,
            dir.0.join("audit.json").to_string_lossy().into_owned(),
        )
        .unwrap(),
    );
    let path = dir.default_state();
    save_state(&path, &state);
    let before = fs::read(&path).unwrap();
    let (code, checked) = dir.one(&[
        "check",
        "#repo=sample | user=* | count()",
        "--require-observed",
        "--json",
    ]);
    assert_eq!(code, 0, "{checked}");
    assert_eq!(checked["outcome"], "ready");
    assert!(diagnostic(&checked, "CQL_QUERY_OBSERVATION", "warning"));
    let request = json!({"schema_version":1,"query":"#repo=sample | groupBy([user], limit=10)",
        "result":{"result":[{"user":"example","_count":1}]}});
    let (code, rows) = dir.run(&["assess", "--jsonl"], format!("{request}\n").as_bytes());
    assert_eq!(code, 0, "{rows:?}");
    assert!(!finding(&rows[0], "RESULT_KEY_COVERAGE"));
    assert_inventory_target_message(&rows[0], "findings", DiscoveryMode::Full);
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn default_unconfirmed_scout_leaves_offline_query_commands_unchanged() {
    let temp = Temp::new();
    let query = "#repo=sample user=* | count()";
    let query_file = temp.0.join("query.cql");
    let result_file = temp.0.join("result.json");
    fs::write(&query_file, query).unwrap();
    fs::write(&result_file, r#"{"result":[{"_count":"5"}]}"#).unwrap();
    let commands = [
        vec!["check", "--json", "count()"],
        vec!["check", "--json", "--require-observed", query],
        vec!["generate", "--json", "--intent", "count events"],
        vec![
            "generate",
            "--json",
            "--require-observed",
            "--intent",
            "count events where user is alice",
        ],
        vec![
            "assess",
            "--json",
            "--query-file",
            query_file.to_str().unwrap(),
            "--result",
            result_file.to_str().unwrap(),
        ],
    ];
    let baseline: Vec<_> = commands
        .iter()
        .map(|args| temp.binary().args(args).output().unwrap())
        .collect();
    let scout = |action: Value| {
        let request = temp.0.join("request.json");
        fs::write(
            &request,
            json!({"schema_version":1,"action":action}).to_string(),
        )
        .unwrap();
        let (code, result) = temp.one(&[
            "env",
            "inventory",
            "--json",
            "--state",
            temp.default_state().to_str().unwrap(),
            "--request",
            request.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "{result}");
        result
    };
    let plan = scout(json!({"kind":"prepare-scout","environment":environment(),
        "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"}));
    let compare = |phase| {
        for (args, expected) in commands.iter().zip(&baseline) {
            let actual = temp.binary().args(args).output().unwrap();
            assert_eq!(
                (actual.status, &actual.stdout, &actual.stderr),
                (expected.status, &expected.stdout, &expected.stderr),
                "{phase}: {args:?}: {}",
                String::from_utf8_lossy(&actual.stdout)
            );
        }
        let (code, selected) = temp.one(&[
            "check",
            "--json",
            "--inventory-state",
            temp.default_state().to_str().unwrap(),
            "count()",
        ]);
        assert_eq!(code, 1, "{selected}");
        assert!(diagnostic(&selected, "CQL_QUICK_INVENTORY", "error"));
    };
    compare("prepared");
    let scout_result = temp.0.join("scout.json");
    fs::write(
        &scout_result,
        json!({"result":[{"#repo":"sample","#type":"logs","events":5}]}).to_string(),
    )
    .unwrap();
    scout(json!({"kind":"import-scout","result_file":scout_result,
        "arguments":plan["action"]["arguments"],"retrieved_at":"2026-01-02T00:00:00Z"}));
    compare("imported");
    scout(json!({"kind":"set-discovery-mode","mode":"quick"}));
    compare("mode changed");
    scout(
        json!({"kind":"record-failure","stage":"scout","source_id":null,
        "message":"Synthetic search did not complete","recorded_at":"2026-01-02T01:00:00Z"}),
    );
    compare("failure recorded");
}

#[test]
fn ordinary_family_mismatch_keeps_missing_field_warning_exit() {
    let temp = Temp::new();
    let mut data = pack(true, "2026-01-02T00:00:00Z").data;
    data.sources[0]["selectors"]["event_family"] = json!("ProcessEvent");
    let pack = Pack::new(environment(), "2026-01-02T00:00:00Z".into(), data).unwrap();
    let path = temp.0.join("pack.json");
    save_pack(&path, &pack);
    let (exit, result) = temp.one(&[
        "check",
        "--json",
        "--pack",
        path.to_str().unwrap(),
        "--fail-on-warning",
        "#repo=sample #event_simpleName=FileEvent | never_seen=* | count()",
    ]);
    assert_eq!(exit, 1, "{result}");
    assert_eq!(result["outcome"], "needs-fix");
    assert!(diagnostic(&result, "CQL_UNMAPPED_FIELD", "warning"));
}

#[test]
fn inspect_bridges_exact_inventory_source_ids() {
    let temp = Temp::new();
    let mut data = pack(true, "2026-01-02T00:00:00Z").data;
    data.sources[0]["id"] = json!("env:repo:legacy-slug");
    data.fields[0]["source_id"] = json!("env:repo:legacy-slug");
    for (id, selectors) in [
        (
            "typed",
            json!({"repo":"sample","type":"logs","sourcetype":"logs"}),
        ),
        ("type-only", json!({"type":"logs"})),
        (
            "narrow",
            json!({"repo":"sample","type":"other","sourcetype":"parser-alias"}),
        ),
        (
            "family",
            json!({"repo":"other","event_family":"ProcessEvent"}),
        ),
    ] {
        let mut row = data.sources[0].clone();
        row["id"] = json!(format!("env:repo:{id}"));
        row["selectors"] = selectors;
        data.sources.push(row);
    }
    let input = Pack::new(environment(), "2026-01-02T00:00:00Z".into(), data).unwrap();
    let file = temp.0.join("pack.json");
    save_pack(&file, &input);
    let file = file.to_str().unwrap();
    for flag in [None, Some("--summary")] {
        let args = ["env", "inspect", file].into_iter().chain(flag);
        let (code, view) = temp.document(&args.collect::<Vec<_>>());
        assert_eq!(code, 0);
        let sources = view["sources"].as_array().unwrap();
        assert_eq!(sources[0]["id"], "env:repo:legacy-slug");
        for (row, scope) in sources.iter().take(3).zip([
            source(),
            Scope {
                type_: Some("logs".into()),
                ..source()
            },
            Scope {
                type_: Some("logs".into()),
                ..Scope::default()
            },
        ]) {
            assert_eq!(row["inventory_source_id"], discovery::source_id(&scope));
        }
        for row in &sources[3..] {
            assert!(row.get("inventory_source_id").is_none(), "{row}");
        }
    }
    let (code, full) = temp.document(&["env", "inspect", file, "--full"]);
    assert_eq!(code, 0);
    assert_eq!(full, serde_json::to_value(&input).unwrap());
}

#[test]
fn inspect_distinguishes_filtered_views_misses_and_truncation() {
    let temp = Temp::new();
    let mut data = pack(true, "2026-01-02T00:00:00Z").data;
    let mut second = data.fields[0].clone();
    second["id"] = json!("env:field:sample:host");
    second["path"] = json!("host");
    data.fields.push(second);
    for (index, field_id) in [
        "env:field:sample:user",
        "env:field:sample:user",
        "env:field:sample:host",
    ]
    .into_iter()
    .enumerate()
    {
        data.values.push(json!({
            "id":format!("env:value:sample:{index}"),"field_id":field_id,"value_kind":"sample",
            "vocabulary":"sampled","evidence_kind":"observed","provenance_ids":["prov:sample"],"value":index
        }));
    }

    let input = Pack::new(environment(), "2026-01-02T00:00:00Z".into(), data).unwrap();
    let file = temp.0.join("pack.json");
    save_pack(&file, &input);
    let file = file.to_str().unwrap();
    let (code, full) = temp.document(&[
        "env", "inspect", file, "--full", "--source", "sample", "--limit", "1",
    ]);
    assert_eq!(code, 0);
    assert_eq!(full["filtered"], true);
    assert!(full.get("content_digest").is_none());
    assert_eq!(full["source_pack_digest"], input.content_digest);
    assert_eq!(full["filter"]["source"], "sample");
    assert_eq!(full["matched_sources"], 1);
    assert_eq!(full["matched_fields"], 2);
    assert_eq!(full["data"]["fields"].as_array().unwrap().len(), 2);
    let (code, compact) =
        temp.document(&["env", "inspect", file, "--source", "sample", "--limit", "1"]);
    assert_eq!(code, 0);
    assert_eq!(compact["matched_sources"], 1);
    assert_eq!(compact["omitted_fields"], 1);
    assert_eq!(compact["omitted_values"], 2);
    assert_eq!(compact["values"].as_array().unwrap().len(), 1);
    assert_eq!(compact["fields"].as_array().unwrap().len(), 1);
    for flag in [None, Some("--full")] {
        for (source, count) in [("sample", 1), ("missing", 0)] {
            let args = [
                "env", "inspect", file, "--source", source, "--field", "absent",
            ]
            .into_iter()
            .chain(flag);
            let (code, view) = temp.document(&args.collect::<Vec<_>>());
            assert_eq!(code, 0);
            assert_eq!(view["matched_sources"], count);
            assert_eq!(view["matched_fields"], 0);
        }
    }
}

#[test]
fn inspect_reads_the_saved_inventory_active_pack() {
    let temp = Temp::new();
    let pack_path = temp.0.join("snapshot/pack.json");
    let pack = pack(true, "2026-01-02T00:00:00Z");
    save_pack(&pack_path, &pack);
    let mut active = state(DiscoveryMode::Quick);
    attach(&mut active, &pack_path, pack.content_digest.clone());
    let chosen = temp.0.join("chosen/state.json");
    for path in [temp.default_state(), chosen.clone()] {
        save_state(&path, &active);
    }
    let file = pack_path.to_str().unwrap();
    let chosen = chosen.to_str().unwrap();
    for flags in [
        &["--summary"][..],
        &["--full"],
        &["--source", "sample"],
        &["--field", "user"],
    ] {
        let (code, expected) = temp.document(&[&["env", "inspect", file], flags].concat());
        assert_eq!(code, 0, "{expected}");
        for selection in [&[][..], &["--state", chosen]] {
            let args = [&["env", "inspect"], selection, flags].concat();
            assert_eq!(temp.document(&args), (0, expected.clone()), "{args:?}");
        }
    }

    let failure = |args: &[&str], message: Option<&str>| {
        let before = [temp.default_state(), PathBuf::from(chosen)].map(|path| fs::read(path).ok());
        let output = temp.binary().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        if let Some(message) = message {
            let error: Value = serde_json::from_slice(&output.stderr).unwrap();
            assert_eq!(error["code"], "CLI_INPUT", "{error}");
            assert!(
                error["message"].as_str().unwrap().starts_with(message),
                "{error}"
            );
        }
        let after = [temp.default_state(), PathBuf::from(chosen)].map(|path| fs::read(path).ok());
        assert_eq!(before, after, "{args:?}");
    };
    failure(&["env", "inspect", file, "--state", chosen], None);
    let missing = temp.0.join("missing/state.json");
    failure(
        &["env", "inspect", "--state", missing.to_str().unwrap()],
        Some("Selected inventory state does not exist."),
    );
    save_state(Path::new(chosen), &state(DiscoveryMode::Quick));
    failure(
        &["env", "inspect", "--state", chosen, "--summary"],
        Some("The inventory has no active pack yet."),
    );
    fs::remove_file(temp.default_state()).unwrap();
    failure(
        &["env", "inspect", "--summary"],
        Some("No saved inventory."),
    );
}

#[test]
fn inspect_shows_value_shapes_from_the_pack_and_saved_observations() {
    let temp = Temp::new();
    let other = Scope {
        repo: Some("other".into()),
        ..Scope::default()
    };
    let date = "2026-01-02T00:00:00Z";
    let mut data = pack(true, date).data;
    // A legacy source slug still maps to its repository's inventory source.
    let slug = "env:repo:legacy-slug";
    data.sources[0]["id"] = json!(slug);
    data.fields[0]["source_id"] = json!(slug);
    data.fields[0]["value_shapes"] = json!(["text"]);
    let field = |id: &str, source: &str, path: &str, tag: bool| {
        json!({"id":id,"source_id":source,"path":path,"data_type":"unknown","is_tag":tag,
            "evidence_kind":"observed","coverage":{"observed":true},"provenance_ids":["prov:sample"]})
    };
    data.fields
        .push(field("env:field:sample:#user", slug, "user", true));
    data.fields
        .push(field("env:field:sample:host", slug, "host", false));
    let other_id = discovery::source_id(&other);
    let mut other_source = data.sources[0].clone();
    other_source["id"] = json!(other_id);
    other_source["name"] = json!("other");
    other_source["selectors"] = json!({"repo":"other"});
    data.sources.push(other_source);
    data.fields
        .push(field("env:field:other:user", &other_id, "user", false));
    data.values.push(
        json!({"id":"env:value:sample:host","field_id":"env:field:sample:host",
        "value_kind":"sample","vocabulary":"sampled","evidence_kind":"observed",
        "provenance_ids":["prov:sample"],"value":"192.0.2.10"}),
    );
    let input = Pack::new(environment(), date.into(), data).unwrap();
    let pack_path = temp.0.join("snapshot/pack.json");
    save_pack(&pack_path, &input);
    let file = pack_path.to_str().unwrap();

    let shapes = |view: &Value| {
        view["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["id"].as_str().unwrap().to_string(),
                    row["value_shapes"].clone(),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    // An explicit pack is read alone: stored hints and the shapes of stored values.
    let (code, view) = temp.document(&["env", "inspect", file, "--field", "user"]);
    assert_eq!(code, 0, "{view}");
    assert_eq!(
        shapes(&view),
        [
            ("env:field:other:user".into(), json!([])),
            ("env:field:sample:#user".into(), json!([])),
            ("env:field:sample:user".into(), json!(["text"])),
        ]
        .into()
    );
    let (_, view) = temp.document(&["env", "inspect", file, "--field", "host"]);
    assert_eq!(view["fields"][0]["value_shapes"], json!(["bare_ip"]));
    assert_eq!(view["values"][0]["value"], "192.0.2.10");
    let (_, full) = temp.document(&["env", "inspect", file, "--full"]);
    assert_eq!(full["enriched"], true);
    assert_eq!(full["source_pack_digest"], input.content_digest);
    assert!(full.get("content_digest").is_none());
    let host = full["data"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "env:field:sample:host")
        .unwrap();
    assert_eq!(host["value_shapes"], json!(["bare_ip"]));
    // Records without derived hints keep their stored form.
    let tag = full["data"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "env:field:sample:#user")
        .unwrap();
    assert!(tag.get("value_shapes").is_none());

    // The inventory adds what its saved and captured searches saw on the same field.
    let mut active = state(DiscoveryMode::Full);
    active
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic source".into(),
            vec![source(), other.clone()],
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    attach(&mut active, &pack_path, input.content_digest.clone());
    let observation = |query: &str, rows: Value, assertion: QueryResultAssertion| {
        QueryObservation::from_result(
            query.as_bytes(),
            json!({"result":rows}).to_string().as_bytes(),
            environment(),
            source(),
            "2026-01-01T00:00:00Z".into(),
            "2026-01-01T00:15:00Z".into(),
            "2026-01-01T00:16:00Z".into(),
            assertion,
            temp.0.join("audit.json").to_string_lossy().into_owned(),
        )
        .unwrap()
    };
    active.query_observations.push(observation(
        "#repo=sample | select([user])",
        json!([{"user":"SYNTH\\analyst"}]),
        QueryResultAssertion::ExactQueryResultTargetWindow,
    ));
    active.captured_observations.push(observation(
        "#repo=sample | select([#user])",
        json!([{"#user":"192.0.2.10:443"}]),
        QueryResultAssertion::ClientHookCapture,
    ));
    let state_path = temp.0.join("chosen/state.json");
    save_state(&state_path, &active);
    let state_file = state_path.to_str().unwrap();
    let before = [
        fs::read(&state_path).unwrap(),
        fs::read(&pack_path).unwrap(),
    ];
    let (code, view) = temp.document(&["env", "inspect", "--state", state_file, "--field", "user"]);
    assert_eq!(code, 0, "{view}");
    assert_eq!(
        shapes(&view),
        [
            ("env:field:other:user".into(), json!([])),
            ("env:field:sample:#user".into(), json!(["ip_with_port"])),
            (
                "env:field:sample:user".into(),
                json!(["domain_user", "text"])
            ),
        ]
        .into()
    );
    assert_eq!(view["pack_id"], input.content_digest);
    let (_, limited) = temp.document(&[
        "env", "inspect", "--state", state_file, "--field", "user", "--limit", "1",
    ]);
    assert_eq!(limited["fields"].as_array().unwrap().len(), 1);
    assert_eq!(limited["omitted_fields"], 2);
    let (_, filtered) = temp.document(&[
        "env", "inspect", "--state", state_file, "--full", "--source", slug,
    ]);
    assert_eq!(filtered["filtered"], true);
    assert_eq!(filtered["enriched"], true);
    assert_eq!(filtered["source_pack_digest"], input.content_digest);
    assert!(filtered.get("content_digest").is_none());
    let (_, summary) = temp.document(&["env", "inspect", "--state", state_file, "--summary"]);
    assert!(summary.get("fields").is_none());
    assert!(!summary.to_string().contains("value_shapes"));
    let (_, overview) = temp.document(&["env", "inspect", "--state", state_file]);
    assert!(!overview.to_string().contains("value_shapes"));
    // Reading changes neither the inventory nor the pack.
    assert_eq!(
        [
            fs::read(&state_path).unwrap(),
            fs::read(&pack_path).unwrap()
        ],
        before
    );

    // A pack without derived hints returns its stored snapshot, digest included.
    let plain_path = temp.0.join("plain/pack.json");
    let plain = pack(true, date);
    save_pack(&plain_path, &plain);
    let (_, full) = temp.document(&["env", "inspect", plain_path.to_str().unwrap(), "--full"]);
    assert_eq!(full, serde_json::to_value(&plain).unwrap());
}

#[test]
fn import_replace_rejects_input_aliases_and_keeps_real_output_replacement() {
    let temp = Temp::new();
    let descriptor = temp.0.join("environment.json");
    fs::write(&descriptor, serde_json::to_vec(&environment()).unwrap()).unwrap();
    let descriptor = descriptor.to_str().unwrap();
    let native = temp.0.join("original.json");
    let pack = pack(true, "2026-01-02T00:00:00Z");
    save_pack(&native, &pack);
    let legacy_root = temp.0.join("legacy");
    let legacy = legacy_root.join("environment");
    private_directory(&legacy);
    for (name, rows) in [
        ("sources", &pack.data.sources),
        ("fields", &pack.data.fields),
        ("provenance", &pack.data.provenance),
        ("values", &pack.data.values),
        ("annotations", &pack.data.annotations),
    ] {
        let content = rows
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(legacy.join(format!("{name}.jsonl")), content).unwrap();
    }
    let run_import = |from: &Path, out: &Path| {
        temp.binary()
            .current_dir(&legacy)
            .args(["env", "import", "--from"])
            .arg(from)
            .args(["--out"])
            .arg(out)
            .args(["--environment", descriptor, "--replace"])
            .output()
            .unwrap()
    };
    for (from, out) in [
        (&legacy_root, legacy.join("sources.jsonl")),
        (&legacy_root, legacy.join("fields.jsonl")),
        (&legacy_root, legacy.join("provenance.jsonl")),
        (&legacy_root, legacy.join("values.jsonl")),
        (&legacy_root, legacy.join("annotations.jsonl")),
        (&native, legacy_root.join("../original.json")),
        (&native, legacy_root.join("../environment.json")),
    ] {
        let before = fs::read(&out).unwrap();
        let result = run_import(from, &out);
        assert_eq!(
            result.status.code(),
            Some(2),
            "{}: {}",
            out.display(),
            String::from_utf8_lossy(&result.stdout)
        );
        let error: Value = serde_json::from_slice(&result.stderr).unwrap();
        let message = error["message"].as_str().unwrap();
        assert!(
            message.contains(out.file_name().unwrap().to_str().unwrap()),
            "{error}"
        );
        assert!(message.contains("separate output path"), "{error}");
        assert!(result.stdout.is_empty());
        assert_eq!(fs::read(&out).unwrap(), before);
    }

    let fields = legacy.join("fields.jsonl");
    let before = fs::read(&fields).unwrap();
    let result = run_import(&legacy_root, Path::new("missing/../fields.jsonl"));
    assert_eq!(result.status.code(), Some(2), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("separate output path"));
    assert_eq!(fs::read(&fields).unwrap(), before);
    assert!(!legacy.join("missing").exists());
    for name in ["values.jsonl", "annotations.jsonl"] {
        let path = legacy.join(name);
        fs::remove_file(&path).unwrap();
        let result = run_import(&legacy_root, &path);
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("separate output path"));
        assert!(!path.exists());
    }

    let output = temp.0.join("output.json");
    let (first, second) = (
        run_import(&legacy_root, &output),
        run_import(&native, &output),
    );
    assert!(first.status.success(), "{first:?}");
    assert!(second.status.success(), "{second:?}");
    assert_eq!(
        cqlmatic::storage::read_pack(&output)
            .unwrap()
            .content_digest,
        pack.content_digest
    );
}

#[cfg(unix)]
#[test]
fn import_clamps_extra_parent_steps_at_the_filesystem_root() {
    let temp = Temp::new();
    let directory = temp.0.canonicalize().unwrap();
    let input = directory.join("original.json");
    let output = directory.join("output.json");
    let pack = pack(true, "2026-01-02T00:00:00Z");
    save_pack(&input, &pack);
    let original = fs::read(&input).unwrap();
    let mut destination = directory.join("missing");
    for _ in 0..directory.components().count() + 1 {
        destination.push("..");
    }
    destination.extend(output.components().skip(1));
    let result = temp
        .binary()
        .args(["env", "import", "--from"])
        .arg(&input)
        .arg("--out")
        .arg(&destination)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(fs::read(&input).unwrap(), original);
    assert_eq!(
        cqlmatic::storage::read_pack(&output)
            .unwrap()
            .content_digest,
        pack.content_digest
    );
}

#[test]
fn import_replace_accepts_an_environment_from_standard_input() {
    let temp = Temp::new();
    let native = temp.0.join("original.json");
    let output = temp.0.join("output.json");
    let pack = pack(true, "2026-01-02T00:00:00Z");
    save_pack(&native, &pack);
    fs::write(&output, b"previous output").unwrap();
    let mut child = temp
        .binary()
        .current_dir(&temp.0)
        .args(["env", "import", "--from"])
        .arg(&native)
        .args(["--out"])
        .arg(&output)
        .args(["--environment", "-", "--replace"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&environment()).unwrap())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        cqlmatic::storage::read_pack(&output)
            .unwrap()
            .content_digest,
        pack.content_digest
    );
}

#[test]
fn catalog_exact_function_name_ranks_first_in_contracts() {
    let temp = Temp::new();
    for (term, name) in [
        ("in", "in"),
        ("IF", "if"),
        ("sort", "sort"),
        ("match", "match"),
        ("eval", "eval"),
        ("pow", "math:pow"),
        ("rdns", "rdns"),
    ] {
        let (code, rows) = temp.document(&["catalog", "--functions", term]);
        assert_eq!(code, 0);
        let names: Vec<_> = rows
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.first().copied(), Some(name), "{term}: {names:?}");
        assert_eq!(
            names[1..],
            cqlmatic::catalog::FUNCTIONS
                .iter()
                .map(|f| f.name)
                .filter(|f| *f != name && f.to_lowercase().contains(&term.to_lowercase()))
                .take(9)
                .collect::<Vec<_>>(),
            "{term}"
        );
    }
}

#[test]
fn catalog_exact_function_name_ranks_first_in_knowledge() {
    let temp = Temp::new();
    for (term, name) in [
        ("in", "in"),
        ("IF", "if"),
        ("sort", "sort"),
        ("match", "match"),
        ("eval", "eval"),
    ] {
        let exact = cqlmatic::catalog::function(name).unwrap().reference_id;
        for flag in [None, Some("--full")] {
            let cmd = ["catalog", term]
                .into_iter()
                .chain(flag)
                .collect::<Vec<_>>();
            let (code, rows) = temp.document(&cmd);
            assert_eq!(code, 0);
            let rows = rows.as_array().unwrap();
            assert_eq!(rows[0]["id"], exact, "{term}: {rows:?}");
            let previous = cqlmatic::catalog::search(term, 10, flag.is_some());
            assert_eq!(
                rows[1..],
                previous
                    .into_iter()
                    .filter(|row| row["id"] != exact)
                    .take(9)
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn packaged_help_and_installed_skill_surface_inspect_paging_full_and_check_brief() {
    let temp = Temp::new();

    let inspect_help = temp
        .binary()
        .args(["env", "inspect", "--help"])
        .output()
        .unwrap();
    assert!(inspect_help.status.success());
    let inspect_help_text = String::from_utf8(inspect_help.stdout).unwrap();
    assert!(
        inspect_help_text.contains("env inspect --source <id> --full"),
        "{inspect_help_text}"
    );
    assert!(
        inspect_help_text.contains("--offset"),
        "{inspect_help_text}"
    );
    assert!(
        inspect_help_text.contains("--continuation"),
        "{inspect_help_text}"
    );
    assert!(inspect_help_text.contains("data."), "{inspect_help_text}");

    let check_help = temp.binary().args(["check", "--help"]).output().unwrap();
    assert!(check_help.status.success());
    let check_help_text = String::from_utf8(check_help.stdout).unwrap();
    assert!(check_help_text.contains("--brief"), "{check_help_text}");

    let skill_dir = temp.0.join("installed-skills");
    let installed = temp
        .binary()
        .args(["skill", "install", "--dir"])
        .arg(&skill_dir)
        .output()
        .unwrap();
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let root = skill_dir.join("cqlmatic-companion");
    let skill = fs::read_to_string(root.join("SKILL.md")).unwrap();
    let env_ref = fs::read_to_string(root.join("references/ENVIRONMENT.md")).unwrap();
    let mcp_ref = fs::read_to_string(root.join("references/MCP-COMPANION.md")).unwrap();

    // First `cqlmatic check` example in SKILL.md uses `--json --brief`.
    let first_check_pos = skill
        .find("cqlmatic check ")
        .expect("check example in SKILL.md");
    assert!(
        skill[first_check_pos..]
            .starts_with("cqlmatic check --file .local/query.cql --json --brief"),
        "expected compact check first in SKILL.md: {}",
        &skill[first_check_pos..skill.len().min(first_check_pos + 120)]
    );
    assert!(skill.contains("--source ID --full"), "{skill}");
    assert!(skill.contains("--offset N --continuation TOKEN"), "{skill}");
    assert!(skill.contains("data.fields"), "{skill}");

    assert!(env_ref.contains("--source SOURCE_ID --full"), "{env_ref}");
    assert!(
        env_ref.contains("--offset N --continuation TOKEN"),
        "{env_ref}"
    );
    assert!(
        !env_ref.contains("reserve --full for tasks that need the entire snapshot"),
        "{env_ref}"
    );

    assert!(mcp_ref.contains("--source ID --full"), "{mcp_ref}");
    assert!(
        mcp_ref.contains("--offset N --continuation TOKEN"),
        "{mcp_ref}"
    );
    assert!(
        mcp_ref.contains("cqlmatic check --file .local/query.cql --json --brief"),
        "{mcp_ref}"
    );
    assert!(
        !mcp_ref.contains("reserve --full for a specific need"),
        "{mcp_ref}"
    );
}
