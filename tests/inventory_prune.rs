#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    environment::{Pack, PackData},
    inventory::{DiscoveryRun, InventoryCaptureBoundary, InventoryRequest, InventoryState},
    mcp, storage,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
    sync::atomic::{AtomicU64, Ordering},
};

const NOW: &str = "2026-01-02T00:00:00Z";

struct Inventory {
    root: PathBuf,
    state: PathBuf,
}

impl Inventory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "cqlmatic-retention-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self {
            state: root.join("inventory").join("state.json"),
            root,
        }
    }

    fn request(&self, action: Value, flags: &[&str]) -> Output {
        let request = self.root.join("request.json");
        fs::write(
            &request,
            serde_json::to_vec(&json!({"schema_version":1,"action":action})).unwrap(),
        )
        .unwrap();
        let binary = std::env::var_os("CQLMATIC_TEST_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_cqlmatic").into());
        cli_support::binary_in(binary, &self.root)
            .args(["env", "inventory", "--json", "--state"])
            .arg(&self.state)
            .arg("--request")
            .arg(request)
            .args(flags)
            .output()
            .unwrap()
    }

    fn status(&self) -> Output {
        self.status_with(&[])
    }

    fn status_with(&self, flags: &[&str]) -> Output {
        let binary = std::env::var_os("CQLMATIC_TEST_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_cqlmatic").into());
        cli_support::binary_in(binary, &self.root)
            .args(["status", "--json", "--state"])
            .arg(&self.state)
            .args(flags)
            .output()
            .unwrap()
    }

    fn read(&self) -> InventoryState {
        serde_json::from_slice(&fs::read(&self.state).unwrap()).unwrap()
    }

    fn write(&self, state: &InventoryState) {
        fs::create_dir_all(self.state.parent().unwrap()).unwrap();
        fs::write(&self.state, serde_json::to_vec_pretty(state).unwrap()).unwrap();
    }

    fn import_action(&self, day: u32) -> Value {
        let pack = Pack::new(
            serde_json::from_value(json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"})).unwrap(),
            format!("2026-01-{day:02}T00:00:00Z"),
            PackData {
                sources: vec![json!({"id":format!("env:repo:source-{day}"),"kind":"source",
                    "name":format!("Source {day}"),"inventory_status":"observed-only","selectors":{"type":format!("source-{day}")},
                    "provenance_ids":["prov:synthetic"]})],
                provenance: vec![json!({"id":"prov:synthetic","source_type":"mcp-observation",
                    "canonical_source":"Synthetic pack","retrieved_at":NOW,
                    "redaction_status":"none","coverage_status":"observed-only"})],
                ..Default::default()
            },
        ).unwrap();
        let input = self.root.join("pack.json");
        fs::write(&input, serde_json::to_vec(&pack).unwrap()).unwrap();
        json!({"kind":"import-pack","pack_file":input})
    }

    fn confirm(&self) {
        ok(self.request(
            json!({
                "kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"
            }),
            &[],
        ));
        ok(self.request(
            json!({
                "kind":"confirm-target",
                "environment":{"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"},
                "scope":"selected-sources","context":"Synthetic sources",
                "expected_sources":[{"type":"discovered-source"}]
            }),
            &[],
        ));
    }

    fn prepare(&self) -> DiscoveryRun {
        let mut action = json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z",
            "end":NOW,"max_queries":4,"max_seconds":600});
        let index = self.read().discovery_runs.len();
        action["max_queries"] = json!(index + 4);
        ok(self.request(action, &[]));
        self.read().discovery_runs[index].clone()
    }

    fn settle(&self, index: usize, events: u64) -> Value {
        let next = ok(self.request(json!({"kind":"next-probe","run_index":index}), &[]));
        let id = &next["action"]["probe"]["probe_id"];
        assert!(id.is_string(), "{next}");
        let result = self.root.join("result.json");
        fs::write(&result, json!({"result":[{"events":events}]}).to_string()).unwrap();
        ok(self.request(
            json!({"kind":"discovery-step","run_index":index,"answers":[
                {"probe_id":id,"result_file":result}
            ]}),
            &[],
        ))
    }

    fn historical_run(&self) -> DiscoveryRun {
        self.confirm();
        let run = self.prepare();
        let reply = self.settle(0, 10);
        assert_eq!(
            reply["status"]["discovery_runs"][0]["status"], "complete",
            "{reply}"
        );
        ok(self.request(self.import_action(1), &[]));
        run
    }

    fn imports(&self) -> PathBuf {
        self.confirm();
        ok(self.request(self.import_action(1), &[]));
        ok(self.request(self.import_action(2), &[]));
        self.read().packs[0].path.clone().into()
    }
}

impl Drop for Inventory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn ok(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn prune(dry_run: bool) -> Value {
    json!({"kind":"prune","dry_run":dry_run})
}

#[test]
fn imports_refuse_damaged_or_missing_snapshots_without_changing_state() {
    let inventory = Inventory::new();
    let retained = inventory.imports();
    let active = inventory.read().active_pack.unwrap().path;
    let before = fs::read(&inventory.state).unwrap();
    let incoming = inventory.import_action(3);
    let refuse = |code: &str| {
        let result = inventory.request(incoming.clone(), &[]);
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        let diagnostic: Value = serde_json::from_slice(&result.stderr).unwrap();
        assert_eq!(diagnostic["code"], code, "{diagnostic}");
        assert_eq!(fs::read(&inventory.state).unwrap(), before);
    };
    let original = fs::read(&retained).unwrap();
    fs::remove_file(&retained).unwrap();
    refuse("INVENTORY_INPUT");

    let damaged = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        let at = bytes.windows(8).position(|w| w == b"Source 1").unwrap();
        bytes[at] = b'X';
        bytes
    };
    fs::write(&retained, damaged(&original)).unwrap();
    refuse("PACK_DIGEST");
    fs::write(&retained, &original).unwrap();

    let active_bytes = fs::read(&active).unwrap();
    fs::write(&active, damaged(&active_bytes)).unwrap();
    refuse("PACK_DIGEST");
    fs::write(&active, &original).unwrap();
    refuse("INVENTORY_EVIDENCE");
    fs::write(&active, &active_bytes).unwrap();
    fs::write(&retained, &active_bytes).unwrap();
    refuse("INVENTORY_EVIDENCE");
}

#[test]
fn status_reports_unavailable_history_and_a_new_inventory_can_import_the_active_pack() {
    let inventory = Inventory::new();
    let retained = inventory.imports();
    let active = PathBuf::from(inventory.read().active_pack.unwrap().path);
    let before = fs::read(&inventory.state).unwrap();

    for (contents, issue) in [
        (None, "does not exist"),
        (Some(b"{".to_vec()), "Invalid pack JSON"),
        (Some(fs::read(&active).unwrap()), "digest differs"),
    ] {
        if let Some(contents) = contents {
            fs::write(&retained, contents).unwrap();
        } else {
            fs::remove_file(&retained).unwrap();
        }
        let status = ok(inventory.status());
        assert_eq!(status["active_pack"]["path"], json!(active));
        let guidance = status["next_actions"].as_array().unwrap();
        assert!(
            guidance
                .iter()
                .filter_map(Value::as_str)
                .any(|step| { step.contains(retained.to_str().unwrap()) && step.contains(issue) }),
            "{guidance:?}"
        );
        assert_eq!(fs::read(&inventory.state).unwrap(), before);
        let brief = ok(inventory.status_with(&["--brief"]));
        let notices = brief["notices"].as_array().unwrap();
        assert!(
            notices
                .iter()
                .any(|notice| notice["code"] == "INVENTORY_EVIDENCE")
        );
        assert!(!brief.to_string().contains("pack.json"), "{brief}");
    }

    let replacement = Inventory::new();
    replacement.confirm();
    ok(replacement.request(json!({"kind":"import-pack","pack_file":active}), &[]));
    assert!(ok(replacement.status())["active_pack"]["path"].is_string());
}

#[test]
fn status_refuses_a_damaged_active_pack_and_one_of_another_environment() {
    let inventory = Inventory::new();
    inventory.imports();
    let active = inventory.read().active_pack.unwrap().path;
    let refuse = |code: &str, message: &str| {
        let result = inventory.status();
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        let diagnostic: Value = serde_json::from_slice(&result.stderr).unwrap();
        assert_eq!(diagnostic["code"], code, "{diagnostic}");
        let text = diagnostic["message"].as_str().unwrap();
        assert!(text.contains(&active) && text.contains(message), "{text}");
    };
    ok(inventory.status());

    let mut pack: Value = serde_json::from_slice(&fs::read(&active).unwrap()).unwrap();
    pack["data"]["sources"][0]["name"] = json!("Changed");
    fs::write(&active, serde_json::to_vec(&pack).unwrap()).unwrap();
    refuse("PACK_DIGEST", "Pack content digest does not match.");

    let mut pack: Pack = serde_json::from_value(pack).unwrap();
    pack.environment.tenant = "1".repeat(32);
    pack.content_digest = pack.digest().unwrap();
    fs::write(&active, serde_json::to_vec(&pack).unwrap()).unwrap();
    refuse(
        "INVENTORY_EVIDENCE",
        "Referenced pack belongs to another target environment.",
    );
}

#[test]
fn import_after_prune_does_not_read_the_removed_snapshot() {
    let inventory = Inventory::new();
    let retained = inventory.imports();
    let result = ok(inventory.request(prune(false), &[]));
    assert_eq!(result["action"]["removed_count"], 1);
    assert!(!retained.exists());
    let result = ok(inventory.request(inventory.import_action(3), &[]));
    assert_eq!(result["action"]["pack_updated"], true);
    assert!(inventory.read().packs[0].pruned_at.is_some());
}

#[test]
fn import_accepts_a_reformatted_retained_pack() {
    let inventory = Inventory::new();
    let retained = inventory.imports();
    let pack = storage::read_pack(&retained).unwrap();
    fs::write(retained, serde_json::to_vec(&pack).unwrap()).unwrap();
    let result = ok(inventory.request(inventory.import_action(3), &[]));
    assert_eq!(result["action"]["pack_updated"], true);
}

#[test]
fn prune_lists_and_removes_only_leftovers_owned_by_the_selected_inventory() {
    let inventory = Inventory::new();
    inventory.confirm();
    ok(inventory.request(inventory.import_action(1), &[]));
    let saved = inventory.read();
    let active = PathBuf::from(saved.active_pack.unwrap().path);
    let parent = inventory.state.parent().unwrap();
    let prefix = active
        .parent()
        .unwrap()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    let prefix = prefix.rsplit_once('-').unwrap().0;
    let orphan = parent.join(format!("{prefix}-2"));
    let empty = parent.join(format!("{prefix}-5"));
    let complete = parent.join(format!("{prefix}-6"));
    let occupied = parent.join(format!("{prefix}-3"));
    let foreign = parent.join("inventory-000000000000-import-2");
    let shared = parent.join(format!("{prefix}-4"));
    for path in [&occupied, &foreign, &shared, &complete] {
        fs::create_dir(path).unwrap();
        fs::copy(&active, path.join("pack.json")).unwrap();
    }
    for path in [&orphan, &empty] {
        fs::create_dir(path).unwrap();
    }
    let pack = fs::read(&active).unwrap();
    fs::write(orphan.join("pack.json"), &pack[..pack.len() / 2]).unwrap();
    fs::write(empty.join(".pack.json.lock"), b"").unwrap();
    fs::write(orphan.join(".pack.json.lock"), b"").unwrap();
    fs::write(occupied.join("notes.txt"), b"keep").unwrap();

    let mut sibling = inventory.read();
    sibling.packs[0].path = shared.join("pack.json").to_str().unwrap().into();
    sibling.active_pack = Some(sibling.packs[0].clone());
    fs::write(
        parent.join("sibling.json"),
        serde_json::to_vec(&sibling).unwrap(),
    )
    .unwrap();

    let owner = inventory.state.canonicalize().unwrap();
    let key = cqlmatic::sha256_hex(owner.to_str().unwrap().as_bytes());
    let temporary = parent.join(format!(".cqlmatic-{}-1-0.tmp", &key[..12]));
    let legacy = parent.join(".cqlmatic-1-0.tmp");
    let unrelated = parent.join(format!(".cqlmatic-{}-1-no.tmp", &key[..12]));
    for path in [&temporary, &legacy, &unrelated] {
        fs::write(path, b"interrupted write").unwrap();
    }

    let before = fs::read(&inventory.state).unwrap();
    let preview = ok(inventory.request(prune(true), &[]));
    assert_eq!(preview["action"]["eligible_count"], 3, "{preview}");
    let items = preview["action"]["items"].as_array().unwrap();
    for path in [&orphan, &empty, &temporary] {
        assert!(
            items.iter().any(|item| item["path"] == json!(path)),
            "{items:?}"
        );
        assert!(path.exists());
    }

    let applied = ok(inventory.request(prune(false), &[]));
    for action in [&preview["action"], &applied["action"]] {
        assert_eq!(
            unreferenced(action),
            [occupied.as_path(), &complete],
            "{action}"
        );
        assert_eq!(action["kept_count"], 3, "{action}");
    }
    assert_eq!(applied["action"]["removed_count"], 3, "{applied}");
    assert_eq!(applied["action"]["marked_count"], 0);
    assert_eq!(fs::read(&inventory.state).unwrap(), before);
    assert!(!orphan.exists() && !empty.exists() && !temporary.exists());
    for path in [
        &active,
        &occupied,
        &foreign,
        &shared,
        &complete.join("pack.json"),
        &legacy,
        &unrelated,
    ] {
        assert!(path.exists(), "{}", path.display());
    }
    let repeated = ok(inventory.request(prune(false), &[]));
    assert_eq!(repeated["action"]["removed_count"], 0);
}

/// The import folders that prune keeps because no state file in their folder names them.
fn unreferenced(action: &Value) -> Vec<PathBuf> {
    let kept = action["kept"].as_array().unwrap().iter();
    kept.filter(|item| item["reason"] == "unreferenced-import")
        .map(|item| item["path"].as_str().unwrap().into())
        .collect()
}

#[test]
fn prune_keeps_the_map_of_an_inventory_that_was_moved_or_put_away() {
    // Moved to another folder, replaced by an older backup, or set aside after damage: another
    // state file still needs the map, and prune cannot see that file.
    for case in ["moved", "backup", "damaged"] {
        let inventory = Inventory::new();
        inventory.confirm();
        let backup = fs::read(&inventory.state).unwrap();
        ok(inventory.request(inventory.import_action(1), &[]));
        let saved = fs::read(&inventory.state).unwrap();
        let active = PathBuf::from(inventory.read().active_pack.unwrap().path);
        let folder = inventory.root.join("elsewhere");
        fs::create_dir(&folder).unwrap();
        let moved = Inventory {
            root: folder.clone(),
            state: folder.join("state.json"),
        };
        match case {
            "moved" => {
                fs::rename(&inventory.state, &moved.state).unwrap();
                ok(moved.status());
                inventory.confirm();
            }
            "backup" => fs::write(&inventory.state, &backup).unwrap(),
            _ => {
                fs::write(inventory.state.with_file_name("state.json.broken"), b"").unwrap();
                fs::remove_file(&inventory.state).unwrap();
                inventory.confirm();
            }
        }

        for dry_run in [true, false] {
            let action = ok(inventory.request(prune(dry_run), &[]))["action"].take();
            assert_eq!(action["eligible_count"], 0, "{case}: {action}");
            assert_eq!(
                unreferenced(&action),
                [active.parent().unwrap()],
                "{case}: {action}"
            );
        }
        match case {
            "moved" => {
                let status = ok(moved.status());
                assert_eq!(status["active_pack"]["path"], json!(active));
            }
            "backup" => {
                fs::write(&inventory.state, &saved).unwrap();
                ok(inventory.status());
            }
            _ => {
                ok(inventory.request(json!({"kind":"import-pack","pack_file":active}), &[]));
            }
        }
    }
}

#[test]
fn prune_removes_only_an_import_that_never_finished_writing() {
    let inventory = Inventory::new();
    inventory.confirm();
    ok(inventory.request(inventory.import_action(1), &[]));
    let active = PathBuf::from(inventory.read().active_pack.unwrap().path);
    let folder = active.parent().unwrap().to_str().unwrap();
    let folder = PathBuf::from(format!("{}-2", folder.rsplit_once('-').unwrap().0));
    fs::create_dir(&folder).unwrap();
    // Another release can write a pack that this one does not read.
    let mut newer: Value = serde_json::from_slice(&fs::read(&active).unwrap()).unwrap();
    newer["format_version"] = json!(99);
    fs::write(folder.join("pack.json"), newer.to_string()).unwrap();
    let action = ok(inventory.request(prune(false), &[]))["action"].take();
    assert_eq!(unreferenced(&action), [folder.as_path()], "{action}");
    assert_eq!(action["removed_count"], 0, "{action}");

    let pack = fs::read(&active).unwrap();
    fs::write(folder.join("pack.json"), &pack[..pack.len() / 2]).unwrap();
    let action = ok(inventory.request(prune(false), &[]))["action"].take();
    assert_eq!(action["removed_count"], 1, "{action}");
    assert!(!folder.exists() && active.exists());
}

#[test]
fn prune_keeps_every_import_folder_while_a_neighbouring_state_file_cannot_be_read() {
    let inventory = Inventory::new();
    inventory.confirm();
    ok(inventory.request(inventory.import_action(1), &[]));
    let active = PathBuf::from(inventory.read().active_pack.unwrap().path);
    let folder = active.parent().unwrap().to_str().unwrap();
    let folder = PathBuf::from(format!("{}-2", folder.rsplit_once('-').unwrap().0));
    fs::create_dir(&folder).unwrap();
    let neighbour = inventory.state.with_file_name("neighbour.json");
    fs::write(&neighbour, b"{\"format\":\"cqlmatic-inventory-state\",").unwrap();
    for dry_run in [true, false] {
        let action = ok(inventory.request(prune(dry_run), &[]))["action"].take();
        assert_eq!(action["eligible_count"], 0, "{action}");
        assert_eq!(action["warnings"][0]["path"], json!(neighbour), "{action}");
        assert!(folder.exists());
    }
    fs::remove_file(&neighbour).unwrap();
    let action = ok(inventory.request(prune(false), &[]))["action"].take();
    assert_eq!(action["removed_count"], 1, "{action}");
    assert!(!folder.exists());
}

#[test]
fn prune_contract() {
    let parse = |action| {
        serde_json::from_value::<InventoryRequest>(json!({"schema_version":1,"action":action}))
    };
    assert!(parse(json!({"kind":"prune","dry_run":true,"keep_last":1000})).is_ok());
    assert!(parse(json!({"kind":"prune","dry_run":true,"keep_last":1001})).is_err());
    assert!(parse(json!({"kind":"prune","dryrun":true})).is_err());
    assert!(parse(json!({"kind":"prune"})).is_err());
    assert!(parse(json!({"kind":"prune","dry_run":true,"extra":false})).is_err());
    let schema: Value = serde_json::from_str(include_str!("../schemas/inventory.json")).unwrap();
    let schema = schema["$defs"]["InventoryAction"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variant| variant["properties"]["kind"]["const"] == "prune")
        .unwrap();
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["properties"]["keep_last"]["maximum"], 1000);
    assert!(
        schema["required"]
            .as_array()
            .unwrap()
            .contains(&json!("dry_run"))
    );
    let inventory = Inventory::new();
    for dry in [true, false] {
        assert!(!inventory.request(prune(dry), &[]).status.success());
        assert!(!inventory.state.parent().unwrap().exists());
    }
    let old = inventory.imports();
    let before = fs::read(&inventory.state).unwrap();
    fs::remove_file(inventory.state.with_file_name(".state.json.lock")).unwrap();
    let preview = inventory.request(prune(true), &["--brief"]);
    assert!(preview.stdout.len() <= 4096);
    assert!(!String::from_utf8_lossy(&preview.stdout).contains(old.to_str().unwrap()));
    let preview = ok(preview);
    assert_eq!(preview["action"]["outcome"], "preview");
    assert_eq!(preview["action"]["reclaimed_bytes"], 0);
    assert!(preview["action"]["reclaimable_bytes"].as_u64().unwrap() > 0);
    assert_eq!(fs::read(&inventory.state).unwrap(), before);
    assert!(!inventory.state.with_file_name(".state.json.lock").exists());
    let applied = ok(inventory.request(prune(false), &["--summary"]));
    assert!(applied["action"].get("items").is_none());
    assert_eq!(
        applied["action"]["reclaimed_bytes"],
        preview["action"]["reclaimable_bytes"]
    );
    assert!(!old.exists());
}

#[test]
fn prune_liveness() {
    let inventory = Inventory::new();
    let old = inventory.imports();
    let mut keep = prune(false);
    keep["keep_last"] = json!(1);
    assert_eq!(
        ok(inventory.request(keep, &[]))["action"]["state_updated"],
        false
    );
    assert!(old.exists());
    let current = inventory.read().active_pack.unwrap().path;
    ok(inventory.request(prune(false), &[]));
    assert!(Path::new(&current).exists());

    let inventory = Inventory::new();
    inventory.confirm();
    let run = inventory.prepare();
    let checkpoint = Path::new(&run.state_path);
    let relay = mcp::inspect_state(checkpoint).unwrap();
    let boundary = InventoryCaptureBoundary::from_checkpoint(&run.state_path, &relay).unwrap();
    let mut state = inventory.read();
    // The before-answer boundary applies to run zero, even though after_run is one.
    let source = relay.request.sources[0].clone();
    let target = relay.request.environment.clone();
    state
        .record_inventory_hints_with_boundary(
            &target,
            vec![cqlmatic::inventory::InventoryHint {
                source: source.clone(),
                fields: vec!["later".into()],
            }],
            Some(boundary.clone()),
        )
        .unwrap();
    state.pending_inventory[0].fields.clear();
    state.pending_inventory[0].new_source = true;
    assert_eq!(state.pending_inventory[0].after_run, 1);
    inventory.write(&state);
    inventory.settle(0, 10);
    let proof = inventory.read().pending_inventory[0]
        .resolution
        .clone()
        .expect("post-boundary volume proof");
    ok(inventory.request(inventory.import_action(1), &[]));
    let mut pending = inventory.read();
    pending.pending_inventory[0].resolution = None;
    inventory.write(&pending);
    let kept = ok(inventory.request(prune(false), &[]));
    assert_eq!(kept["action"]["marked_count"], 0);
    assert!(
        kept["action"]["kept"]
            .as_array()
            .unwrap()
            .iter()
            .any(|unit| unit["reason"] == "pending-inventory-work")
    );
    assert!(checkpoint.exists());
    let mut wrong_depth = pending.clone();
    wrong_depth.pending_inventory[0].fields = vec!["later".into()];
    let mut invalid = pending.clone();
    invalid.discovery_runs[0].pruned_at = Some(NOW.into());
    invalid.packs[0].pruned_at = Some(NOW.into());
    assert!(invalid.validate().is_err());
    // Sources-only cannot supply field evidence.
    inventory.write(&wrong_depth);
    assert_eq!(
        ok(inventory.request(prune(true), &[]))["action"]["eligible_count"],
        1
    );
    inventory.write(&pending);
    ok(inventory.request(
        json!({
            "kind":"review-source","source_id":pending.pending_inventory[0].id,
            "purpose":"Synthetic volume","data_model":"Synthetic model",
            "reviewed_at":NOW,"evidence":"Reviewed the saved measurement"
        }),
        &[],
    ));
    let resolved = inventory.read();
    assert_eq!(
        serde_json::to_value(&resolved.pending_inventory[0].resolution).unwrap(),
        serde_json::to_value(Some(proof)).unwrap()
    );
    assert_eq!(
        ok(inventory.request(prune(false), &[]))["action"]["marked_count"],
        1
    );
    assert!(!checkpoint.exists());
    let after = inventory.read();
    after.validate().unwrap();
    assert_eq!(
        after.evidence_digest().unwrap(),
        resolved.evidence_digest().unwrap()
    );

    let inventory = Inventory::new();
    inventory.confirm();
    let run = inventory.prepare();
    let checkpoint = Path::new(&run.state_path);
    let original = mcp::inspect_state(checkpoint).unwrap();
    fs::remove_file(checkpoint).unwrap();
    mcp::init_resumable(
        original.request,
        checkpoint,
        Path::new(&run.pack_path),
        Path::new(&run.receipt_path),
        mcp::Transport::Mcp,
    )
    .unwrap();
    mcp::pause(checkpoint).unwrap();
    let before = fs::read(checkpoint).unwrap();
    for dry_run in [true, false] {
        assert_eq!(
            ok(inventory.request(prune(dry_run), &[]))["action"]["marked_count"],
            0
        );
        assert_eq!(fs::read(checkpoint).unwrap(), before);
    }
    assert_eq!(mcp::resume(checkpoint).unwrap().status, "needs-probes");

    let inventory = Inventory::new();
    inventory.confirm();
    let run = inventory.prepare();
    let checkpoint = Path::new(&run.state_path);
    let mut legacy: Value = serde_json::from_slice(&fs::read(checkpoint).unwrap()).unwrap();
    legacy["schema_version"] = json!(2);
    legacy.as_object_mut().unwrap().remove("session");
    fs::write(checkpoint, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let probe = mcp::step(checkpoint, &[]).unwrap().probes[0]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let answer = inventory.root.join("legacy-result.json");
    fs::write(&answer, br#"{"result":[{"events":10}]}"#).unwrap();
    mcp::step(checkpoint, &[(probe, answer)]).unwrap();
    let preview = ok(inventory.request(prune(true), &[]));
    assert_eq!(
        preview["action"]["eligible_count"], 0,
        "unpromoted standalone activation"
    );
    let mut state = inventory.read();
    state.discovery_runs[0].status = "failed".into();
    inventory.write(&state);
    assert!(
        !inventory.request(prune(false), &[]).status.success(),
        "contradictory failure"
    );
    state.discovery_runs[0].status = "complete".into();
    inventory.write(&state);
    assert!(
        !inventory.request(prune(false), &[]).status.success(),
        "missing promotion"
    );
    state.discovery_runs[0].status = "superseded".into();
    inventory.write(&state);
    assert_eq!(
        ok(inventory.request(prune(false), &[]))["action"]["marked_count"],
        1
    );
    assert!(!checkpoint.exists());

    let inventory = Inventory::new();
    inventory.confirm();
    let run = inventory.prepare();
    let reply = inventory.settle(0, 0);
    assert_eq!(
        reply["status"]["discovery_runs"][0]["status"], "failed",
        "{reply}"
    );
    let preview = ok(inventory.request(prune(true), &[]));
    assert!(
        preview["action"]["kept"]
            .as_array()
            .unwrap()
            .iter()
            .any(|unit| unit["reason"] == "failed-diagnostics-retained")
    );
    let receipt = Path::new(&run.receipt_path);
    fs::write(receipt, b"user receipt").unwrap();
    let mut failed_preview = prune(true);
    failed_preview["include_failed"] = json!(true);
    let preview_unowned = ok(inventory.request(failed_preview.clone(), &[]));
    assert_eq!(preview_unowned["action"]["reclaimable_bytes"], 0);
    assert_eq!(preview_unowned["action"]["items"][0]["bytes"], 0);
    assert!(
        preview_unowned["action"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |warning| warning["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("receipt.json")
                        && reason.contains("relay-state.json"))
            ),
        "{preview_unowned}"
    );
    let mut failed = prune(false);
    failed["include_failed"] = json!(true);
    let applied = ok(inventory.request(failed, &[]));
    assert_eq!(applied["action"]["reclaimed_bytes"], 0);
    assert_eq!(applied["action"]["partial_remove_count"], 1);
    assert_eq!(fs::read(receipt).unwrap(), b"user receipt");
    assert!(Path::new(&run.state_path).exists());
    let preview_after = ok(inventory.request(failed_preview, &[]));
    assert_eq!(preview_after["action"]["reclaimable_bytes"], 0);
    assert_eq!(preview_after["action"]["items"][0]["bytes"], 0);
    let mut state = inventory.read();
    let boundary = InventoryCaptureBoundary {
        run: run.state_path.clone(),
        request_sha256: "a".repeat(64),
        accepted_probe_ids: vec![],
    };
    let target = state.target.as_ref().unwrap().environment.clone();
    assert!(
        state
            .record_inventory_hints_with_boundary(&target, vec![], Some(boundary))
            .is_err()
    );

    let inventory = Inventory::new();
    inventory.imports();
    ok(inventory.request(inventory.import_action(3), &[]));
    let mut state = inventory.read();
    state.packs[0].imported_at = "2026-01-02T01:00:00+01:00".into();
    state.packs[1].imported_at = NOW.into();
    inventory.write(&state);
    let mut keep = prune(true);
    keep["keep_last"] = json!(1);
    let reply = ok(inventory.request(keep.clone(), &[]));
    assert_eq!(
        reply["action"]["items"][0]["path"],
        Path::new(&state.packs[1].path)
            .parent()
            .unwrap()
            .to_str()
            .unwrap()
    );
    state.packs[0].pruned_at = Some("2026-01-03T00:00:00Z".into());
    state.packs[0].cleanup_pending = true;
    inventory.write(&state);
    let reply = ok(inventory.request(keep, &[]));
    assert_eq!(reply["action"]["eligible_count"], 0);
    assert_eq!(reply["action"]["items"][0]["cleanup_pending"], true);

    // An update can restore a cumulative digest still held in a different directory.
    let inventory = Inventory::new();
    inventory.confirm();
    let original = inventory.import_action(1);
    let input = PathBuf::from(original["pack_file"].as_str().unwrap());
    let mut first = storage::read_pack(&input).unwrap();
    first.data.sources[0]["selectors"]["event_family"] = json!("Example");
    first.data.sources[0]["description"] = json!("Original description");
    first.content_digest = first.digest().unwrap();
    fs::write(&input, serde_json::to_vec(&first).unwrap()).unwrap();
    ok(inventory.request(original, &[]));
    let mut changed = first.clone();
    changed.data.sources[0]["selectors"]
        .as_object_mut()
        .unwrap()
        .remove("event_family");
    changed.data.sources[0]["description"] = json!("Changed description");
    changed.content_digest = changed.digest().unwrap();
    let update = json!({"kind":"import-pack","pack_file":input,"mode":"update"});
    fs::write(&input, serde_json::to_vec(&changed).unwrap()).unwrap();
    ok(inventory.request(update.clone(), &[]));
    fs::write(&input, serde_json::to_vec(&first).unwrap()).unwrap();
    ok(inventory.request(update, &[]));
    let state = inventory.read();
    assert_eq!(state.packs[0].content_digest, state.packs[2].content_digest);
    let old = Path::new(&state.packs[0].path);
    let active = Path::new(&state.packs[2].path);
    let backup = inventory.root.join("older-copy.json");
    fs::rename(old, &backup).unwrap();
    let status = ok(inventory.status());
    assert_eq!(status["active_pack"]["path"], json!(active));
    assert!(
        status["next_actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| { step.as_str().unwrap().contains(old.to_str().unwrap()) })
    );
    fs::rename(&backup, old).unwrap();
    ok(inventory.request(prune(false), &[]));
    assert!(!old.exists());
    assert!(active.exists());
}

#[test]
fn prune_ownership() {
    let inventory = Inventory::new();
    let old = inventory.imports();
    let copy = inventory.state.with_file_name("backup");
    fs::hard_link(&inventory.state, &copy).unwrap();
    let action = ok(inventory.request(prune(false), &[]));
    assert_eq!(action["action"]["state_updated"], false);
    assert!(old.exists());
    fs::remove_file(copy).unwrap();
    ok(inventory.request(prune(false), &[]));
    assert!(!old.exists());

    let inventory = Inventory::new();
    let old = inventory.imports();
    let parent = inventory.state.parent().unwrap();
    fs::copy(&inventory.state, parent.join("copy")).unwrap();
    assert_eq!(
        ok(inventory.request(prune(true), &[]))["action"]["eligible_count"],
        0
    );
    fs::remove_file(parent.join("copy")).unwrap();
    fs::write(
        parent.join("other"),
        b"{\"format\":\"cqlmatic-inventory-state\",",
    )
    .unwrap();
    assert_eq!(
        ok(inventory.request(prune(true), &[]))["action"]["eligible_count"],
        0
    );
    fs::write(parent.join("other"), b"{\"format\":\"different\"}").unwrap();
    let oversized = fs::File::create(parent.join("unrelated")).unwrap();
    oversized
        .set_len(cqlmatic::inventory::MAX_STATE_BYTES + 1)
        .unwrap();
    drop(oversized);
    assert_eq!(
        ok(inventory.request(prune(true), &[]))["action"]["eligible_count"],
        1
    );
    let absolute = std::path::absolute(&inventory.state).unwrap();
    let key = cqlmatic::sha256_hex(absolute.to_str().unwrap().as_bytes());
    for name in [
        format!("inventory-{}-import-42", &key[..12]),
        "inventory-000000000000-import-42".into(),
    ] {
        let orphan = parent.join(name);
        fs::create_dir(&orphan).unwrap();
        fs::copy(&old, orphan.join("pack.json")).unwrap();
    }
    ok(inventory.request(prune(false), &[]));
    assert!(
        parent
            .join(format!("inventory-{}-import-42", &key[..12]))
            .join("pack.json")
            .exists()
    );
    assert!(
        parent
            .join("inventory-000000000000-import-42")
            .join("pack.json")
            .exists()
    );

    let mut state = inventory.read();
    let reserved = parent.join(format!("inventory-{}-import-3", &key[..12]));
    state.packs[0].path = reserved.join("pack.json").to_str().unwrap().into();
    inventory.write(&state);
    ok(inventory.request(inventory.import_action(3), &[]));
    assert!(!reserved.exists());
    assert!(
        Path::new(&inventory.read().packs[2].path)
            .starts_with(parent.join(format!("inventory-{}-import-4", &key[..12])))
    );

    let inventory = Inventory::new();
    inventory.historical_run();
    ok(inventory.request(prune(false), &[]));
    let key = cqlmatic::sha256_hex(inventory.state.to_str().unwrap().as_bytes());
    let reserved = inventory
        .state
        .parent()
        .unwrap()
        .join(format!("inventory-{}-discovery-2", &key[..12]));
    let mut history = inventory.read();
    let run = &mut history.discovery_runs[0];
    run.state_path = reserved.join("relay-state.json").to_str().unwrap().into();
    run.pack_path = reserved.join("pack.json").to_str().unwrap().into();
    run.receipt_path = reserved.join("receipt.json").to_str().unwrap().into();
    history.packs[0].path = run.pack_path.clone();
    history.packs[0].discovery_run = Some(run.state_path.clone());
    inventory.write(&history);
    let next = inventory.prepare();
    assert!(!reserved.exists());
    assert!(next.state_path.contains("-discovery-3"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let mut inventory = Inventory::new();
        inventory.confirm();
        let physical = inventory.state.clone();
        let alias = inventory.root.join("aliased").join("state.json");
        symlink(physical.parent().unwrap(), alias.parent().unwrap()).unwrap();
        inventory.state = alias;
        ok(inventory.request(inventory.import_action(1), &[]));
        inventory.state = physical;
        ok(inventory.request(inventory.import_action(2), &[]));
        assert_eq!(
            ok(inventory.request(prune(true), &[]))["action"]["eligible_count"],
            1
        );
        let state = inventory.read();
        let old = Path::new(&state.packs[0].path);
        let directory = old.parent().unwrap();
        let external = inventory.root.join("external");
        fs::rename(directory, &external).unwrap();
        symlink(&external, directory).unwrap();
        let blocked = ok(inventory.request(prune(false), &[]));
        assert_eq!(blocked["action"]["state_updated"], false);
        assert!(external.join("pack.json").exists());
        fs::remove_file(directory).unwrap();
        fs::rename(&external, directory).unwrap();
        ok(inventory.request(prune(false), &[]));
        assert!(!directory.exists());
    }
}

#[test]
fn prune_roundtrip() {
    let inventory = Inventory::new();
    inventory.imports();
    let initial = inventory.read();
    for version in 1..=3 {
        let mut legacy = initial.clone();
        legacy.schema_version = version;
        inventory.write(&legacy);
        let raw = fs::read(&inventory.state).unwrap();
        let mut keep = prune(false);
        keep["keep_last"] = json!(1000);
        assert_eq!(
            ok(inventory.request(keep, &[]))["action"]["state_updated"],
            false
        );
        assert_eq!(fs::read(&inventory.state).unwrap(), raw);
    }
    let mut before = inventory.read();
    before.schema_version = 3;
    inventory.write(&before);
    let digest = before.evidence_digest().unwrap();
    ok(inventory.request(prune(false), &[]));
    let after = inventory.read();
    assert_eq!(after.schema_version, 4);
    assert_eq!(after.field_evidence_schema_version, Some(3));
    assert_eq!(after.evidence_digest().unwrap(), digest);
    assert!(after.packs[0].pruned_at.is_some());
    assert!(!after.packs[0].cleanup_pending);
    let mut invalid = after.clone();
    invalid.active_pack.as_mut().unwrap().pruned_at = Some(NOW.into());
    assert!(invalid.validate().is_err());
    let mut invalid = after.clone();
    invalid.packs[0].content_digest = "bad-digest".into();
    assert!(invalid.validate().is_err());
    let mut invalid = after;
    invalid.packs[0].pruned_at = None;
    invalid.packs[0].cleanup_pending = true;
    assert!(invalid.validate().is_err());

    let inventory = Inventory::new();
    inventory.historical_run();
    ok(inventory.request(prune(false), &[]));
    let state = inventory.read();
    state.validate().unwrap();
    for change in [
        "duplicate",
        "unowned",
        "half-marked",
        "superseded",
        "failed",
        "mismatched",
    ] {
        let mut invalid = state.clone();
        match change {
            "duplicate" => invalid.packs.push(invalid.packs[0].clone()),
            "unowned" => invalid.packs[0].discovery_run = Some("unowned".into()),
            "half-marked" => invalid.packs[0].pruned_at = None,
            "mismatched" => invalid.packs[0].cleanup_pending = true,
            status => invalid.discovery_runs[0].status = status.into(),
        }
        assert!(invalid.validate().is_err(), "{change}");
    }

    let inventory = Inventory::new();
    inventory.imports();
    ok(inventory.request(inventory.import_action(3), &[]));
    let replay_before = ok(inventory.request(inventory.import_action(2), &[]));
    assert_eq!(replay_before["action"]["already_imported"], true);
    ok(inventory.request(prune(false), &[]));
    let replay_after = ok(inventory.request(inventory.import_action(2), &[]));
    assert_eq!(replay_after["action"], replay_before["action"]);
}

#[test]
fn prune_readers() {
    let inventory = Inventory::new();
    let old = inventory.imports();
    ok(inventory.request(prune(false), &[]));
    assert!(!old.exists());
    let binary = env!("CARGO_BIN_EXE_cqlmatic");
    let report = ok(cli_support::binary_in(binary, &inventory.root)
        .args(["status", "--json", "--state"])
        .arg(&inventory.state)
        .output()
        .unwrap());
    assert!(!report.is_null());

    let inventory = Inventory::new();
    let run = inventory.historical_run();
    ok(inventory.request(prune(false), &[]));
    let checkpoint = Path::new(&run.state_path);
    let directory = checkpoint.parent().unwrap();
    for action in [
        json!({"kind":"next-probe"}),
        json!({"kind":"discovery-step","answers":[]}),
        json!({"kind":"dispatch-discovery","probe_id":"p-unused"}),
        json!({"kind":"pause-discovery"}),
        json!({"kind":"resume-discovery"}),
    ] {
        {
            let mut action = action;
            let output = inventory.request(action.clone(), &[]);
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("pruned"));
            action["run_index"] = json!(0);
            assert!(!inventory.request(action, &[]).status.success());
            assert!(!directory.exists());
        }
    }
    let mut state = inventory.read();
    let target = state.target.as_ref().unwrap().environment.clone();
    let boundary = InventoryCaptureBoundary {
        run: run.state_path.clone(),
        request_sha256: "a".repeat(64),
        accepted_probe_ids: vec![],
    };
    assert!(
        state
            .record_inventory_hints_with_boundary(&target, vec![], Some(boundary))
            .is_err()
    );
    ok(inventory.request(
        json!({"kind":"record-inventory-hints","environment":target,
        "hints":[{"source":{"type":"discovered-source"},"fields":["later"]}]}),
        &[],
    ));
    assert!(!directory.exists());
    let new = inventory.prepare();
    assert_ne!(new.state_path, run.state_path);
    ok(inventory.request(json!({"kind":"pause-discovery","run_index":1}), &[]));
    let resumed = ok(inventory.request(json!({"kind":"resume-discovery","run_index":1}), &[]));
    assert_eq!(resumed["action"]["run_index"], 1);
    assert_eq!(resumed["action"]["relay"]["status"], "needs-probes");
    assert!(!directory.exists());
}

#[test]
fn prune_recovery() {
    let inventory = Inventory::new();
    let old = inventory.imports();
    let bytes = fs::read(&old).unwrap();
    let inventory_guard = storage::Writer::acquire(&inventory.state).unwrap();
    let refused = inventory.request(prune(false), &[]);
    assert!(String::from_utf8_lossy(&refused.stderr).contains("INVENTORY_PRUNE_BUSY"));
    let brief_refused = inventory.request(prune(false), &["--brief"]);
    assert!(!brief_refused.status.success());
    let brief_err: Value = serde_json::from_slice(&brief_refused.stderr).unwrap();
    assert_eq!(brief_err["code"], "INVENTORY_PRUNE_BUSY");
    assert!(
        brief_err["message"]
            .as_str()
            .unwrap()
            .contains("Retry pruning")
    );
    assert!(brief_err["pointer"].is_null());
    assert!(!String::from_utf8_lossy(&brief_refused.stderr).contains(old.to_str().unwrap()));
    drop(inventory_guard);
    let guard = storage::Writer::acquire(&old).unwrap();
    let before = fs::read(&inventory.state).unwrap();
    let busy = inventory.request(prune(false), &[]);
    assert!(!busy.status.success());
    assert!(
        String::from_utf8_lossy(&busy.stderr)
            .to_lowercase()
            .contains("retry")
    );
    assert_eq!(before, fs::read(&inventory.state).unwrap());
    drop(guard);
    ok(inventory.request(prune(false), &[]));
    fs::create_dir_all(old.parent().unwrap()).unwrap();
    fs::write(&old, &bytes).unwrap();
    let retry = ok(inventory.request(prune(false), &["--brief"]));
    assert_eq!(retry["action"]["outcome"], "applied");
    assert_eq!(retry["action"]["reclaimed_bytes"], 0);
    assert_eq!(retry["action"]["state_updated"], false);
    assert_eq!(fs::read(old).unwrap(), bytes);

    for absent in [
        "pack.json",
        "receipt.json",
        ".pack.json.cqlmatic-prune-detached",
    ] {
        let inventory = Inventory::new();
        let run = inventory.historical_run();
        let checkpoint = Path::new(&run.state_path);
        let directory = checkpoint.parent().unwrap();
        let receipt = Path::new(&run.receipt_path);
        let receipt_bytes = fs::read(receipt).unwrap();
        fs::remove_file(receipt).unwrap();
        let missing = inventory.request(prune(false), &[]);
        let error = String::from_utf8_lossy(&missing.stderr);
        assert!(
            error.contains("receipt.json")
                && error.contains("run_index 0")
                && !error.contains("reconcile"),
            "{error}"
        );
        fs::write(receipt, receipt_bytes).unwrap();
        for file in [&run.state_path, &run.pack_path, &run.receipt_path] {
            let held = storage::Writer::acquire(Path::new(file)).unwrap();
            let refused = inventory.request(prune(false), &[]);
            assert!(String::from_utf8_lossy(&refused.stderr).contains("INVENTORY_PRUNE_BUSY"));
            let brief_refused = inventory.request(prune(false), &["--brief"]);
            assert!(!brief_refused.status.success());
            let brief_err: Value = serde_json::from_slice(&brief_refused.stderr).unwrap();
            assert_eq!(brief_err["code"], "INVENTORY_PRUNE_BUSY");
            assert_eq!(brief_err["pointer"], "/discovery_runs/0");
            assert!(
                brief_err["message"]
                    .as_str()
                    .unwrap()
                    .contains("Retry pruning")
            );
            assert!(!String::from_utf8_lossy(&brief_refused.stderr).contains(file));
            assert!(inventory.read().discovery_runs[0].pruned_at.is_none());
            drop(held);
        }
        let mut marked = inventory.read();
        marked.discovery_runs[0].pruned_at = Some(NOW.into());
        marked.discovery_runs[0].cleanup_pending = true;
        marked.packs[0].pruned_at = Some(NOW.into());
        marked.packs[0].cleanup_pending = true;
        inventory.write(&marked);
        if absent.starts_with('.') {
            fs::rename(&run.pack_path, directory.join(absent)).unwrap();
        } else {
            fs::remove_file(directory.join(absent)).unwrap();
        }
        assert!(mcp::inspect_state(checkpoint).is_err());
        let temporary = directory.join(".cqlmatic-user.tmp");
        fs::write(&temporary, b"local notes").unwrap();
        let partial = ok(inventory.request(prune(false), &["--brief"]));
        assert_eq!(partial["action"]["partial_remove_count"], 1);
        assert_eq!(fs::read(&temporary).unwrap(), b"local notes");
        assert!(inventory.read().discovery_runs[0].cleanup_pending);
        fs::remove_file(temporary).unwrap();
        let done = ok(inventory.request(prune(false), &[]));
        assert_eq!(done["action"]["removed_count"], 1);
        assert!(!directory.exists());
        assert!(!inventory.read().discovery_runs[0].cleanup_pending);
    }

    let inventory = Inventory::new();
    let old = inventory.imports();
    let mut state = inventory.read();
    let key = cqlmatic::sha256_hex(inventory.state.to_str().unwrap().as_bytes());
    for index in 3..=70 {
        let dir = inventory
            .state
            .parent()
            .unwrap()
            .join(format!("inventory-{}-import-{index}", &key[..12]));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("pack.json");
        fs::copy(&old, &path).unwrap();
        let mut historical = state.packs[0].clone();
        historical.path = path.to_str().unwrap().into();
        state.packs.push(historical);
    }
    inventory.write(&state);
    let preview = ok(inventory.request(prune(true), &[]));
    assert_eq!(preview["action"]["eligible_count"], 69);
    assert_eq!(preview["action"]["remaining_eligible"], 5);
    let preview_items = preview["action"]["items"].as_array().unwrap();
    assert_eq!(preview_items.len(), 64);
    let preview_item_sum: u64 = preview_items
        .iter()
        .map(|item| item["bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(preview_item_sum, preview["action"]["reclaimable_bytes"]);
    let first = ok(inventory.request(prune(false), &[]));
    assert_eq!(first["action"]["marked_count"], 64);
    assert_eq!(first["action"]["remaining_eligible"], 5);
    assert_eq!(first["action"]["items"].as_array().unwrap().len(), 64);
    assert_eq!(
        first["action"]["reclaimed_bytes"],
        preview["action"]["reclaimable_bytes"]
    );
    let second = ok(inventory.request(prune(false), &[]));
    assert_eq!(second["action"]["marked_count"], 5);
    assert_eq!(second["action"]["remaining_eligible"], 0);
}

#[test]
fn prune_prioritizes_actionable_pending_cleanups_and_predecessor_bytes() {
    // 68 pending directories with notes: removing a note or leaving a removable
    // pack in the later directories must drain ahead of the first 64 blocked ones.
    let inventory = Inventory::new();
    let old = inventory.imports();
    let pack_bytes = fs::metadata(&old).unwrap().len();
    let mut state = inventory.read();
    let key = cqlmatic::sha256_hex(inventory.state.to_str().unwrap().as_bytes());
    let mut dirs = vec![old.parent().unwrap().to_path_buf()];
    for index in 3..=69 {
        let dir = inventory
            .state
            .parent()
            .unwrap()
            .join(format!("inventory-{}-import-{index}", &key[..12]));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("pack.json");
        fs::copy(&old, &path).unwrap();
        let mut historical = state.packs[0].clone();
        historical.path = path.to_str().unwrap().into();
        state.packs.push(historical);
        dirs.push(dir);
    }
    inventory.write(&state);
    for dir in &dirs {
        fs::write(dir.join("analyst-note.txt"), b"keep").unwrap();
    }
    let first = ok(inventory.request(prune(false), &[]));
    assert_eq!(first["action"]["marked_count"], 64);
    assert_eq!(first["action"]["partial_remove_count"], 64);
    let second = ok(inventory.request(prune(false), &[]));
    assert_eq!(second["action"]["marked_count"], 4);
    assert_eq!(second["action"]["partial_remove_count"], 64);
    assert_eq!(second["action"]["pending_cleanup_count"], 68);

    // Restore a removable pack in #66 (still carrying its note) and clear the note in #67.
    assert!(!dirs[66].join("pack.json").exists());
    // Use the exact bytes matching packs[0]'s digest by rebuilding pack 1.
    let pack1_action = inventory.import_action(1);
    let pack1_bytes = fs::read(pack1_action["pack_file"].as_str().unwrap()).unwrap();
    fs::write(dirs[66].join("pack.json"), &pack1_bytes).unwrap();
    fs::remove_file(dirs[67].join("analyst-note.txt")).unwrap();

    let third = ok(inventory.request(prune(false), &[]));
    assert_eq!(third["action"]["reclaimed_bytes"], pack1_bytes.len() as u64);
    assert_eq!(third["action"]["removed_count"], 1);
    assert_eq!(third["action"]["state_updated"], true);
    assert_eq!(third["action"]["pending_cleanup_count"], 67);
    assert!(!dirs[66].join("pack.json").exists());
    assert!(dirs[66].join("analyst-note.txt").exists());
    assert!(!dirs[67].exists());
    assert!(pack_bytes > 0);

    // A failed run with a staged predecessor pack and an unexpected receipt counts
    // only the removable predecessor pack in preview and preserves receipt + relay.
    let inventory = Inventory::new();
    inventory.imports();
    let run = inventory.prepare();
    let reply = inventory.settle(0, 0);
    assert_eq!(reply["status"]["discovery_runs"][0]["status"], "failed");
    let predecessor = Path::new(&run.pack_path);
    let predecessor_bytes = fs::metadata(predecessor).unwrap().len();
    assert!(predecessor_bytes > 0);
    let receipt = Path::new(&run.receipt_path);
    fs::write(receipt, b"user receipt").unwrap();
    let mut preview_req = prune(true);
    preview_req["include_failed"] = json!(true);
    let preview = ok(inventory.request(preview_req.clone(), &[]));
    let run_item = preview["action"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["run_index"] == 0)
        .unwrap();
    assert_eq!(run_item["bytes"], predecessor_bytes);
    assert!(
        preview["action"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning["path"]
                == Path::new(&run.state_path)
                    .parent()
                    .unwrap()
                    .to_str()
                    .unwrap())
    );
    let mut apply_req = prune(false);
    apply_req["include_failed"] = json!(true);
    let applied = ok(inventory.request(apply_req, &[]));
    assert_eq!(
        applied["action"]["reclaimed_bytes"],
        preview["action"]["reclaimable_bytes"]
    );
    assert!(!predecessor.exists());
    assert_eq!(fs::read(receipt).unwrap(), b"user receipt");
    assert!(Path::new(&run.state_path).exists());
    let follow_up = ok(inventory.request(preview_req, &[]));
    assert_eq!(follow_up["action"]["reclaimable_bytes"], 0);
}

#[test]
fn prune_preserves_mixed_case_sibling_when_volume_is_case_sensitive() {
    let inventory = Inventory::new();
    inventory.imports();
    let probe_lower = inventory.root.join("case-probe");
    let probe_upper = inventory.root.join("CASE-PROBE");
    fs::write(&probe_lower, b"a").unwrap();
    if probe_upper.exists() {
        return;
    }
    let upper_state = inventory.state.with_file_name("STATE.JSON");
    fs::copy(&inventory.state, &upper_state).unwrap();
    let preview = ok(inventory.request(prune(true), &[]));
    assert_eq!(preview["action"]["eligible_count"], 0);
    fs::remove_file(&upper_state).unwrap();

    fs::hard_link(&inventory.state, &upper_state).unwrap();
    let applied = ok(inventory.request(prune(false), &[]));
    assert_eq!(applied["action"]["marked_count"], 0);
    assert_eq!(applied["action"]["state_updated"], false);
    let binary = std::env::var_os("CQLMATIC_TEST_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_cqlmatic").into());
    let sibling_status = cli_support::isolated_binary(binary)
        .args(["status", "--json", "--state"])
        .arg(&upper_state)
        .output()
        .unwrap();
    assert!(sibling_status.status.success());
}

#[cfg(unix)]
#[test]
fn prune_interactive_preview_is_read_only_with_due_reminder_and_legacy_v3() {
    let inventory = Inventory::new();
    inventory.imports();
    let mut state = inventory.read();
    state.schema_version = 3;
    state.created_at = "2025-01-01T00:00:00Z".into();
    state.updated_at = "2025-01-01T00:00:00Z".into();
    state.target.as_mut().unwrap().confirmed_at = "2025-01-01T00:00:00Z".into();
    state.pending_inventory.clear();
    state.refresh_reminder = None;
    inventory.write(&state);
    let lock = inventory.state.with_file_name(".state.json.lock");
    let _ = fs::remove_file(&lock);
    let before = fs::read(&inventory.state).unwrap();

    let req_path = inventory.root.join("interactive-preview.json");
    fs::write(
        &req_path,
        serde_json::to_vec(&json!({"schema_version":1,"action":{"kind":"prune","dry_run":true}}))
            .unwrap(),
    )
    .unwrap();
    let binary = std::env::var_os("CQLMATIC_TEST_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_cqlmatic").into());
    let script = r#"
import os, pty, select, subprocess, sys, time
bin_path, state_path, req_path = sys.argv[1:4]
master, slave = pty.openpty()
proc = subprocess.Popen(
    [bin_path, "env", "inventory", "--state", state_path],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True
)
os.close(slave)
buf = b""
sent_choice = False
sent_req = False
deadline = time.time() + 15
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if not sent_choice and b"Choose: " in buf:
            os.write(master, b"request\n")
            sent_choice = True
        elif sent_choice and not sent_req and b"Inventory request file" in buf:
            os.write(master, (req_path + "\n").encode())
            sent_req = True
    if proc.poll() is not None and not r:
        break
if proc.poll() is None:
    proc.terminate()
rc = proc.wait(timeout=5)
os.close(master)
sys.stdout.buffer.write(buf)
sys.exit(rc)
"#;
    let output = cli_support::binary_in("python3", &inventory.root)
        .args(["-c", script])
        .arg(&binary)
        .arg(&inventory.state)
        .arg(&req_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "interactive preview failed (rc={:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let transcript = String::from_utf8_lossy(&output.stdout);
    assert!(
        transcript.contains("Inventory refresh is due"),
        "{transcript}"
    );
    assert!(
        transcript.contains("\"outcome\":\"preview\""),
        "{transcript}"
    );
    assert_eq!(fs::read(&inventory.state).unwrap(), before);
    assert!(!lock.exists());
    assert_eq!(inventory.read().schema_version, 3);

    // Non-preview interactive exit still acknowledges the shown due reminder.
    let status_script = r#"
import os, pty, select, subprocess, sys, time
bin_path, state_path = sys.argv[1:3]
master, slave = pty.openpty()
proc = subprocess.Popen(
    [bin_path, "env", "inventory", "--state", state_path],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True
)
os.close(slave)
buf = b""
sent = False
deadline = time.time() + 15
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if not sent and b"Choose: " in buf:
            os.write(master, b"status\n")
            sent = True
    if proc.poll() is not None and not r:
        break
if proc.poll() is None:
    proc.terminate()
rc = proc.wait(timeout=5)
os.close(master)
sys.stdout.buffer.write(buf)
sys.exit(rc)
"#;
    let status_out = cli_support::binary_in("python3", &inventory.root)
        .args(["-c", status_script])
        .arg(&binary)
        .arg(&inventory.state)
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "interactive status failed: {}",
        String::from_utf8_lossy(&status_out.stdout)
    );
    assert!(inventory.read().refresh_reminder.is_some());
}

#[cfg(unix)]
#[test]
fn prune_drains_promoted_discovery_runs_under_constrained_descriptor_limit() {
    let inventory = Inventory::new();
    inventory.confirm();
    for index in 0..32usize {
        let day = 1 + (index / 24);
        let hour = index % 24;
        let end_day = 1 + ((index + 1) / 24);
        let end_hour = (index + 1) % 24;
        let action = json!({
            "kind": "prepare-discovery",
            "start": format!("2026-01-{day:02}T{hour:02}:00:00Z"),
            "end": format!("2026-01-{end_day:02}T{end_hour:02}:00:00Z"),
            "max_queries": 4,
            "max_seconds": 600
        });
        ok(inventory.request(action, &[]));
        let reply = inventory.settle(index, 10);
        assert_eq!(
            reply["status"]["discovery_runs"][index]["status"],
            "complete"
        );
    }
    let req_path = inventory.root.join("prune-apply.json");
    fs::write(
        &req_path,
        serde_json::to_vec(&json!({"schema_version":1,"action":{"kind":"prune","dry_run":false}}))
            .unwrap(),
    )
    .unwrap();
    let binary = std::env::var_os("CQLMATIC_TEST_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_cqlmatic").into());
    let script = r#"
import resource, subprocess, sys
limit = int(sys.argv[1])
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(limit, hard), hard))
proc = subprocess.run(sys.argv[2:])
sys.exit(proc.returncode)
"#;
    let run_limited = |limit: usize| {
        cli_support::binary_in("python3", &inventory.root)
            .args(["-c", script, &limit.to_string()])
            .arg(&binary)
            .args(["env", "inventory", "--json", "--state"])
            .arg(&inventory.state)
            .arg("--request")
            .arg(&req_path)
            .output()
            .unwrap()
    };
    let first = ok(run_limited(80));
    assert_eq!(first["action"]["eligible_count"], 31);
    assert_eq!(first["action"]["marked_count"], 21);
    assert_eq!(first["action"]["removed_count"], 21);
    assert_eq!(first["action"]["remaining_eligible"], 10);
    // Tighter limit forces adaptive uncommitted batch shrinking on descriptor exhaustion.
    let second = ok(run_limited(32));
    let second_marked = second["action"]["marked_count"].as_u64().unwrap();
    assert!((1..10).contains(&second_marked), "{second}");
    assert_eq!(second["action"]["removed_count"], second_marked);
    assert_eq!(second["action"]["remaining_eligible"], 10 - second_marked);
    loop {
        let next = ok(run_limited(32));
        if next["action"]["remaining_eligible"] == 0 {
            assert_eq!(next["action"]["pending_cleanup_count"], 0);
            break;
        }
    }
    let active = inventory.read().active_pack.unwrap().path;
    assert!(Path::new(&active).exists());
}

#[test]
fn prune_selector_receipt_cleanup_and_retry() {
    let confirmed_import = |inventory: &Inventory, day: u32, selector: &str| {
        let pack = Pack::new(
            serde_json::from_value(
                json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"}),
            )
            .unwrap(),
            format!("2026-01-{day:02}T00:00:00Z"),
            PackData {
                sources: vec![json!({
                    "id": format!("env:repo:source-{day}"),
                    "kind": "source",
                    "name": format!("Source {day}"),
                    "inventory_status": "observed-only",
                    "selectors": {"type": selector},
                    "provenance_ids": ["prov:synthetic"]
                })],
                provenance: vec![json!({
                    "id": "prov:synthetic",
                    "source_type": "mcp-observation",
                    "canonical_source": "Synthetic pack",
                    "retrieved_at": NOW,
                    "redaction_status": "none",
                    "coverage_status": "observed-only"
                })],
                ..Default::default()
            },
        )
        .unwrap();
        let input = inventory.root.join(format!("confirmed-{day}.json"));
        fs::write(&input, serde_json::to_vec(&pack).unwrap()).unwrap();
        ok(inventory.request(
            json!({
                "kind": "import-pack",
                "pack_file": input,
                "confirm_selector_digest": pack.content_digest
            }),
            &[],
        ));
    };

    // 1. Confirmed import with pack.selectors.json + lock: preview bytes, busy lock, clean removal.
    let inventory = Inventory::new();
    inventory.confirm();
    confirmed_import(&inventory, 1, "alpha, beta");
    ok(inventory.request(inventory.import_action(2), &[]));
    let state = inventory.read();
    let old_pack = PathBuf::from(&state.packs[0].path);
    let old_dir = old_pack.parent().unwrap().to_path_buf();
    let old_selectors = old_pack.with_extension("selectors.json");
    let old_selectors_lock = storage::writer_lock_path(&old_selectors).unwrap();
    let active_pack = PathBuf::from(&state.active_pack.as_ref().unwrap().path);
    let active_selectors = active_pack.with_extension("selectors.json");
    assert!(old_selectors.exists());
    assert!(old_selectors_lock.exists());
    assert!(active_selectors.exists());

    let expected_import_bytes =
        fs::metadata(&old_pack).unwrap().len() + fs::metadata(&old_selectors).unwrap().len();
    let preview = ok(inventory.request(prune(true), &[]));
    assert_eq!(
        preview["action"]["reclaimable_bytes"],
        expected_import_bytes
    );
    assert_eq!(
        preview["action"]["items"][0]["bytes"],
        expected_import_bytes
    );

    let held = storage::Writer::acquire(&old_selectors).unwrap();
    let before = fs::read(&inventory.state).unwrap();
    let busy = inventory.request(prune(false), &[]);
    assert!(!busy.status.success());
    assert!(String::from_utf8_lossy(&busy.stderr).contains("INVENTORY_PRUNE_BUSY"));
    assert_eq!(fs::read(&inventory.state).unwrap(), before);
    drop(held);

    let applied = ok(inventory.request(prune(false), &[]));
    assert_eq!(applied["action"]["removed_count"], 1);
    assert_eq!(applied["action"]["reclaimed_bytes"], expected_import_bytes);
    assert_eq!(applied["action"]["pending_cleanup_count"], 0);
    assert!(!old_dir.exists());
    assert!(!old_selectors.exists());
    assert!(!old_selectors_lock.exists());
    assert!(active_pack.exists());
    assert!(active_selectors.exists());

    // 2. Promoted discovery run carrying pack.selectors.json + partial cleanup preserving unrelated file.
    let inventory = Inventory::new();
    inventory.confirm();
    confirmed_import(&inventory, 1, "alpha, beta");
    let run = inventory.prepare();
    let settled = inventory.settle(0, 10);
    assert_eq!(settled["status"]["discovery_runs"][0]["status"], "complete");
    ok(inventory.request(inventory.import_action(2), &[]));
    // Prune the first import so only the historical promoted discovery run remains eligible.
    let run_pack = PathBuf::from(&run.pack_path);
    let run_dir = run_pack.parent().unwrap().to_path_buf();
    let run_selectors = run_pack.with_extension("selectors.json");
    let run_selectors_lock = storage::writer_lock_path(&run_selectors).unwrap();
    assert!(run_selectors.exists());
    assert!(run_selectors_lock.exists());

    let expected_run_bytes = fs::metadata(&run.pack_path).unwrap().len()
        + fs::metadata(&run_selectors).unwrap().len()
        + fs::metadata(&run.receipt_path).unwrap().len()
        + fs::metadata(&run.state_path).unwrap().len();
    let run_preview = ok(inventory.request(prune(true), &[]));
    let run_item = run_preview["action"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["run_index"] == 0)
        .unwrap();
    assert_eq!(run_item["bytes"], expected_run_bytes);

    let held = storage::Writer::acquire(&run_selectors).unwrap();
    let busy = inventory.request(prune(false), &["--brief"]);
    assert!(!busy.status.success());
    let busy_err: Value = serde_json::from_slice(&busy.stderr).unwrap();
    assert_eq!(busy_err["code"], "INVENTORY_PRUNE_BUSY");
    assert_eq!(busy_err["pointer"], "/discovery_runs/0");
    drop(held);

    let unrelated = run_dir.join("other.selectors.json");
    fs::write(&unrelated, b"keep unrelated file").unwrap();
    let partial = ok(inventory.request(prune(false), &[]));
    assert_eq!(partial["action"]["partial_remove_count"], 1);
    assert_eq!(
        partial["action"]["reclaimed_bytes"],
        run_preview["action"]["reclaimable_bytes"]
    );
    assert!(!run_pack.exists());
    assert!(!run_selectors.exists());
    assert!(!run_selectors_lock.exists());
    assert!(!Path::new(&run.receipt_path).exists());
    assert!(!Path::new(&run.state_path).exists());
    assert_eq!(fs::read(&unrelated).unwrap(), b"keep unrelated file");
    assert!(inventory.read().discovery_runs[0].cleanup_pending);

    fs::remove_file(&unrelated).unwrap();
    let finished = ok(inventory.request(prune(false), &[]));
    assert_eq!(finished["action"]["removed_count"], 1);
    assert_eq!(finished["action"]["pending_cleanup_count"], 0);
    assert!(!run_dir.exists());
    assert!(!inventory.read().discovery_runs[0].cleanup_pending);

    // 3. Partial cleanup retries with remaining selector receipt, detached receipt, or lone lock.
    for mode in ["receipt", "detached", "lock-only"] {
        let inventory = Inventory::new();
        inventory.confirm();
        confirmed_import(&inventory, 1, "alpha, beta");
        ok(inventory.request(inventory.import_action(2), &[]));
        let mut state = inventory.read();
        let pack_path = PathBuf::from(&state.packs[0].path);
        let dir = pack_path.parent().unwrap().to_path_buf();
        let selectors = pack_path.with_extension("selectors.json");
        let selectors_lock = storage::writer_lock_path(&selectors).unwrap();
        let receipt_bytes = fs::metadata(&selectors).unwrap().len();
        state.packs[0].pruned_at = Some(NOW.into());
        state.packs[0].cleanup_pending = true;
        inventory.write(&state);
        fs::remove_file(&pack_path).unwrap();
        let _ = fs::remove_file(storage::writer_lock_path(&pack_path).unwrap());
        let expected_bytes = match mode {
            "receipt" => receipt_bytes,
            "detached" => {
                fs::rename(
                    &selectors,
                    dir.join(".pack.selectors.json.cqlmatic-prune-detached"),
                )
                .unwrap();
                receipt_bytes
            }
            "lock-only" => {
                fs::remove_file(&selectors).unwrap();
                assert!(selectors_lock.exists());
                0
            }
            _ => unreachable!(),
        };
        let retry_preview = ok(inventory.request(prune(true), &[]));
        assert_eq!(retry_preview["action"]["reclaimable_bytes"], expected_bytes);
        assert_eq!(retry_preview["action"]["items"][0]["cleanup_pending"], true);
        let retry = ok(inventory.request(prune(false), &[]));
        assert_eq!(retry["action"]["removed_count"], 1, "{mode}: {retry}");
        assert_eq!(retry["action"]["reclaimed_bytes"], expected_bytes);
        assert_eq!(retry["action"]["pending_cleanup_count"], 0);
        assert!(!dir.exists());
    }

    // 4. Actionable pending unit with only a leftover .pack.selectors.json.lock drains ahead of 64 blocked units.
    let inventory = Inventory::new();
    inventory.confirm();
    confirmed_import(&inventory, 1, "alpha, beta");
    ok(inventory.request(inventory.import_action(2), &[]));
    let mut state = inventory.read();
    let template_pack = PathBuf::from(&state.packs[0].path);
    let template_selectors = template_pack.with_extension("selectors.json");
    let template_lock = storage::writer_lock_path(&template_selectors).unwrap();
    let key = cqlmatic::sha256_hex(inventory.state.to_str().unwrap().as_bytes());
    let mut dirs = vec![template_pack.parent().unwrap().to_path_buf()];
    for index in 3..=68 {
        let dir = inventory
            .state
            .parent()
            .unwrap()
            .join(format!("inventory-{}-import-{index}", &key[..12]));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("pack.json");
        fs::copy(&template_pack, &path).unwrap();
        let mut historical = state.packs[0].clone();
        historical.path = path.to_str().unwrap().into();
        state.packs.push(historical);
        dirs.push(dir);
    }
    inventory.write(&state);
    for dir in &dirs {
        fs::write(dir.join("analyst-note.txt"), b"keep").unwrap();
    }
    ok(inventory.request(prune(false), &[]));
    ok(inventory.request(prune(false), &[]));
    assert_eq!(
        inventory
            .read()
            .packs
            .iter()
            .filter(|p| p.cleanup_pending)
            .count(),
        67
    );
    // Restore only .pack.selectors.json.lock alongside the note in the last directory (#66).
    let target_lock = dirs[66].join(template_lock.file_name().unwrap());
    fs::write(&target_lock, b"").unwrap();
    let drain = ok(inventory.request(prune(false), &[]));
    // The actionable unit accounts for its extra selector-receipt lock handle (2 + 62 = 64 budget).
    assert_eq!(drain["action"]["partial_remove_count"], 63);
    assert!(!target_lock.exists());
    assert!(dirs[66].join("analyst-note.txt").exists());

    // 5. Unrelated or tampered pack.selectors.json is never removed.
    let inventory = Inventory::new();
    inventory.confirm();
    confirmed_import(&inventory, 1, "alpha, beta");
    ok(inventory.request(inventory.import_action(2), &[]));
    let old_pack = PathBuf::from(&inventory.read().packs[0].path);
    let old_selectors = old_pack.with_extension("selectors.json");
    fs::write(&old_selectors, b"not a valid selector receipt").unwrap();
    let refused = inventory.request(prune(false), &[]);
    assert!(!refused.status.success());
    assert_eq!(
        fs::read(&old_selectors).unwrap(),
        b"not a valid selector receipt"
    );
    assert!(old_pack.exists());

    let inventory = Inventory::new();
    inventory.confirm();
    let failed_run = inventory.prepare();
    assert_eq!(
        inventory.settle(0, 0)["status"]["discovery_runs"][0]["status"],
        "failed"
    );
    let failed_selectors = Path::new(&failed_run.pack_path).with_extension("selectors.json");
    fs::write(&failed_selectors, b"user selectors file").unwrap();
    let mut failed_prune = prune(false);
    failed_prune["include_failed"] = json!(true);
    let partial_failed = ok(inventory.request(failed_prune, &[]));
    assert_eq!(partial_failed["action"]["partial_remove_count"], 1);
    assert_eq!(fs::read(&failed_selectors).unwrap(), b"user selectors file");
}

#[test]
fn a_lost_run_file_is_named_instead_of_the_checkpoint_that_is_there() {
    let inventory = Inventory::new();
    inventory.confirm();
    inventory.prepare();
    inventory.settle(0, 10);
    inventory.prepare();
    inventory.settle(1, 10);
    let run = inventory.read().discovery_runs[0].clone();
    let steps = |status: &Value| -> Vec<String> {
        serde_json::from_value(status["next_actions"].clone()).unwrap()
    };
    let prepare = json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z",
        "end":NOW,"max_queries":9,"max_seconds":600});

    for (path, named_by_status) in [(&run.pack_path, true), (&run.receipt_path, false)] {
        let file = Path::new(path);
        let original = fs::read(file).unwrap();
        for changed in [false, true] {
            if changed {
                fs::write(file, b"{").unwrap();
            } else {
                fs::remove_file(file).unwrap();
            }
            let status = ok(inventory.status());
            let steps = steps(&status);
            assert!(
                !steps.iter().any(|step| step.contains("The checkpoint of")),
                "{steps:?}"
            );
            let about: Vec<_> = steps
                .iter()
                .filter(|step| step.contains(path.as_str()) || step.contains("run_index 0"))
                .collect();
            assert_eq!(about.len(), 1, "{steps:?}");
            assert_eq!(about[0].contains(path.as_str()), named_by_status);
            assert!(
                named_by_status || about[0].contains("receipt_path"),
                "{about:?}"
            );
            // No other step offers a search that the lost file refuses.
            assert!(
                !steps.iter().any(|step| step.contains("prepare-scout")),
                "{steps:?}"
            );
            let brief = ok(inventory.status_with(&["--brief"]));
            assert!(!brief.to_string().contains(".json"), "{brief}");
            assert!(!brief.to_string().contains("The checkpoint of"), "{brief}");

            let refused = inventory.request(prepare.clone(), &[]);
            assert_eq!(refused.status.code(), Some(2), "{refused:?}");
            let refused: Value = serde_json::from_slice(&refused.stderr).unwrap();
            let message = refused["message"].as_str().unwrap();
            assert!(message.contains(path.as_str()), "{message}");
            assert!(message.contains("separate inventory"), "{message}");
            assert_eq!(refused["pointer"], "/discovery_runs/0");
            let refused = inventory.request(prepare.clone(), &["--brief"]);
            let refused = String::from_utf8([refused.stdout, refused.stderr].concat()).unwrap();
            assert!(!refused.contains(".json"), "{refused}");
            assert!(!refused.contains("checkpoint could not"), "{refused}");
        }
        fs::write(file, original).unwrap();
    }

    let checkpoint = Path::new(&run.state_path);
    fs::remove_file(checkpoint).unwrap();
    let steps = steps(&ok(inventory.status()));
    assert!(
        steps
            .iter()
            .any(|step| step.contains("The checkpoint of discovery run_index 0 is missing")),
        "{steps:?}"
    );
}
