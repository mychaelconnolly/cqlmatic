#[path = "support/cli.rs"]
mod cli_support;

use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-copy-owner-{}-{}",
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
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn isolated(dir: &Path) -> Command {
    cli_support::command_in(dir)
}

fn inventory_cmd(dir: &Path, state: &Path, action: Value, extra: &[&str]) -> Output {
    static REQ: AtomicU64 = AtomicU64::new(0);
    let request = dir.join(format!(
        "request-{}.json",
        REQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(
        &request,
        serde_json::to_vec(&json!({"schema_version":1,"action":action})).unwrap(),
    )
    .unwrap();
    let mut command = isolated(dir);
    command
        .args(["env", "inventory", "--json", "--state"])
        .arg(state)
        .arg("--request")
        .arg(&request)
        .args(extra);
    command.output().unwrap()
}

fn status_cmd(dir: &Path, state: &Path, extra: &[&str]) -> Output {
    let mut command = isolated(dir);
    command.arg("status").args(extra).arg("--state").arg(state);
    command.output().unwrap()
}

fn next_probe_cmd(dir: &Path, state: &Path, extra: &[&str]) -> Output {
    let mut command = isolated(dir);
    command
        .args(["env", "inventory", "--json", "--next-probe", "--state"])
        .arg(state)
        .args(extra);
    command.output().unwrap()
}

fn standalone_cmd(dir: &Path, checkpoint: &Path, extra: &[&str]) -> Output {
    let mut command = isolated(dir);
    command
        .args(["env", "discover", "--mcp", "--state"])
        .arg(checkpoint)
        .args(extra);
    command.output().unwrap()
}

fn ok_json(output: Output) -> Value {
    assert!(
        output.status.success(),
        "expected success, got {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn assert_owner_refused(output: Output, label: &str) {
    assert_eq!(
        output.status.code(),
        Some(2),
        "{label}: expected exit 2, got {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        output.stdout.is_empty(),
        "{label}: expected empty stdout, got {}",
        String::from_utf8_lossy(&output.stdout),
    );
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap_or_else(|err| {
        panic!(
            "{label}: invalid diagnostic JSON ({err}): {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(
        diagnostic["code"], "DISCOVERY_INVENTORY_OWNER",
        "{label}: unexpected diagnostic {diagnostic}"
    );
}

fn environment() -> Value {
    json!({"cloud":"us1","tenant":"00000000000000000000000000000000","view":"search-all"})
}

fn fixture(dir: &Path, name: &str, value: Value) -> String {
    let file = dir.join(name);
    fs::write(&file, serde_json::to_vec(&value).unwrap()).unwrap();
    file.to_string_lossy().into_owned()
}

fn protected_fixture(dir: &Path, name: &str, value: Value) -> String {
    let path = fixture(dir, name, value);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

fn confirm_quick_source(dir: &Path, state: &Path, repo: &str) {
    ok_json(inventory_cmd(
        dir,
        state,
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}),
        &[],
    ));
    ok_json(inventory_cmd(
        dir,
        state,
        json!({
            "kind":"confirm-target",
            "environment":environment(),
            "scope":"selected-sources",
            "context":"Synthetic quick inventory",
            "expected_sources":[{"repo":repo}]
        }),
        &[],
    ));
}

fn prepare_source_run(dir: &Path, state: &Path) -> Value {
    ok_json(inventory_cmd(
        dir,
        state,
        json!({
            "kind":"prepare-discovery",
            "start":"2026-01-01T00:00:00Z",
            "end":"2026-01-02T00:00:00Z",
            "max_queries":4,
            "max_seconds":120
        }),
        &[],
    ))
}

fn save_checkpoint(path: &Path, checkpoint: &mut Value) {
    let mut bytes = serde_json::to_vec(&(
        &checkpoint["request_sha256"],
        &checkpoint["created_at"],
        &checkpoint["pack"],
        &checkpoint["receipt"],
        &checkpoint["session"]["transport"],
        &checkpoint["session"]["predecessor_sha256"],
    ))
    .unwrap();
    if checkpoint["session"]["sparse_fieldset_fallback"] == true {
        bytes.extend_from_slice(b"\0sparse-fieldset-fallback-v1");
    }
    if let Some(owner) = checkpoint["session"].get("inventory_owner") {
        bytes.extend_from_slice(b"\0inventory-owner-v1\0");
        bytes.extend_from_slice(&serde_json::to_vec(owner).unwrap());
    }
    match checkpoint["discovery_algorithm"].as_str() {
        Some("bounded-discovery-v7") => bytes.extend_from_slice(b"\0bounded-discovery-v7"),
        Some("bounded-discovery-v6") => bytes.extend_from_slice(b"\0bounded-discovery-v6"),
        Some("bounded-discovery-v5") => bytes.extend_from_slice(b"\0bounded-discovery-v5"),
        Some("bounded-discovery-v4") => bytes.extend_from_slice(b"\0bounded-discovery-v4"),
        Some("bounded-discovery-v3") => bytes.extend_from_slice(b"\0bounded-discovery-v3"),
        _ => {}
    }
    checkpoint["session"]["binding_sha256"] = json!(cqlmatic::sha256_hex(&bytes));
    fs::write(path, serde_json::to_vec(checkpoint).unwrap()).unwrap();
}

fn snapshot_opt(path: &Path) -> Option<Vec<u8>> {
    path.exists().then(|| fs::read(path).unwrap())
}

fn cancellation_evidence(dir: &Path, name: &str, relay_path: &Path, probe_id: &str) -> String {
    let checkpoint: Value = serde_json::from_slice(&fs::read(relay_path).unwrap()).unwrap();
    let attempt = checkpoint["session"]["attempts"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    protected_fixture(
        dir,
        name,
        json!({
            "schema_version": 1,
            "request_sha256": checkpoint["request_sha256"],
            "probe_id": probe_id,
            "repository": checkpoint["request"]["environment"]["view"],
            "query_sha256": cqlmatic::sha256_hex(
                attempt["probe"]["query"].as_str().unwrap().as_bytes()
            ),
            "start": attempt["probe"]["start"],
            "end": attempt["probe"]["end"],
            "dispatched_at": attempt["dispatched_at"],
            "outcome": "cancelled",
            "cleanup": "confirmed",
            "caller_assertion": "exact-host-attempt-terminal-cleanup"
        }),
    )
}

fn refresh_host(dir: &Path) -> String {
    protected_fixture(
        dir,
        "refresh-host.json",
        json!({
            "schema_version": 1,
            "environment": environment(),
            "session_id": "synthetic-session",
            "verified_at": "2026-01-01T00:00:00Z",
            "mechanism": "provider-enforced-search-lifetime",
            "max_search_seconds": 60,
            "capability_reference": "Synthetic provider search capability",
            "verification_evidence": "Synthetic host verification of provider search lifetime"
        }),
    )
}

#[test]
fn copied_inventory_cannot_mutate_original_checkpoint_across_all_action_entry_points() {
    let owner_dir = Temp::new();
    let copy_dir = Temp::new();
    let owner_state = owner_dir.0.join("workflow/state.json");
    confirm_quick_source(&owner_dir.0, &owner_state, "synthetic");
    let prepared = prepare_source_run(&owner_dir.0, &owner_state);
    let run = &prepared["status"]["discovery_runs"][0];
    let relay_path = PathBuf::from(run["state_path"].as_str().unwrap());
    let pack_path = PathBuf::from(run["pack_path"].as_str().unwrap());
    let receipt_path = PathBuf::from(run["receipt_path"].as_str().unwrap());

    let dispatched = ok_json(next_probe_cmd(&owner_dir.0, &owner_state, &[]));
    let probe_id = dispatched["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let good_answer = fixture(
        &copy_dir.0,
        "good-volume.json",
        json!({"result":[{"events":10}]}),
    );
    let bad_answer = fixture(&copy_dir.0, "bad-volume.json", json!({"unsupported":true}));
    let cancel_proof = cancellation_evidence(&copy_dir.0, "cancel.json", &relay_path, &probe_id);
    let refresh_file = refresh_host(&copy_dir.0);

    let copy_state = copy_dir.0.join("workflow/state.json");
    fs::create_dir_all(copy_state.parent().unwrap()).unwrap();
    fs::copy(&owner_state, &copy_state).unwrap();
    let sibling_copy = owner_dir.0.join("workflow/copy-state.json");
    fs::copy(&owner_state, &sibling_copy).unwrap();

    let owner_before = fs::read(&owner_state).unwrap();
    let copy_before = fs::read(&copy_state).unwrap();
    let sibling_before = fs::read(&sibling_copy).unwrap();
    let relay_before = fs::read(&relay_path).unwrap();
    let pack_before = snapshot_opt(&pack_path);
    let receipt_before = snapshot_opt(&receipt_path);

    let verify_unchanged = |label: &str| {
        assert_eq!(
            fs::read(&owner_state).unwrap(),
            owner_before,
            "{label}: owner inventory changed"
        );
        assert_eq!(
            fs::read(&copy_state).unwrap(),
            copy_before,
            "{label}: copied inventory changed"
        );
        assert_eq!(
            fs::read(&sibling_copy).unwrap(),
            sibling_before,
            "{label}: sibling copy changed"
        );
        assert_eq!(
            fs::read(&relay_path).unwrap(),
            relay_before,
            "{label}: original checkpoint changed"
        );
        assert_eq!(
            snapshot_opt(&pack_path),
            pack_before,
            "{label}: pack changed"
        );
        assert_eq!(
            snapshot_opt(&receipt_path),
            receipt_before,
            "{label}: receipt changed"
        );
    };

    for (label, target_dir, target_state) in [
        ("separate-dir copy", &copy_dir.0, &copy_state),
        ("same-dir copy", &owner_dir.0, &sibling_copy),
    ] {
        for (action_label, action) in [
            (
                "pause-discovery",
                json!({"kind":"pause-discovery","run_index":0}),
            ),
            (
                "discovery-step valid answer",
                json!({
                    "kind":"discovery-step",
                    "run_index":0,
                    "answers":[{"probe_id":probe_id,"result_file":good_answer}]
                }),
            ),
            (
                "discovery-step bad answer",
                json!({
                    "kind":"discovery-step",
                    "run_index":0,
                    "answers":[{"probe_id":probe_id,"result_file":bad_answer}]
                }),
            ),
            (
                "discovery-step poll",
                json!({"kind":"discovery-step","run_index":0,"answers":[]}),
            ),
            (
                "settle-cancelled-discovery",
                json!({
                    "kind":"settle-cancelled-discovery",
                    "run_index":0,
                    "probe_id":probe_id,
                    "evidence_file":cancel_proof
                }),
            ),
            (
                "dispatch-discovery",
                json!({"kind":"dispatch-discovery","run_index":0,"probe_id":probe_id}),
            ),
            (
                "resume-discovery",
                json!({"kind":"resume-discovery","run_index":0}),
            ),
            (
                "prepare-discovery",
                json!({
                    "kind":"prepare-discovery",
                    "start":"2026-01-01T00:00:00Z",
                    "end":"2026-01-02T00:00:00Z",
                    "max_queries":5,
                    "max_seconds":120
                }),
            ),
            (
                "prepare-scout",
                json!({
                    "kind":"prepare-scout",
                    "environment":environment(),
                    "start":"2026-01-01T00:00:00Z",
                    "end":"2026-01-02T00:00:00Z",
                    "max_seconds":60
                }),
            ),
            (
                "prepare-native-scout",
                json!({
                    "kind":"prepare-native-scout",
                    "environment":environment(),
                    "start":"2026-01-01T00:00:00Z",
                    "end":"2026-01-02T00:00:00Z",
                    "max_seconds":60
                }),
            ),
            (
                "prepare-refresh",
                json!({
                    "kind":"prepare-refresh",
                    "session_id":"synthetic-session",
                    "host_evidence_file":refresh_file,
                    "automatic":false
                }),
            ),
            (
                "prune dry-run",
                json!({"kind":"prune","dry_run":true,"keep_last":0,"include_failed":true}),
            ),
            (
                "prune apply",
                json!({"kind":"prune","dry_run":false,"keep_last":0,"include_failed":true}),
            ),
        ] {
            let full_label = format!("{label} / {action_label}");
            assert_owner_refused(
                inventory_cmd(target_dir, target_state, action, &[]),
                &full_label,
            );
            verify_unchanged(&full_label);
        }

        assert_owner_refused(
            next_probe_cmd(target_dir, target_state, &["--run-index", "0"]),
            &format!("{label} / next-probe"),
        );
        verify_unchanged(&format!("{label} / next-probe"));

        assert_owner_refused(
            next_probe_cmd(
                target_dir,
                target_state,
                &[
                    "--run-index",
                    "0",
                    "--probe-id",
                    &probe_id,
                    "--result-file",
                    &good_answer,
                ],
            ),
            &format!("{label} / next-probe with answer"),
        );
        verify_unchanged(&format!("{label} / next-probe with answer"));
    }

    // Original owner still completes and promotes cleanly.
    let finished = ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({
            "kind":"discovery-step",
            "run_index":0,
            "answers":[{"probe_id":probe_id,"result_file":good_answer}]
        }),
        &[],
    ));
    assert_eq!(finished["action"]["relay"]["status"], "complete");
    assert!(finished["status"]["active_pack"]["content_digest"].is_string());

    // After original completion, copy still cannot promote, poll, pause, or prepare.
    let relay_after_complete = fs::read(&relay_path).unwrap();
    let pack_after_complete = fs::read(&pack_path).unwrap();
    let receipt_after_complete = fs::read(&receipt_path).unwrap();
    for (label, action) in [
        (
            "post-complete discovery-step poll",
            json!({"kind":"discovery-step","run_index":0,"answers":[]}),
        ),
        (
            "post-complete discovery-step answer",
            json!({
                "kind":"discovery-step",
                "run_index":0,
                "answers":[{"probe_id":probe_id,"result_file":good_answer}]
            }),
        ),
        (
            "post-complete pause",
            json!({"kind":"pause-discovery","run_index":0}),
        ),
        (
            "post-complete prepare-discovery",
            json!({
                "kind":"prepare-discovery",
                "start":"2026-01-03T00:00:00Z",
                "end":"2026-01-04T00:00:00Z",
                "max_queries":4,
                "max_seconds":120
            }),
        ),
    ] {
        assert_owner_refused(inventory_cmd(&copy_dir.0, &copy_state, action, &[]), label);
        assert_eq!(fs::read(&copy_state).unwrap(), copy_before, "{label}");
        assert_eq!(
            fs::read(&relay_path).unwrap(),
            relay_after_complete,
            "{label}"
        );
        assert_eq!(
            fs::read(&pack_path).unwrap(),
            pack_after_complete,
            "{label}"
        );
        assert_eq!(
            fs::read(&receipt_path).unwrap(),
            receipt_after_complete,
            "{label}"
        );
    }
}

#[test]
fn copied_inventory_cannot_recover_activation_blocked_or_sync_failed_checkpoint() {
    let owner_dir = Temp::new();
    let copy_dir = Temp::new();
    let owner_state = owner_dir.0.join("workflow/state.json");
    confirm_quick_source(&owner_dir.0, &owner_state, "synthetic");
    let prepared = prepare_source_run(&owner_dir.0, &owner_state);
    let run = &prepared["status"]["discovery_runs"][0];
    let relay_path = PathBuf::from(run["state_path"].as_str().unwrap());
    let pack_path = PathBuf::from(run["pack_path"].as_str().unwrap());
    let receipt_path = PathBuf::from(run["receipt_path"].as_str().unwrap());

    let dispatched = ok_json(next_probe_cmd(&owner_dir.0, &owner_state, &[]));
    let probe_id = dispatched["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let good_answer = fixture(
        &owner_dir.0,
        "good-volume.json",
        json!({"result":[{"events":10}]}),
    );

    // Block activation by holding pack lock while owner supplies the final answer.
    let held_pack = cqlmatic::storage::Writer::acquire(&pack_path).unwrap();
    let blocked = ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({
            "kind":"discovery-step",
            "run_index":0,
            "answers":[{"probe_id":probe_id,"result_file":good_answer}]
        }),
        &[],
    ));
    assert_eq!(blocked["action"]["relay"]["status"], "activation-blocked");
    drop(held_pack);
    assert!(!pack_path.exists());
    assert!(!receipt_path.exists());

    let copy_state = copy_dir.0.join("workflow/state.json");
    fs::create_dir_all(copy_state.parent().unwrap()).unwrap();
    fs::copy(&owner_state, &copy_state).unwrap();

    let owner_before = fs::read(&owner_state).unwrap();
    let copy_before = fs::read(&copy_state).unwrap();
    let relay_before = fs::read(&relay_path).unwrap();

    for (label, action) in [
        (
            "activation-blocked poll",
            json!({"kind":"discovery-step","run_index":0,"answers":[]}),
        ),
        (
            "activation-blocked resume",
            json!({"kind":"resume-discovery","run_index":0}),
        ),
        (
            "activation-blocked pause",
            json!({"kind":"pause-discovery","run_index":0}),
        ),
    ] {
        assert_owner_refused(inventory_cmd(&copy_dir.0, &copy_state, action, &[]), label);
        assert_eq!(fs::read(&owner_state).unwrap(), owner_before, "{label}");
        assert_eq!(fs::read(&copy_state).unwrap(), copy_before, "{label}");
        assert_eq!(fs::read(&relay_path).unwrap(), relay_before, "{label}");
        assert!(!pack_path.exists(), "{label}: pack should stay absent");
        assert!(
            !receipt_path.exists(),
            "{label}: receipt should stay absent"
        );
    }

    // Original owner recovers activation and promotes cleanly.
    let promoted = ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({"kind":"discovery-step","run_index":0,"answers":[]}),
        &[],
    ));
    assert_eq!(promoted["action"]["relay"]["status"], "complete");
    assert!(pack_path.exists());
    assert!(receipt_path.exists());

    // Copy still cannot promote even after the checkpoint is activated on disk.
    assert_owner_refused(
        inventory_cmd(
            &copy_dir.0,
            &copy_state,
            json!({"kind":"discovery-step","run_index":0,"answers":[]}),
            &[],
        ),
        "copy promote after owner activation",
    );
    assert_eq!(fs::read(&copy_state).unwrap(), copy_before);
}

#[test]
fn copied_inventory_status_and_reconcile_report_owner_mismatch_without_misleading_actions() {
    for phase in ["needs-probes", "paused", "complete"] {
        let owner_dir = Temp::new();
        let copy_dir = Temp::new();
        let owner_state = owner_dir.0.join("workflow/state.json");
        confirm_quick_source(&owner_dir.0, &owner_state, "synthetic");
        let prepared = prepare_source_run(&owner_dir.0, &owner_state);
        let relay_path = PathBuf::from(
            prepared["status"]["discovery_runs"][0]["state_path"]
                .as_str()
                .unwrap(),
        );
        match phase {
            "needs-probes" => {}
            "paused" => {
                ok_json(inventory_cmd(
                    &owner_dir.0,
                    &owner_state,
                    json!({"kind":"pause-discovery","run_index":0}),
                    &[],
                ));
            }
            "complete" => {
                let dispatched = ok_json(next_probe_cmd(&owner_dir.0, &owner_state, &[]));
                let probe_id = dispatched["action"]["probe"]["probe_id"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let answer = fixture(
                    &owner_dir.0,
                    "volume.json",
                    json!({"result":[{"events":10}]}),
                );
                ok_json(inventory_cmd(
                    &owner_dir.0,
                    &owner_state,
                    json!({
                        "kind":"discovery-step",
                        "run_index":0,
                        "answers":[{"probe_id":probe_id,"result_file":answer}]
                    }),
                    &[],
                ));
            }
            _ => unreachable!(),
        }

        let copy_state = copy_dir.0.join("workflow/state.json");
        fs::create_dir_all(copy_state.parent().unwrap()).unwrap();
        fs::copy(&owner_state, &copy_state).unwrap();
        let owner_before = fs::read(&owner_state).unwrap();
        let relay_before = fs::read(&relay_path).unwrap();

        let full = ok_json(status_cmd(&copy_dir.0, &copy_state, &["--json"]));
        let summary = ok_json(status_cmd(
            &copy_dir.0,
            &copy_state,
            &["--json", "--summary"],
        ));
        let brief = ok_json(status_cmd(&copy_dir.0, &copy_state, &["--json", "--brief"]));
        let human = status_cmd(&copy_dir.0, &copy_state, &[]);
        assert!(human.status.success(), "{phase}: {human:?}");
        let human_text = String::from_utf8(human.stdout).unwrap();

        let reconciled = ok_json(inventory_cmd(
            &copy_dir.0,
            &copy_state,
            json!({"kind":"reconcile","reviewed_at":"2026-01-03T00:00:00Z"}),
            &[],
        ));

        assert_eq!(
            brief["refresh"]["blocker"], "recorded-discovery-recovery-required",
            "{phase}: brief={brief}"
        );
        let next_action = full["completion_detail"]["next_action"]
            .as_str()
            .unwrap_or_else(|| panic!("{phase}: missing next_action in {full}"));
        assert_eq!(summary["completion_detail"]["next_action"], next_action);
        assert_eq!(brief["completion_detail"]["next_action"], next_action);
        assert_eq!(reconciled["action"]["next_action"], next_action);
        assert!(human_text.contains(next_action), "{phase}: {human_text}");

        assert!(
            next_action.contains("run_index 0"),
            "{phase}: {next_action}"
        );
        assert!(
            next_action.contains("different inventory"),
            "{phase}: {next_action}"
        );
        assert!(
            next_action.contains("original path"),
            "{phase}: {next_action}"
        );
        assert!(
            next_action.contains("fresh inventory"),
            "{phase}: {next_action}"
        );
        for forbidden in [
            "discovery-step",
            "pause-discovery",
            "resume-discovery",
            "dispatch-discovery",
            "next-probe",
            "prepare-discovery",
            "prepare-scout",
        ] {
            assert!(
                !next_action.contains(forbidden),
                "{phase}: misleading action {forbidden:?} in {next_action}"
            );
            for item in full["next_actions"].as_array().unwrap() {
                assert!(
                    !item.as_str().unwrap().contains(forbidden),
                    "{phase}: misleading action {forbidden:?} in {item}"
                );
            }
        }
        assert_eq!(fs::read(&owner_state).unwrap(), owner_before, "{phase}");
        assert_eq!(fs::read(&relay_path).unwrap(), relay_before, "{phase}");
    }
}

#[test]
fn moved_parent_directory_rejects_with_owner_mismatch_and_never_rewrites_identity() {
    let root = Temp::new();
    let owner_parent = root.0.join("orig-parent");
    fs::create_dir(&owner_parent).unwrap();
    let owner_state = owner_parent.join("state.json");
    confirm_quick_source(&root.0, &owner_state, "synthetic");
    let prepared = prepare_source_run(&root.0, &owner_state);
    let relay_path = PathBuf::from(
        prepared["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap(),
    );

    // Point inventory_owner to a non-existent moved-away parent while keeping a valid binding.
    let vanished_owner = root.0.join("vanished-parent/workflow/state.json");
    let mut checkpoint: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    checkpoint["session"]["inventory_owner"] = json!(vanished_owner);
    save_checkpoint(&relay_path, &mut checkpoint);

    let copy_dir = Temp::new();
    let copy_state = copy_dir.0.join("state.json");
    fs::copy(&owner_state, &copy_state).unwrap();
    let copy_before = fs::read(&copy_state).unwrap();
    let relay_before = fs::read(&relay_path).unwrap();

    for (label, action) in [
        (
            "moved-parent pause",
            json!({"kind":"pause-discovery","run_index":0}),
        ),
        (
            "moved-parent step",
            json!({"kind":"discovery-step","run_index":0,"answers":[]}),
        ),
        (
            "moved-parent resume",
            json!({"kind":"resume-discovery","run_index":0}),
        ),
        (
            "moved-parent prepare",
            json!({
                "kind":"prepare-discovery",
                "start":"2026-01-03T00:00:00Z",
                "end":"2026-01-04T00:00:00Z",
                "max_queries":4,
                "max_seconds":120
            }),
        ),
        (
            "moved-parent prune",
            json!({"kind":"prune","dry_run":true,"keep_last":0,"include_failed":true}),
        ),
    ] {
        assert_owner_refused(inventory_cmd(&copy_dir.0, &copy_state, action, &[]), label);
        assert_eq!(fs::read(&copy_state).unwrap(), copy_before, "{label}");
        assert_eq!(fs::read(&relay_path).unwrap(), relay_before, "{label}");
    }

    assert_owner_refused(
        next_probe_cmd(&copy_dir.0, &copy_state, &["--run-index", "0"]),
        "moved-parent next-probe",
    );
    assert_eq!(fs::read(&copy_state).unwrap(), copy_before);
    assert_eq!(fs::read(&relay_path).unwrap(), relay_before);

    let brief = ok_json(status_cmd(&copy_dir.0, &copy_state, &["--json", "--brief"]));
    assert_eq!(
        brief["refresh"]["blocker"],
        "recorded-discovery-recovery-required"
    );
    assert!(
        brief["completion_detail"]["next_action"]
            .as_str()
            .unwrap()
            .contains("different inventory"),
        "{brief}"
    );
}

#[test]
fn path_aliases_succeed_for_original_owner_without_rewriting_identity() {
    let root = Temp::new();
    let real_parent = root.0.join("real/workflow");
    fs::create_dir_all(&real_parent).unwrap();
    fs::create_dir_all(root.0.join("real/other")).unwrap();
    let owner_state = real_parent.join("state.json");
    confirm_quick_source(&root.0, &owner_state, "synthetic");
    let prepared = prepare_source_run(&root.0, &owner_state);
    let relay_path = PathBuf::from(
        prepared["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap(),
    );
    let initial_checkpoint: Value =
        serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    let initial_owner = initial_checkpoint["session"]["inventory_owner"].clone();
    let initial_binding = initial_checkpoint["session"]["binding_sha256"].clone();

    let dot_alias = root.0.join("real/other/../workflow/./state.json");
    let aliases = [
        dot_alias,
        #[cfg(unix)]
        {
            let link = root.0.join("alias");
            std::os::unix::fs::symlink(root.0.join("real"), &link).unwrap();
            link.join("workflow/state.json")
        },
    ];

    for alias in &aliases {
        let brief = ok_json(status_cmd(&root.0, alias, &["--json", "--brief"]));
        assert_ne!(
            brief["refresh"]["blocker"],
            "recorded-discovery-recovery-required",
            "alias {} should match owner: {brief}",
            alias.display()
        );
        let paused = ok_json(inventory_cmd(
            &root.0,
            alias,
            json!({"kind":"pause-discovery","run_index":0}),
            &[],
        ));
        assert_eq!(paused["action"]["relay"]["status"], "paused");
        let resumed = ok_json(inventory_cmd(
            &root.0,
            alias,
            json!({"kind":"resume-discovery","run_index":0}),
            &[],
        ));
        assert_eq!(resumed["action"]["relay"]["status"], "needs-probes");
        let after: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
        assert_eq!(after["session"]["inventory_owner"], initial_owner);
        assert_eq!(after["session"]["binding_sha256"], initial_binding);
    }

    // Complete through the last alias (symlink on Unix) and confirm prune works too.
    let alias = aliases.last().unwrap();
    let dispatched = ok_json(next_probe_cmd(&root.0, alias, &["--run-index", "0"]));
    let probe_id = dispatched["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let answer = fixture(&root.0, "volume.json", json!({"result":[{"events":10}]}));
    let completed = ok_json(inventory_cmd(
        &root.0,
        alias,
        json!({
            "kind":"discovery-step",
            "run_index":0,
            "answers":[{"probe_id":probe_id,"result_file":answer}]
        }),
        &[],
    ));
    assert_eq!(completed["action"]["relay"]["status"], "complete");
    let prune = ok_json(inventory_cmd(
        &root.0,
        alias,
        json!({"kind":"prune","dry_run":true,"keep_last":0,"include_failed":true}),
        &[],
    ));
    assert_eq!(prune["action"]["outcome"], "preview");
}

#[test]
fn eligible_legacy_unowned_relays_bind_under_locks_and_block_subsequent_copies() {
    for action_kind in [
        "pause-discovery",
        "discovery-step",
        "settle-cancelled-discovery",
    ] {
        let owner_dir = Temp::new();
        let copy_dir = Temp::new();
        let owner_state = owner_dir.0.join("workflow/state.json");
        confirm_quick_source(&owner_dir.0, &owner_state, "synthetic");
        let prepared = prepare_source_run(&owner_dir.0, &owner_state);
        let relay_path = PathBuf::from(
            prepared["status"]["discovery_runs"][0]["state_path"]
                .as_str()
                .unwrap(),
        );
        let mut probe_id = String::new();
        if action_kind != "pause-discovery" {
            let dispatched = ok_json(next_probe_cmd(&owner_dir.0, &owner_state, &[]));
            probe_id = dispatched["action"]["probe"]["probe_id"]
                .as_str()
                .unwrap()
                .to_owned();
            if action_kind == "settle-cancelled-discovery" {
                ok_json(inventory_cmd(
                    &owner_dir.0,
                    &owner_state,
                    json!({"kind":"pause-discovery","run_index":0}),
                    &[],
                ));
            }
        }

        // Convert checkpoint into an eligible legacy unowned format-3 relay.
        let mut legacy: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
        legacy["session"]
            .as_object_mut()
            .unwrap()
            .remove("inventory_owner");
        save_checkpoint(&relay_path, &mut legacy);

        let copy_state = copy_dir.0.join("state.json");
        fs::copy(&owner_state, &copy_state).unwrap();

        let action = match action_kind {
            "pause-discovery" => json!({"kind":"pause-discovery","run_index":0}),
            "discovery-step" => {
                let answer = fixture(
                    &owner_dir.0,
                    "volume.json",
                    json!({"result":[{"events":10}]}),
                );
                json!({
                    "kind":"discovery-step",
                    "run_index":0,
                    "answers":[{"probe_id":probe_id,"result_file":answer}]
                })
            }
            "settle-cancelled-discovery" => {
                let proof =
                    cancellation_evidence(&owner_dir.0, "cancel.json", &relay_path, &probe_id);
                json!({
                    "kind":"settle-cancelled-discovery",
                    "run_index":0,
                    "probe_id":probe_id,
                    "evidence_file":proof
                })
            }
            _ => unreachable!(),
        };

        // Holding the inventory lock blocks the mutation without touching the legacy checkpoint.
        let held = cqlmatic::storage::Writer::acquire(&owner_state).unwrap();
        let before = fs::read(&relay_path).unwrap();
        let busy = inventory_cmd(&owner_dir.0, &owner_state, action.clone(), &[]);
        assert_eq!(busy.status.code(), Some(2), "{action_kind}: {busy:?}");
        assert!(String::from_utf8_lossy(&busy.stderr).contains("PACK_BUSY"));
        assert_eq!(fs::read(&relay_path).unwrap(), before, "{action_kind}");
        drop(held);

        // Original owner executes action and binds inventory_owner under locks.
        ok_json(inventory_cmd(&owner_dir.0, &owner_state, action, &[]));
        let bound: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
        assert_eq!(
            bound["session"]["inventory_owner"],
            json!(fs::canonicalize(&owner_state).unwrap()),
            "{action_kind}"
        );

        // Now a copy is rejected on every checkpoint action.
        assert_owner_refused(
            inventory_cmd(
                &copy_dir.0,
                &copy_state,
                json!({"kind":"discovery-step","run_index":0,"answers":[]}),
                &[],
            ),
            &format!("{action_kind} / subsequent copy rejected"),
        );
    }
}

#[test]
fn standalone_recovery_remains_available_while_dispatch_and_resume_stay_guarded() {
    let owner_dir = Temp::new();
    let copy_dir = Temp::new();
    let owner_state = owner_dir.0.join("workflow/state.json");
    confirm_quick_source(&owner_dir.0, &owner_state, "synthetic");
    let prepared = prepare_source_run(&owner_dir.0, &owner_state);
    let relay_path = PathBuf::from(
        prepared["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap(),
    );
    let dispatched = ok_json(next_probe_cmd(&owner_dir.0, &owner_state, &[]));
    let probe_id = dispatched["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let copy_state = copy_dir.0.join("state.json");
    fs::copy(&owner_state, &copy_state).unwrap();

    // Standalone dispatch and resume remain blocked on an inventory-owned checkpoint.
    assert_owner_refused(
        standalone_cmd(&owner_dir.0, &relay_path, &["--dispatch", &probe_id]),
        "standalone --dispatch",
    );
    assert_owner_refused(
        standalone_cmd(&owner_dir.0, &relay_path, &["--resume"]),
        "standalone --resume",
    );

    // Standalone cleanup (--cancel and --settle-cancelled) remains available without changing inventory files.
    let owner_before = fs::read(&owner_state).unwrap();
    let cancelled = standalone_cmd(&owner_dir.0, &relay_path, &["--cancel"]);
    assert_eq!(cancelled.status.code(), Some(3), "{cancelled:?}");
    let cancel_json: Value = serde_json::from_slice(&cancelled.stdout).unwrap();
    assert_eq!(cancel_json["status"], "cancel-requested");
    assert_eq!(fs::read(&owner_state).unwrap(), owner_before);

    let proof = cancellation_evidence(&owner_dir.0, "cancel.json", &relay_path, &probe_id);
    let settled = standalone_cmd(
        &owner_dir.0,
        &relay_path,
        &["--settle-cancelled", &format!("{probe_id}={proof}")],
    );
    assert_eq!(settled.status.code(), Some(3), "{settled:?}");
    let settled_json: Value = serde_json::from_slice(&settled.stdout).unwrap();
    assert_eq!(settled_json["status"], "paused");
    let after: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    assert_eq!(
        after["session"]["inventory_owner"],
        json!(fs::canonicalize(&owner_state).unwrap())
    );
    assert_eq!(fs::read(&owner_state).unwrap(), owner_before);

    // Copy still cannot resume or step the standalone-settled checkpoint; original owner can.
    assert_owner_refused(
        inventory_cmd(
            &copy_dir.0,
            &copy_state,
            json!({"kind":"resume-discovery","run_index":0}),
            &[],
        ),
        "copy resume after standalone settle",
    );
    let resumed = ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({"kind":"resume-discovery","run_index":0}),
        &[],
    ));
    assert_eq!(resumed["action"]["relay"]["status"], "needs-probes");
}

#[test]
fn retained_run_owner_mismatch_advice_respects_brief_step_bound() {
    let mut state = cqlmatic::inventory::InventoryState::new("2026-01-01T00:00:00Z").unwrap();
    let env: cqlmatic::contracts::EnvironmentId = serde_json::from_value(environment()).unwrap();
    state
        .confirm(
            env,
            cqlmatic::inventory::TargetScope::SelectedSources,
            "Synthetic inventory".into(),
            vec![cqlmatic::contracts::Scope {
                repo: Some("synthetic".into()),
                type_: None,
                event: None,
            }],
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    let mut advised = cqlmatic::inventory::assess_at(&state, &[], "2026-01-02T00:00:00Z").unwrap();
    cqlmatic::inventory::advise(
        &state,
        &mut advised,
        Some(cqlmatic::inventory::RetainedRun::OwnerMismatch(usize::MAX)),
    );
    let step = advised
        .next_actions
        .iter()
        .find(|action| action.contains(&format!("run_index {}", usize::MAX)))
        .expect("OwnerMismatch step is emitted");
    assert!(step.len() <= 320 && !step.contains('/'), "{step}");
    let brief = cqlmatic::inventory::brief(&advised, None);
    assert_eq!(
        brief["refresh"]["blocker"],
        "recorded-discovery-recovery-required"
    );
    assert_eq!(brief["completion_detail"]["next_action"], *step);
}

#[test]
fn copied_inventory_blocks_capabilities_residual_and_failed_row_limit_status() {
    let owner_dir = Temp::new();
    let copy_dir = Temp::new();
    let owner_state = owner_dir.0.join("workflow/state.json");
    confirm_quick_source(&owner_dir.0, &owner_state, "synthetic");
    let first_run = prepare_source_run(&owner_dir.0, &owner_state);
    let dispatched = ok_json(next_probe_cmd(&owner_dir.0, &owner_state, &[]));
    let probe_id = dispatched["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let answer = fixture(
        &owner_dir.0,
        "volume.json",
        json!({"result":[{"events":10}]}),
    );
    ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({
            "kind":"discovery-step",
            "run_index":0,
            "answers":[{"probe_id":probe_id,"result_file":answer}]
        }),
        &[],
    ));

    // Create a second run that ends at the 10,000-row ceiling so status_row_limit would fire on owner.
    let second_run = ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({
            "kind":"prepare-discovery",
            "start":"2026-01-03T00:00:00Z",
            "end":"2026-01-04T00:00:00Z",
            "max_queries":4,
            "max_seconds":120
        }),
        &[],
    ));
    let second_relay = PathBuf::from(
        second_run["status"]["discovery_runs"][1]["state_path"]
            .as_str()
            .unwrap(),
    );
    let second_dispatched = ok_json(next_probe_cmd(
        &owner_dir.0,
        &owner_state,
        &["--run-index", "1"],
    ));
    let second_probe = second_dispatched["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let rows: Vec<Value> = (0..10_000).map(|i| json!({"events": i})).collect();
    let capped_file = fixture(&owner_dir.0, "capped.json", json!({"result": rows}));
    ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({
            "kind":"discovery-step",
            "run_index":1,
            "answers":[{"probe_id":second_probe,"result_file":capped_file}]
        }),
        &[],
    ));

    // Also prepare a capability run and refresh attempt on owner before copying.
    let cap_host = refresh_host(&owner_dir.0);
    let cap = ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({
            "kind":"prepare-capabilities",
            "execution_context_id":"synthetic-auth",
            "session_id":"synthetic-session",
            "case_ids":["array-union"],
            "host_evidence_file":cap_host,
            "max_queries":1,
            "max_seconds":90
        }),
        &[],
    ));
    let cap_run_id = cap["action"]["capability"]["run_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let refresh = ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({
            "kind":"prepare-refresh",
            "session_id":"synthetic-session",
            "host_evidence_file":cap_host,
            "automatic":false
        }),
        &[],
    ));
    let attempt_id = refresh["action"]["attempt_id"].as_str().unwrap().to_owned();

    let copy_state = copy_dir.0.join("workflow/state.json");
    fs::create_dir_all(copy_state.parent().unwrap()).unwrap();
    fs::copy(&owner_state, &copy_state).unwrap();
    let copy_before = fs::read(&copy_state).unwrap();
    let first_relay = PathBuf::from(
        first_run["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap(),
    );
    let first_relay_before = fs::read(&first_relay).unwrap();
    let second_relay_before = fs::read(&second_relay).unwrap();

    // Row-limit retry advice must not appear on the copied inventory's status.
    let copy_full = ok_json(status_cmd(&copy_dir.0, &copy_state, &["--json"]));
    let copy_brief = ok_json(status_cmd(&copy_dir.0, &copy_state, &["--json", "--brief"]));
    assert!(
        copy_brief.get("discovery_row_limit").is_none(),
        "copy should not get row-limit retry advice: {copy_brief}"
    );
    for item in copy_full["next_actions"].as_array().unwrap() {
        let text = item.as_str().unwrap();
        assert!(
            !text.contains("Prepare a new discovery run"),
            "misleading row-limit advice on copy: {text}"
        );
    }

    // Capability dispatch/resume, refresh dispatch, and failed-run step must all refuse on copy.
    for (label, action) in [
        (
            "dispatch-capability",
            json!({
                "kind":"dispatch-capability",
                "run_id":cap_run_id,
                "case_id":"array-union",
                "execution_context_id":"synthetic-auth",
                "session_id":"synthetic-session"
            }),
        ),
        (
            "resume-capabilities",
            json!({
                "kind":"resume-capabilities",
                "run_id":cap_run_id,
                "execution_context_id":"synthetic-auth"
            }),
        ),
        (
            "dispatch-refresh",
            json!({
                "kind":"dispatch-refresh",
                "attempt_id":attempt_id,
                "session_id":"synthetic-session"
            }),
        ),
        (
            "discovery-step on paused row-limit run",
            json!({
                "kind":"discovery-step",
                "run_index":1,
                "answers":[{"probe_id":second_probe,"result_file":answer}]
            }),
        ),
    ] {
        assert_owner_refused(inventory_cmd(&copy_dir.0, &copy_state, action, &[]), label);
        assert_eq!(fs::read(&copy_state).unwrap(), copy_before, "{label}");
        assert_eq!(
            fs::read(&first_relay).unwrap(),
            first_relay_before,
            "{label}"
        );
        assert_eq!(
            fs::read(&second_relay).unwrap(),
            second_relay_before,
            "{label}"
        );
    }

    // Also confirm prepare-native-residual refuses a copied inventory with a retained foreign run.
    let res_owner_dir = Temp::new();
    let res_copy_dir = Temp::new();
    let res_owner_state = res_owner_dir.0.join("workflow/state.json");
    ok_json(inventory_cmd(
        &res_owner_dir.0,
        &res_owner_state,
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-and-fields"}),
        &[],
    ));
    ok_json(inventory_cmd(
        &res_owner_dir.0,
        &res_owner_state,
        json!({
            "kind":"confirm-target",
            "environment":environment(),
            "scope":"selected-sources",
            "context":"Synthetic residual check",
            "expected_sources":[{"repo":"synthetic"}]
        }),
        &[],
    ));
    let sid = "env:repo:a81ea3223a5156e8";
    let win = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
    let mut pack = cqlmatic::environment::Pack::new(
        serde_json::from_value(environment()).unwrap(),
        "2026-01-02T00:00:00Z".into(),
        cqlmatic::environment::PackData {
            sources: vec![json!({
                "id": sid,
                "kind": "repo",
                "name": "synthetic",
                "inventory_status": "observed-only",
                "selectors": {"repo": "synthetic"},
                "evidence": {
                    "observed": true,
                    "observation_window": win,
                    "measured_fields": ["f_measured"]
                },
                "provenance_ids": ["prov:vol"]
            })],
            fields: vec![
                json!({
                    "id": "env:field:obs:0001",
                    "source_id": sid,
                    "path": "f_measured",
                    "is_tag": false,
                    "data_type": "string",
                    "evidence_kind": "observed",
                    "coverage": {
                        "declared": null,
                        "observed": true,
                        "rate": 1.0
                    },
                    "provenance_ids": ["prov:vol"],
                    "observation_window": win
                }),
                json!({
                    "id": "env:field:doc:0001",
                    "source_id": sid,
                    "path": "f_unmeasured",
                    "is_tag": false,
                    "data_type": "unknown",
                    "evidence_kind": "documented",
                    "coverage": {
                        "declared": null,
                        "observed": null,
                        "rate": null
                    },
                    "provenance_ids": ["prov:fieldset"],
                    "observation_window": win
                }),
            ],
            provenance: vec![
                json!({
                    "id": "prov:vol",
                    "source_type": "mcp-observation",
                    "canonical_source": "Synthetic offline coverage fixture",
                    "retrieved_at": "2026-01-02T00:00:00Z",
                    "redaction_status": "none",
                    "coverage_status": "observed-only",
                    "observation_window": win
                }),
                json!({
                    "id": "prov:fieldset",
                    "source_type": "mcp-observation",
                    "canonical_source": "Synthetic offline coverage fixture",
                    "retrieved_at": "2026-01-02T00:00:00Z",
                    "redaction_status": "none",
                    "coverage_status": "observed-only",
                    "observation_window": win
                }),
            ],
            ..Default::default()
        },
    )
    .unwrap();
    pack.content_digest = pack.digest().unwrap();
    let pack_file = res_owner_dir.0.join("partial-pack.json");
    fs::write(&pack_file, serde_json::to_vec_pretty(&pack).unwrap()).unwrap();
    ok_json(inventory_cmd(
        &res_owner_dir.0,
        &res_owner_state,
        json!({
            "kind":"import-pack",
            "pack_file":pack_file.to_string_lossy(),
            "mode":"update"
        }),
        &[],
    ));
    ok_json(inventory_cmd(
        &res_owner_dir.0,
        &res_owner_state,
        json!({
            "kind":"prepare-discovery",
            "start":"2026-01-03T00:00:00Z",
            "end":"2026-01-04T00:00:00Z",
            "max_queries":4,
            "max_seconds":120
        }),
        &[],
    ));
    ok_json(inventory_cmd(
        &res_owner_dir.0,
        &res_owner_state,
        json!({"kind":"pause-discovery","run_index":0}),
        &[],
    ));
    let res_copy_state = res_copy_dir.0.join("state.json");
    fs::copy(&res_owner_state, &res_copy_state).unwrap();
    let res_copy_before = fs::read(&res_copy_state).unwrap();
    assert_owner_refused(
        inventory_cmd(
            &res_copy_dir.0,
            &res_copy_state,
            json!({
                "kind":"prepare-native-residual",
                "source_id":"env:repo:a81ea3223a5156e8",
                "start":"2026-01-05T00:00:00Z",
                "end":"2026-01-06T00:00:00Z",
                "max_fields":10,
                "max_queries":10,
                "max_seconds":120
            }),
            &[],
        ),
        "copy prepare-native-residual",
    );
    assert_eq!(fs::read(&res_copy_state).unwrap(), res_copy_before);
}

#[test]
fn earlier_producer_checkpoint_reports_owner_mismatch_on_copy_and_producer_mismatch_on_owner() {
    let owner_dir = Temp::new();
    let copy_dir = Temp::new();
    let owner_state = owner_dir.0.join("workflow/state.json");
    confirm_quick_source(&owner_dir.0, &owner_state, "synthetic");
    let prepared = prepare_source_run(&owner_dir.0, &owner_state);
    let relay_path = PathBuf::from(
        prepared["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap(),
    );
    let mut checkpoint: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    checkpoint["producer_version"] = json!("0.1.19");
    checkpoint["discovery_algorithm"] = json!("bounded-discovery-v6");
    save_checkpoint(&relay_path, &mut checkpoint);

    let copy_state = copy_dir.0.join("state.json");
    fs::copy(&owner_state, &copy_state).unwrap();

    // Original owner sees ProducerMismatch in status and MCP_STATE_PRODUCER on pause/step.
    let owner_status = ok_json(status_cmd(&owner_dir.0, &owner_state, &["--json"]));
    assert!(
        owner_status["completion_detail"]["next_action"]
            .as_str()
            .unwrap()
            .contains("producing release"),
        "{owner_status}"
    );
    let owner_pause = inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({"kind":"pause-discovery","run_index":0}),
        &[],
    );
    assert_eq!(owner_pause.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&owner_pause.stderr).unwrap()["code"],
        "MCP_STATE_PRODUCER"
    );

    // Copy sees OwnerMismatch in status and DISCOVERY_INVENTORY_OWNER on pause/step/next-probe.
    let copy_status = ok_json(status_cmd(&copy_dir.0, &copy_state, &["--json"]));
    assert!(
        copy_status["completion_detail"]["next_action"]
            .as_str()
            .unwrap()
            .contains("different inventory"),
        "{copy_status}"
    );
    assert_owner_refused(
        inventory_cmd(
            &copy_dir.0,
            &copy_state,
            json!({"kind":"pause-discovery","run_index":0}),
            &[],
        ),
        "copy pause on earlier producer",
    );
    assert_owner_refused(
        inventory_cmd(
            &copy_dir.0,
            &copy_state,
            json!({"kind":"discovery-step","run_index":0,"answers":[]}),
            &[],
        ),
        "copy step on earlier producer",
    );
    assert_owner_refused(
        next_probe_cmd(&copy_dir.0, &copy_state, &["--run-index", "0"]),
        "copy next-probe on earlier producer",
    );
}

#[test]
fn standalone_answer_preserves_owner_and_allows_original_promotion_only() {
    let owner_dir = Temp::new();
    let copy_dir = Temp::new();
    let owner_state = owner_dir.0.join("workflow/state.json");
    confirm_quick_source(&owner_dir.0, &owner_state, "synthetic");
    let prepared = prepare_source_run(&owner_dir.0, &owner_state);
    let relay_path = PathBuf::from(
        prepared["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap(),
    );
    let dispatched = ok_json(next_probe_cmd(&owner_dir.0, &owner_state, &[]));
    let probe_id = dispatched["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let copy_state = copy_dir.0.join("state.json");
    fs::copy(&owner_state, &copy_state).unwrap();

    let answer = fixture(
        &owner_dir.0,
        "volume.json",
        json!({"result":[{"events":10}]}),
    );
    let owner_before = fs::read(&owner_state).unwrap();
    let copy_before = fs::read(&copy_state).unwrap();
    let standalone = standalone_cmd(
        &owner_dir.0,
        &relay_path,
        &["--answer", &format!("{probe_id}={answer}")],
    );
    assert!(standalone.status.success(), "{standalone:?}");
    assert_eq!(fs::read(&owner_state).unwrap(), owner_before);
    assert_eq!(fs::read(&copy_state).unwrap(), copy_before);
    let after: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    assert_eq!(
        after["session"]["inventory_owner"],
        json!(fs::canonicalize(&owner_state).unwrap())
    );

    // Copy cannot promote the standalone-activated checkpoint; original owner can.
    assert_owner_refused(
        inventory_cmd(
            &copy_dir.0,
            &copy_state,
            json!({"kind":"discovery-step","run_index":0,"answers":[]}),
            &[],
        ),
        "copy promote after standalone answer",
    );
    assert_eq!(fs::read(&copy_state).unwrap(), copy_before);

    let promoted = ok_json(inventory_cmd(
        &owner_dir.0,
        &owner_state,
        json!({"kind":"discovery-step","run_index":0,"answers":[]}),
        &[],
    ));
    assert_eq!(promoted["action"]["relay"]["status"], "complete");
    assert!(promoted["status"]["active_pack"]["content_digest"].is_string());
}

#[test]
fn moving_whole_inventory_directory_and_restoring_recovers_original_owner() {
    let root = Temp::new();
    let orig_dir = root.0.join("orig");
    let moved_dir = root.0.join("moved");
    fs::create_dir(&orig_dir).unwrap();
    let orig_state = orig_dir.join("state.json");
    confirm_quick_source(&root.0, &orig_state, "synthetic");
    let prepared = prepare_source_run(&root.0, &orig_state);
    let orig_relay = PathBuf::from(
        prepared["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap(),
    );
    let relay_before = fs::read(&orig_relay).unwrap();

    fs::rename(&orig_dir, &moved_dir).unwrap();
    let moved_state = moved_dir.join("state.json");
    let moved_status = ok_json(status_cmd(&root.0, &moved_state, &["--json", "--brief"]));
    assert_eq!(
        moved_status["refresh"]["blocker"],
        "recorded-discovery-recovery-required"
    );
    let refused = inventory_cmd(
        &root.0,
        &moved_state,
        json!({"kind":"pause-discovery","run_index":0}),
        &[],
    );
    assert_eq!(refused.status.code(), Some(2));
    assert_eq!(
        inventory_cmd(
            &root.0,
            &moved_state,
            json!({"kind":"discovery-step","run_index":0,"answers":[]}),
            &[],
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        next_probe_cmd(&root.0, &moved_state, &["--run-index", "0"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        inventory_cmd(
            &root.0,
            &moved_state,
            json!({
                "kind":"prepare-discovery",
                "start":"2026-01-03T00:00:00Z",
                "end":"2026-01-04T00:00:00Z",
                "max_queries":4,
                "max_seconds":120
            }),
            &[],
        )
        .status
        .code(),
        Some(2)
    );
    // Refused actions on a moved inventory must not recreate the missing original directory or lock files.
    assert!(!orig_dir.exists());

    // Restoring the directory to its original path recovers normal operation cleanly.
    fs::rename(&moved_dir, &orig_dir).unwrap();
    assert_eq!(fs::read(&orig_relay).unwrap(), relay_before);
    let paused = ok_json(inventory_cmd(
        &root.0,
        &orig_state,
        json!({"kind":"pause-discovery","run_index":0}),
        &[],
    ));
    assert_eq!(paused["action"]["relay"]["status"], "paused");
}

#[test]
fn invalid_pause_on_unowned_terminal_legacy_relay_does_not_mutate_checkpoint() {
    let dir = Temp::new();
    let state = dir.0.join("workflow/state.json");
    confirm_quick_source(&dir.0, &state, "synthetic");
    let prepared = prepare_source_run(&dir.0, &state);
    let relay_path = PathBuf::from(
        prepared["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap(),
    );
    let dispatched = ok_json(next_probe_cmd(&dir.0, &state, &[]));
    let probe_id = dispatched["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let answer = fixture(&dir.0, "volume.json", json!({"result":[{"events":10}]}));
    ok_json(inventory_cmd(
        &dir.0,
        &state,
        json!({
            "kind":"discovery-step",
            "run_index":0,
            "answers":[{"probe_id":probe_id,"result_file":answer}]
        }),
        &[],
    ));

    // Strip inventory_owner to simulate an unowned legacy activated checkpoint.
    let mut legacy: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    legacy["session"]
        .as_object_mut()
        .unwrap()
        .remove("inventory_owner");
    save_checkpoint(&relay_path, &mut legacy);
    let before = fs::read(&relay_path).unwrap();

    let refused = inventory_cmd(
        &dir.0,
        &state,
        json!({"kind":"pause-discovery","run_index":0}),
        &[],
    );
    assert_eq!(refused.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.stderr).unwrap()["code"],
        "DISCOVERY_PHASE"
    );
    assert_eq!(fs::read(&relay_path).unwrap(), before);
}

#[test]
fn case_variant_owner_works_across_status_pause_step_and_prune() {
    let dir = Temp::new();
    let state = dir.0.join("workflow/state.json");
    confirm_quick_source(&dir.0, &state, "synthetic");
    let prepared = prepare_source_run(&dir.0, &state);
    let upper = dir.0.join("workflow/STATE.json");
    if !upper.exists() {
        // Case-sensitive filesystem: uppercase path is a distinct inventory, not an alias.
        return;
    }
    let relay_path = PathBuf::from(
        prepared["status"]["discovery_runs"][0]["state_path"]
            .as_str()
            .unwrap(),
    );
    let initial: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    let initial_owner = initial["session"]["inventory_owner"].clone();
    let initial_binding = initial["session"]["binding_sha256"].clone();

    let brief = ok_json(status_cmd(&dir.0, &upper, &["--json", "--brief"]));
    assert_ne!(
        brief["refresh"]["blocker"],
        "recorded-discovery-recovery-required"
    );
    let paused = ok_json(inventory_cmd(
        &dir.0,
        &upper,
        json!({"kind":"pause-discovery","run_index":0}),
        &[],
    ));
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    ok_json(inventory_cmd(
        &dir.0,
        &upper,
        json!({"kind":"resume-discovery","run_index":0}),
        &[],
    ));
    let dispatched = ok_json(next_probe_cmd(&dir.0, &upper, &["--run-index", "0"]));
    let probe_id = dispatched["action"]["probe"]["probe_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let answer = fixture(&dir.0, "volume.json", json!({"result":[{"events":10}]}));
    let done = ok_json(inventory_cmd(
        &dir.0,
        &upper,
        json!({
            "kind":"discovery-step",
            "run_index":0,
            "answers":[{"probe_id":probe_id,"result_file":answer}]
        }),
        &[],
    ));
    assert_eq!(done["action"]["relay"]["status"], "complete");
    let after: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    assert_eq!(after["session"]["inventory_owner"], initial_owner);
    assert_eq!(after["session"]["binding_sha256"], initial_binding);
    let preview = ok_json(inventory_cmd(
        &dir.0,
        &upper,
        json!({"kind":"prune","dry_run":true,"keep_last":0,"include_failed":true}),
        &[],
    ));
    assert_eq!(preview["action"]["outcome"], "preview");
}
