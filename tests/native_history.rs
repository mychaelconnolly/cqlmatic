#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{contracts::EnvironmentId, discovery, environment::Pack};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
    sync::atomic::{AtomicU64, Ordering},
};

const FIXTURE_ENV: &str = "CQLMATIC_NATIVE_HISTORY_DIR";
const PREVIOUS_PRODUCER: &str = "0.1.16";
const PREVIOUS_ALGORITHM: &str = "bounded-discovery-v5";
const RELEASE_0117_FIXTURE_ENV: &str = "CQLMATIC_V0117_NATIVE_HISTORY_DIR";
const RELEASE_020_FIXTURE_ENV: &str = "CQLMATIC_V020_NATIVE_HISTORY_DIR";
const RELEASE_0120_FIXTURE_ENV: &str = "CQLMATIC_V0120_NATIVE_HISTORY_DIR";
const RELEASE_0119_FIXTURE_ENV: &str = "CQLMATIC_V0119_NATIVE_HISTORY_DIR";
const RELEASE_0118_FIXTURE_ENV: &str = "CQLMATIC_V0118_NATIVE_HISTORY_DIR";

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-native-history-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("home")).unwrap();
        Self(path)
    }

    fn state(&self) -> PathBuf {
        self.0.join("inventory").join("state.json")
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.cli_binary(Path::new(env!("CARGO_BIN_EXE_cqlmatic")), args)
    }

    fn cli_binary(&self, binary: &Path, args: &[&str]) -> Output {
        let home = self.0.join("home");
        cli_support::binary_in(binary, &home)
            .args(args)
            .output()
            .unwrap()
    }

    fn inventory_raw(&self, action: Value) -> Output {
        self.inventory_binary(Path::new(env!("CARGO_BIN_EXE_cqlmatic")), action)
    }

    fn inventory_binary(&self, binary: &Path, action: Value) -> Output {
        let request = self.0.join("request.json");
        fs::write(
            &request,
            serde_json::to_vec(&json!({"schema_version": 1, "action": action})).unwrap(),
        )
        .unwrap();
        let state = self.state();
        self.cli_binary(
            binary,
            &[
                "env",
                "inventory",
                "--json",
                "--state",
                state.to_str().unwrap(),
                "--request",
                request.to_str().unwrap(),
            ],
        )
    }

    fn inventory(&self, action: Value) -> Value {
        let output = self.inventory_raw(action);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn reject_inventory(&self, action: Value, expected_code: &str, unchanged_state: &[u8]) {
        let output = self.inventory_raw(action.clone());
        assert_eq!(output.status.code(), Some(2), "{action}: {output:?}");
        let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(diagnostic["code"], expected_code, "{action}: {diagnostic}");
        assert_eq!(fs::read(self.state()).unwrap(), unchanged_state);
    }

    fn status(&self) -> Output {
        let state = self.state();
        self.cli(&["status", "--json", "--state", state.to_str().unwrap()])
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ExternalFixture {
    dir: PathBuf,
    state: PathBuf,
    pack: PathBuf,
    receipt: PathBuf,
    saved_state: Value,
}

fn load_fixture(
    temp: &Temp,
    fixture_env: &str,
    producer: &str,
    algorithm: &str,
) -> ExternalFixture {
    let source = PathBuf::from(std::env::var_os(fixture_env).unwrap_or_else(|| {
        panic!("Set {fixture_env} to a genuine {producer} native fixture directory")
    }));
    let external = temp.0.join("external");
    fs::create_dir(&external).unwrap();
    for name in ["state.json", "pack.json", "receipt.json"] {
        fs::copy(source.join(name), external.join(name)).unwrap();
    }
    let state = external.join("state.json");
    let pack = external.join("pack.json");
    let receipt = external.join("receipt.json");
    let saved_state = read_json(&state);
    let saved_pack = read_json(&pack);
    let saved_receipt = read_json(&receipt);

    assert_eq!(saved_state["format"], "cqlmatic-mcp-state");
    assert_eq!(saved_state["schema_version"], 3);
    assert_eq!(saved_state["producer_version"], producer);
    assert_eq!(saved_state["discovery_algorithm"], algorithm);
    assert_eq!(saved_state["status"], "activated");
    assert_eq!(saved_state["session"]["transport"], "native");
    assert!(
        saved_state["request"]
            .get("depth")
            .is_none_or(|depth| depth == "full"),
        "Fixture must be a full native discovery run"
    );
    assert_eq!(saved_pack["producer_version"], producer);
    assert!(saved_receipt.get("native_proof").is_none());

    // Original scratch output paths bound inside the checkpoint must already be gone so
    // adoption cannot read live scratch files instead of frozen checkpoint bytes.
    let bound_pack = Path::new(saved_state["pack"].as_str().unwrap());
    let bound_receipt = Path::new(saved_state["receipt"].as_str().unwrap());
    assert!(
        !bound_pack.exists() && !bound_receipt.exists(),
        "Remove or move the original scratch outputs bound in state.json before running this test"
    );

    ExternalFixture {
        dir: external,
        state,
        pack,
        receipt,
        saved_state,
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn confirm_target(temp: &Temp, request: &Value) {
    temp.inventory(json!({
        "kind": "confirm-target",
        "environment": request["environment"],
        "scope": "selected-sources",
        "expected_sources": request["sources"],
        "context": "Synthetic native history check",
    }));
}

fn reject_resume(temp: &Temp, flag: &str, checkpoint: &Path, expected_code: &str) {
    let before = fs::read(checkpoint).unwrap();
    let output = temp.cli(&[
        "env",
        "discover",
        flag,
        "--state",
        checkpoint.to_str().unwrap(),
        "--resume",
    ]);
    assert_eq!(output.status.code(), Some(2), "{flag}: {output:?}");
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], expected_code, "{diagnostic}");
    assert_eq!(fs::read(checkpoint).unwrap(), before);
}

#[test]
#[ignore = "Set CQLMATIC_NATIVE_HISTORY_DIR to a directory with genuine 0.1.16 activated native outputs (state.json, pack.json, receipt.json)"]
fn genuine_version_0116_native_full_checkpoint_adoption() {
    checkpoint_adoption(FIXTURE_ENV, PREVIOUS_PRODUCER, PREVIOUS_ALGORITHM);
}

#[test]
#[ignore = "Set CQLMATIC_V0117_NATIVE_HISTORY_DIR to genuine 0.1.17 activated native outputs (state.json, pack.json, receipt.json)"]
fn genuine_version_0117_native_full_checkpoint_adoption() {
    checkpoint_adoption(RELEASE_0117_FIXTURE_ENV, "0.1.17", "bounded-discovery-v6");
}

fn checkpoint_adoption(fixture_env: &str, producer: &str, algorithm: &str) {
    let temp = Temp::new();
    let fixture = load_fixture(&temp, fixture_env, producer, algorithm);
    let request = &fixture.saved_state["request"];
    confirm_target(&temp, request);

    // 1. Plain pack import leaves measurements unknown and records no native proof.
    let plain = temp.inventory(json!({
        "kind": "import-pack",
        "mode": "update",
        "pack_file": fixture.pack,
    }));
    assert_eq!(plain["action"]["history"], "unknown");
    assert_eq!(plain["action"]["pack_updated"], true);
    assert!(
        plain["action"]["note"]
            .as_str()
            .is_some_and(|note| note.contains("--state") && note.contains("native_proof_file")),
        "{plain}"
    );
    assert_eq!(plain["status"]["sources"][0]["measurements"], "unknown");
    let before_adopt = read_json(&temp.state());
    assert!(
        before_adopt
            .get("native_runs")
            .is_none_or(|runs| runs == &json!([]))
    );
    assert_eq!(before_adopt["discovery_runs"], json!([]));

    // 2. Submitting the genuine previous-release native checkpoint credits the already-imported pack.
    let external_checkpoint_bytes = fs::read(&fixture.state).unwrap();
    let adopted = temp.inventory(json!({
        "kind": "import-pack",
        "mode": "update",
        "pack_file": fixture.pack,
        "native_proof_file": fixture.state,
    }));
    assert_eq!(adopted["action"]["history"], "verified-native");
    assert_eq!(adopted["action"]["pack_updated"], false);
    assert_eq!(adopted["action"]["native_proof_added"], true);
    assert_eq!(adopted["status"]["sources"][0]["measurements"], "done");
    let measurement = &adopted["status"]["sources"][0]["native_measurement"];
    assert_eq!(measurement["depth"], "full");
    assert_eq!(measurement["bounded_complete"], true);
    assert_eq!(measurement["listing_complete"], true);
    assert_eq!(measurement["end"], request["end"]);
    assert_eq!(fs::read(&fixture.state).unwrap(), external_checkpoint_bytes);

    let saved_bytes = fs::read(temp.state()).unwrap();
    let saved: Value = serde_json::from_slice(&saved_bytes).unwrap();
    assert_eq!(saved["discovery_runs"], json!([]));
    assert_eq!(saved["native_runs"].as_array().unwrap().len(), 1);
    let retained_proof = PathBuf::from(saved["native_runs"][0]["path"].as_str().unwrap());
    assert_eq!(
        fs::read(&retained_proof).unwrap(),
        external_checkpoint_bytes
    );
    let retained_json = read_json(&retained_proof);
    assert_eq!(retained_json["producer_version"], producer);
    assert_eq!(retained_json["discovery_algorithm"], algorithm);

    // 3. Re-importing the exact same checkpoint is idempotent.
    let repeated = temp.inventory(json!({
        "kind": "import-pack",
        "mode": "update",
        "pack_file": fixture.pack,
        "native_proof_file": fixture.state,
    }));
    assert_eq!(repeated["action"]["history"], "verified-native");
    assert_eq!(repeated["action"]["native_proof_added"], false);
    assert_eq!(fs::read(temp.state()).unwrap(), saved_bytes);

    // 4. External and retained checkpoints cannot be resumed externally or through inventory.
    // Because original scratch outputs are absent, live-checkpoint resume fails closed while
    // offline adoption above succeeded from frozen checkpoint bytes.
    reject_resume(&temp, "--execute", &fixture.state, "MCP_STATE_TAMPERED");
    reject_resume(&temp, "--mcp", &fixture.state, "MCP_STATE_TAMPERED");
    reject_resume(&temp, "--execute", &retained_proof, "MCP_STATE_TAMPERED");
    temp.reject_inventory(
        json!({"kind": "resume-discovery"}),
        "INVENTORY_INPUT",
        &saved_bytes,
    );

    // 5. Deleting every external artifact leaves inventory self-contained and reconcilable.
    fs::remove_dir_all(&fixture.dir).unwrap();
    assert!(!fixture.state.exists() && !fixture.pack.exists() && !fixture.receipt.exists());

    let status_out = temp.status();
    assert!(status_out.status.success(), "{status_out:?}");
    let status: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status["sources"][0]["measurements"], "done");
    assert_eq!(
        status["sources"][0]["native_measurement"]["bounded_complete"],
        true
    );

    let inv_out = temp.cli(&[
        "env",
        "inventory",
        "--json",
        "--state",
        temp.state().to_str().unwrap(),
    ]);
    assert!(inv_out.status.success(), "{inv_out:?}");
    let inv_status: Value = serde_json::from_slice(&inv_out.stdout).unwrap();
    assert_eq!(inv_status["sources"][0]["measurements"], "done");

    let reconciled = temp.inventory(json!({
        "kind": "reconcile",
        "reviewed_at": discovery::timestamp(),
    }));
    assert_eq!(reconciled["status"]["sources"][0]["measurements"], "done");

    // 6. Damaging the inventory's own retained snapshot fails closed without mutating state.
    let reconciled_bytes = fs::read(temp.state()).unwrap();
    fs::write(&retained_proof, b"{}").unwrap();
    let failed = temp.status();
    assert_eq!(failed.status.code(), Some(2), "{failed:?}");
    assert_eq!(fs::read(temp.state()).unwrap(), reconciled_bytes);
}

#[test]
#[ignore = "Set CQLMATIC_NATIVE_HISTORY_DIR to a directory with genuine 0.1.16 activated native outputs (state.json, pack.json, receipt.json)"]
fn genuine_version_0116_native_proof_negative_controls() {
    negative_controls(FIXTURE_ENV, PREVIOUS_PRODUCER, PREVIOUS_ALGORITHM);
}

#[test]
#[ignore = "Set CQLMATIC_V0117_NATIVE_HISTORY_DIR to genuine 0.1.17 activated native outputs (state.json, pack.json, receipt.json)"]
fn genuine_version_0117_native_proof_negative_controls() {
    negative_controls(RELEASE_0117_FIXTURE_ENV, "0.1.17", "bounded-discovery-v6");
}

fn negative_controls(fixture_env: &str, producer: &str, algorithm: &str) {
    assert_ne!(producer, env!("CARGO_PKG_VERSION"));
    let temp = Temp::new();
    let fixture = load_fixture(&temp, fixture_env, producer, algorithm);
    let request = &fixture.saved_state["request"];
    confirm_target(&temp, request);

    let plain = temp.inventory(json!({
        "kind": "import-pack",
        "mode": "update",
        "pack_file": fixture.pack,
    }));
    assert_eq!(plain["status"]["sources"][0]["measurements"], "unknown");
    let baseline = fs::read(temp.state()).unwrap();

    // 1. Standalone checkpoint receipt lacks bound execution proof.
    temp.reject_inventory(
        json!({
            "kind": "import-pack",
            "mode": "update",
            "pack_file": fixture.pack,
            "native_proof_file": fixture.receipt,
        }),
        "DISCOVERY_EVIDENCE",
        &baseline,
    );

    // 2. Append mode refuses native proof adoption.
    temp.reject_inventory(
        json!({
            "kind": "import-pack",
            "mode": "append",
            "pack_file": fixture.pack,
            "native_proof_file": fixture.state,
        }),
        "INVENTORY_INPUT",
        &baseline,
    );

    // 3. Substituting a different valid pack for the same environment fails validation.
    let environment: EnvironmentId =
        serde_json::from_value(request["environment"].clone()).unwrap();
    let substitute_pack = Pack::new(
        environment,
        "2026-01-01T01:05:00Z".into(),
        Default::default(),
    )
    .unwrap();
    let substitute_path = temp.0.join("substitute-pack.json");
    fs::write(
        &substitute_path,
        serde_json::to_vec(&substitute_pack).unwrap(),
    )
    .unwrap();
    temp.reject_inventory(
        json!({
            "kind": "import-pack",
            "mode": "update",
            "pack_file": substitute_path,
            "native_proof_file": fixture.state,
        }),
        "MCP_STATE_TAMPERED",
        &baseline,
    );

    // 4. Non-activated paused previous-release checkpoint is rejected for adoption and cannot be resumed
    // by the current producer.
    let mut paused = fixture.saved_state.clone();
    paused["status"] = json!("paused");
    paused["pack_sha256"] = Value::Null;
    paused["activation"] = Value::Null;
    let paused_path = temp.0.join("paused-checkpoint.json");
    fs::write(&paused_path, serde_json::to_vec(&paused).unwrap()).unwrap();
    temp.reject_inventory(
        json!({
            "kind": "import-pack",
            "mode": "update",
            "pack_file": fixture.pack,
            "native_proof_file": paused_path,
        }),
        "DISCOVERY_EVIDENCE",
        &baseline,
    );
    reject_resume(&temp, "--execute", &paused_path, "MCP_STATE_PRODUCER");
    reject_resume(&temp, "--mcp", &paused_path, "MCP_STATE_PRODUCER");

    // 5. Relabelling or tampering with checkpoint bindings or capture cleanup fails closed.
    type Mutation = fn(&mut Value);
    let tampered_cases: [(&str, Mutation); 6] = [
        ("relabel-algorithm", |state| {
            state["discovery_algorithm"] = if state["discovery_algorithm"] == "bounded-discovery-v6"
            {
                json!("bounded-discovery-v5")
            } else {
                json!("bounded-discovery-v6")
            };
        }),
        ("relabel-producer", |state| {
            state["producer_version"] = if state["producer_version"] == "0.1.17" {
                json!("999.0.0")
            } else {
                json!(env!("CARGO_PKG_VERSION"))
            };
        }),
        ("tamper-pack-sha256", |state| {
            state["pack_sha256"] = json!("0".repeat(64));
        }),
        ("tamper-request-sha256", |state| {
            state["request_sha256"] = json!("0".repeat(64));
        }),
        ("tamper-status", |state| {
            state["status"] = json!("paused");
        }),
        ("tamper-cleanup", |state| {
            let first = state["session"]["captures"]
                .as_object_mut()
                .unwrap()
                .values_mut()
                .next()
                .unwrap();
            first["receipt"]["cleanup"] = json!("unconfirmed");
        }),
    ];

    for (label, mutate) in tampered_cases {
        let mut altered = fixture.saved_state.clone();
        mutate(&mut altered);
        let altered_path = temp.0.join(format!("tampered-{label}.json"));
        fs::write(&altered_path, serde_json::to_vec(&altered).unwrap()).unwrap();
        temp.reject_inventory(
            json!({
                "kind": "import-pack",
                "mode": "update",
                "pack_file": fixture.pack,
                "native_proof_file": altered_path,
            }),
            "MCP_STATE_TAMPERED",
            &baseline,
        );
    }

    // 6. The genuine unmodified checkpoint still succeeds immediately after rejections.
    let adopted = temp.inventory(json!({
        "kind": "import-pack",
        "mode": "update",
        "pack_file": fixture.pack,
        "native_proof_file": fixture.state,
    }));
    assert_eq!(adopted["action"]["history"], "verified-native");
    assert_eq!(adopted["action"]["native_proof_added"], true);
    assert_eq!(adopted["status"]["sources"][0]["measurements"], "done");
}

#[test]
#[ignore = "Set CQLMATIC_V0120_DISCOVERY_FIXTURE_DIR and CQLMATIC_V0120_BINARY to the 0.1.20 synthetic proof and executable"]
fn version_0120_discovery_inventory_with_a_measured_tab_opens_after_upgrade() {
    let source = PathBuf::from(std::env::var_os("CQLMATIC_V0120_DISCOVERY_FIXTURE_DIR").unwrap());
    let old = PathBuf::from(std::env::var_os("CQLMATIC_V0120_BINARY").unwrap());
    let receipt = source.join("oneshot-receipt.json");
    let report = read_json(&receipt);
    assert_eq!(report["native_proof"]["producer_version"], "0.1.20");
    assert!(
        report["captures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|capture| {
                capture["probe"]["kind"] == "kind-fieldset"
                    && capture["probe"]["query"]
                        .as_str()
                        .unwrap()
                        .contains(r"build\tfailed")
            })
    );

    let temp = Temp::new();
    let request = &report["native_proof"]["request"];
    let confirmed = temp.inventory_binary(
        &old,
        json!({
            "kind": "confirm-target",
            "environment": request["environment"],
            "scope": "selected-sources",
            "expected_sources": request["sources"],
            "context": "Synthetic measurement with a tab in the record kind"
        }),
    );
    assert!(confirmed.status.success(), "{confirmed:?}");
    let imported = temp.inventory_binary(
        &old,
        json!({
            "kind": "import-pack",
            "mode": "update",
            "pack_file": source.join("oneshot-pack.json"),
            "native_proof_file": receipt
        }),
    );
    assert!(imported.status.success(), "{imported:?}");
    let reply: Value = serde_json::from_slice(&imported.stdout).unwrap();
    assert_eq!(reply["action"]["history"], "verified-native");
    let state = temp.state();
    let before = fs::read(&state).unwrap();
    let old_status = temp.cli_binary(
        &old,
        &["status", "--json", "--state", state.to_str().unwrap()],
    );
    assert!(old_status.status.success(), "{old_status:?}");
    let status = temp.status();
    assert!(status.status.success(), "{status:?}");
    assert_eq!(fs::read(&state).unwrap(), before);
}

#[test]
#[ignore = "Set CQLMATIC_V0117_NATIVE_HISTORY_DIR and CQLMATIC_V0117_BINARY to genuine 0.1.17 fixtures and executable"]
fn genuine_version_0117_retained_one_shot_inventory_survives_upgrade() {
    retained_one_shot_inventory(RELEASE_0117_FIXTURE_ENV, "CQLMATIC_V0117_BINARY", "0.1.17");
}

#[test]
#[ignore = "Set CQLMATIC_V0118_NATIVE_HISTORY_DIR and CQLMATIC_V0118_BINARY to genuine 0.1.18 fixtures and executable"]
fn genuine_version_0118_retained_one_shot_inventory_survives_upgrade() {
    retained_one_shot_inventory(RELEASE_0118_FIXTURE_ENV, "CQLMATIC_V0118_BINARY", "0.1.18");
}

fn retained_one_shot_inventory(fixture_env: &str, binary_env: &str, version: &str) {
    let source = PathBuf::from(std::env::var_os(fixture_env).unwrap());
    let binary = PathBuf::from(std::env::var_os(binary_env).unwrap());
    assert_eq!(
        String::from_utf8(
            cli_support::isolated_binary(&binary)
                .arg("--version")
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim(),
        format!("cqlmatic {version}")
    );
    for scout in [false, true] {
        let temp = Temp::new();
        let receipt = source.join(if scout {
            "scout-receipt.json"
        } else {
            "oneshot-receipt.json"
        });
        let report = read_json(&receipt);
        assert_eq!(report["native_proof"]["producer_version"], version);
        let request = &report["native_proof"]["request"];
        let confirmed = temp.inventory_binary(
            &binary,
            json!({
                "kind":"confirm-target", "environment":request["environment"],
                "scope":if scout { "full-environment" } else { "selected-sources" },
                "expected_sources":request["sources"].as_array().cloned().unwrap_or_default(),
                "context":"Synthetic release compatibility check"
            }),
        );
        assert!(confirmed.status.success(), "{confirmed:?}");
        let action = if scout {
            json!({"kind":"import-native-scout", "proof_file":receipt})
        } else {
            json!({"kind":"import-pack", "mode":"update", "pack_file":source.join("oneshot-pack.json"), "native_proof_file":receipt})
        };
        let imported = temp.inventory_binary(&binary, action.clone());
        assert!(imported.status.success(), "{imported:?}");
        let before = fs::read(temp.state()).unwrap();
        let current = temp.status();
        assert!(current.status.success(), "scout={scout}: {current:?}");
        assert_eq!(fs::read(temp.state()).unwrap(), before);
        let rejected = temp.inventory_raw(action);
        assert_eq!(rejected.status.code(), Some(2), "{rejected:?}");
        assert_eq!(fs::read(temp.state()).unwrap(), before);
        let saved: Value = serde_json::from_slice(&before).unwrap();
        let snapshot = if scout {
            &saved["scouting"][0]["native_proof"]["path"]
        } else {
            &saved["native_runs"][0]["path"]
        };
        let snapshot = PathBuf::from(snapshot.as_str().unwrap());
        let proof_bytes = fs::read(&snapshot).unwrap();
        temp.inventory(json!({
            "kind":"reconcile", "reviewed_at":discovery::timestamp()
        }));
        let reconciled = fs::read(temp.state()).unwrap();
        assert!(temp.status().status.success());
        let old_status = temp.cli_binary(
            &binary,
            &[
                "status",
                "--json",
                "--state",
                temp.state().to_str().unwrap(),
            ],
        );
        assert!(
            old_status.status.success(),
            "{version} scout={scout}: {old_status:?}"
        );
        assert_eq!(fs::read(temp.state()).unwrap(), reconciled);
        assert_eq!(fs::read(&snapshot).unwrap(), proof_bytes);
        fs::write(snapshot, b"{}").unwrap();
        assert_eq!(temp.status().status.code(), Some(2));
        assert_eq!(fs::read(temp.state()).unwrap(), reconciled);
    }
}

#[test]
#[ignore = "Set CQLMATIC_V020_NATIVE_HISTORY_DIR to genuine 0.2.0 activated native outputs"]
fn genuine_version_020_native_full_checkpoint_adoption() {
    checkpoint_adoption(RELEASE_020_FIXTURE_ENV, "0.2.0", "bounded-discovery-v8");
}

#[test]
#[ignore = "Set CQLMATIC_V020_NATIVE_HISTORY_DIR to genuine 0.2.0 activated native outputs"]
fn genuine_version_020_native_proof_negative_controls() {
    negative_controls(RELEASE_020_FIXTURE_ENV, "0.2.0", "bounded-discovery-v8");
}

#[test]
#[ignore = "Set CQLMATIC_V020_NATIVE_HISTORY_DIR and CQLMATIC_V020_BINARY to genuine 0.2.0 fixtures and executable"]
fn genuine_version_020_retained_one_shot_inventory_survives_upgrade() {
    retained_one_shot_inventory(RELEASE_020_FIXTURE_ENV, "CQLMATIC_V020_BINARY", "0.2.0");
}

#[test]
#[ignore = "Set CQLMATIC_V0120_NATIVE_HISTORY_DIR to genuine 0.1.20 activated native outputs"]
fn genuine_version_0120_native_full_checkpoint_adoption() {
    checkpoint_adoption(RELEASE_0120_FIXTURE_ENV, "0.1.20", "bounded-discovery-v6");
}

#[test]
#[ignore = "Set CQLMATIC_V0120_NATIVE_HISTORY_DIR to genuine 0.1.20 activated native outputs"]
fn genuine_version_0120_native_proof_negative_controls() {
    negative_controls(RELEASE_0120_FIXTURE_ENV, "0.1.20", "bounded-discovery-v6");
}

#[test]
#[ignore = "Set CQLMATIC_V0120_NATIVE_HISTORY_DIR and CQLMATIC_V0120_BINARY to genuine 0.1.20 fixtures and executable"]
fn genuine_version_0120_retained_one_shot_inventory_survives_upgrade() {
    retained_one_shot_inventory(RELEASE_0120_FIXTURE_ENV, "CQLMATIC_V0120_BINARY", "0.1.20");
}

#[test]
#[ignore = "Set CQLMATIC_V0119_NATIVE_HISTORY_DIR to genuine 0.1.19 activated native outputs"]
fn genuine_version_0119_native_full_checkpoint_adoption() {
    checkpoint_adoption(RELEASE_0119_FIXTURE_ENV, "0.1.19", "bounded-discovery-v6");
}

#[test]
#[ignore = "Set CQLMATIC_V0119_NATIVE_HISTORY_DIR to genuine 0.1.19 activated native outputs"]
fn genuine_version_0119_native_proof_negative_controls() {
    negative_controls(RELEASE_0119_FIXTURE_ENV, "0.1.19", "bounded-discovery-v6");
}

#[test]
#[ignore = "Set CQLMATIC_V0119_NATIVE_HISTORY_DIR and CQLMATIC_V0119_BINARY to genuine 0.1.19 fixtures and executable"]
fn genuine_version_0119_retained_one_shot_inventory_survives_upgrade() {
    retained_one_shot_inventory(RELEASE_0119_FIXTURE_ENV, "CQLMATIC_V0119_BINARY", "0.1.19");
}

#[test]
#[ignore = "Set CQLMATIC_V0118_NATIVE_HISTORY_DIR to genuine 0.1.18 activated native outputs"]
fn genuine_version_0118_native_full_checkpoint_adoption() {
    checkpoint_adoption(RELEASE_0118_FIXTURE_ENV, "0.1.18", "bounded-discovery-v6");
}

#[test]
#[ignore = "Set CQLMATIC_V0118_NATIVE_HISTORY_DIR to genuine 0.1.18 activated native outputs"]
fn genuine_version_0118_native_proof_negative_controls() {
    negative_controls(RELEASE_0118_FIXTURE_ENV, "0.1.18", "bounded-discovery-v6");
}
