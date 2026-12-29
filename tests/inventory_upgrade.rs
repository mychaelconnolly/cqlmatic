#![cfg(unix)]

#[path = "support/cli.rs"]
mod cli_support;

use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

#[path = "support/inventory_release.rs"]
mod released;

const PREVIOUS_PRODUCER: &str = "0.1.20";

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-upgrade-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn version_parts(version: &str) -> Option<[u64; 3]> {
    version
        .split('.')
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()
        .ok()?
        .try_into()
        .ok()
}

fn reader_version_for(package: &str, previous: &str) -> Option<String> {
    let current = version_parts(package)?;
    let mut prior = version_parts(previous)?;
    match current.cmp(&prior) {
        std::cmp::Ordering::Less => None,
        std::cmp::Ordering::Greater => Some(package.into()),
        std::cmp::Ordering::Equal => {
            prior[2] = prior[2].checked_add(1)?;
            Some(format!("{}.{}.{}", prior[0], prior[1], prior[2]))
        }
    }
}

fn source_fingerprint(source: &Path) -> String {
    fn collect(path: &Path, files: &mut Vec<PathBuf>) {
        let metadata = fs::symlink_metadata(path).unwrap();
        if metadata.is_dir() {
            for child in fs::read_dir(path).unwrap() {
                collect(&child.unwrap().path(), files);
            }
        } else {
            assert!(metadata.is_file(), "Build inputs must be ordinary files");
            files.push(path.into());
        }
    }
    let mut files = Vec::new();
    for input in [
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "dev",
        "src",
        "data",
        "schemas",
        "docs",
        ".cargo",
        "rust-toolchain.toml",
    ] {
        let path = source.join(input);
        if path.exists() {
            collect(&path, &mut files);
        }
    }
    files.sort();
    let mut bytes = Vec::new();
    for file in files {
        let content = fs::read(&file).unwrap();
        bytes.extend_from_slice(
            file.strip_prefix(source)
                .unwrap()
                .as_os_str()
                .as_encoded_bytes(),
        );
        bytes.push(0);
        bytes.extend_from_slice(&(content.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&content);
    }
    cqlmatic::sha256_hex(&bytes)
}

fn build_directory(source: &Path, version: &str, _label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut identity = fs::canonicalize(source.join("Cargo.toml"))
        .unwrap()
        .as_os_str()
        .as_encoded_bytes()
        .to_vec();
    identity.push(0);
    identity.extend_from_slice(version.as_bytes());
    root.join("target/producer-compatibility/artifacts")
        .join(cqlmatic::sha256_hex(&identity))
}

#[test]
fn build_cache_tracks_source_identity() {
    let first = Temp::new();
    let second = Temp::new();
    for directory in [&first.0, &second.0] {
        fs::write(
            directory.join("Cargo.toml"),
            "[package]\nname='synthetic'\nversion='0.1.6'\n",
        )
        .unwrap();
    }
    let initial = build_directory(&first.0, "0.1.6", "writer");
    assert_ne!(
        initial,
        build_directory(&second.0, "0.1.6", "writer"),
        "Different source trees must never share a cached executable"
    );
    assert_ne!(initial, build_directory(&first.0, "0.1.7", "writer"));
    let fingerprint = source_fingerprint(&first.0);
    fs::write(
        first.0.join("Cargo.toml"),
        "[package]\nname='changed'\nversion='0.1.6'\n",
    )
    .unwrap();
    assert_ne!(fingerprint, source_fingerprint(&first.0));
}

#[test]
fn reader_selection_survives_the_package_version_bump() {
    assert_eq!(
        reader_version_for("0.1.6", "0.1.6").as_deref(),
        Some("0.1.7")
    );
    assert_eq!(
        reader_version_for("0.1.7", "0.1.6").as_deref(),
        Some("0.1.7")
    );
    assert_eq!(
        reader_version_for("0.1.8", "0.1.6").as_deref(),
        Some("0.1.8")
    );
    assert_eq!(reader_version_for("0.1.5", "0.1.6"), None);
}

fn manifest_version(source: &Path) -> String {
    let manifest = fs::read_to_string(source.join("Cargo.toml")).unwrap();
    let package = manifest
        .split_once("[package]")
        .expect("Writer needs an explicit package")
        .1;
    package
        .lines()
        .take_while(|line| !line.trim().starts_with('['))
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "version").then(|| value.trim().trim_matches(['\"', '\'']).to_string())
        })
        .expect("Writer needs an explicit package version")
}

fn verify_binary(binary: &Path, version: &str) {
    let output = cli_support::isolated_binary(binary)
        .arg("--version")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} --version failed: {output:?}",
        binary.display()
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("cqlmatic {version}")
    );
}

fn verify_current_profile(binary: &Path) {
    let output = cli_support::isolated_binary(binary)
        .args(["catalog", "--profile"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let profile: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(profile["profile_id"], cqlmatic::contracts::PROFILE);
    assert_eq!(
        profile["knowledge_revision"],
        cqlmatic::environment::KNOWLEDGE_REVISION
    );
}

fn snapshot_binary(
    binary: &Path,
    source: &Path,
    directory: &Path,
    version: &str,
    fingerprint: &str,
    label: &str,
    input_sha256: Option<&str>,
) -> PathBuf {
    fs::create_dir_all(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    let published = directory.join("cqlmatic");
    let stage = directory.join(format!("{}-{label}.stage", std::process::id()));
    let existing = published.is_file();
    let candidate = if existing {
        &published
    } else {
        if stage.exists() {
            fs::remove_file(&stage).unwrap();
        }
        fs::copy(binary, &stage).unwrap();
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).unwrap();
        &stage
    };
    if let Some(expected) = input_sha256 {
        assert_eq!(
            cqlmatic::sha256_hex(&fs::read(candidate).unwrap()),
            expected,
            "Cargo executable changed during snapshot"
        );
        assert_eq!(
            cqlmatic::sha256_hex(&fs::read(binary).unwrap()),
            expected,
            "Cargo executable changed during snapshot"
        );
    }
    cli_support::wait_until_runnable(candidate);
    verify_binary(candidate, version);
    if fs::canonicalize(source).unwrap() == fs::canonicalize(env!("CARGO_MANIFEST_DIR")).unwrap() {
        verify_current_profile(candidate);
    }
    if source_fingerprint(source) != fingerprint {
        if !existing {
            fs::remove_file(&stage).unwrap();
        }
        panic!("Source changed during compilation or snapshot; discard this run");
    }
    if !existing {
        fs::rename(&stage, &published).unwrap();
    }
    published
}

fn cargo_command(source: &Path, target: &Path) -> Command {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut command = Command::new(root.join("dev"));
    command
        .current_dir(source)
        .env("CARGO_TARGET_DIR", target)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER");
    command
}

fn compilation_lock() -> (PathBuf, fs::File) {
    let shared =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("target/producer-compatibility/compilation");
    fs::create_dir_all(&shared).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(shared.join("build.lock"))
        .unwrap();
    lock.lock().unwrap();
    (shared, lock)
}

fn build(source: &Path, version: &str, label: &str) -> PathBuf {
    let source = fs::canonicalize(source).unwrap();
    let (shared, _lock) = compilation_lock();
    let fingerprint = source_fingerprint(&source);
    let directory = build_directory(&source, version, label).join(&fingerprint);
    let artifact = directory.join("cqlmatic");
    if !artifact.is_file() {
        fs::create_dir_all(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        // Evict this package, retaining dependency compilation across source switches.
        let output = cargo_command(&source, &shared)
            .args([
                "clean",
                "--offline",
                "--locked",
                "-p",
                "cqlmatic",
                "--manifest-path",
            ])
            .arg(source.join("Cargo.toml"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut command = cargo_command(&source, &shared);
        command
            .args([
                "build",
                "--offline",
                "--locked",
                "--bin",
                "cqlmatic",
                "--manifest-path",
            ])
            .arg(source.join("Cargo.toml"));
        if manifest_version(&source) != version {
            let [major, minor, patch] =
                version_parts(version).expect("Simulation needs a stable numeric version");
            let compiler = directory.join("compiler");
            fs::write(&compiler, format!("#!/bin/sh\nif [ \"${{CARGO_PKG_NAME:-}}\" = cqlmatic ]; then\nexport CARGO_PKG_VERSION={version} CARGO_PKG_VERSION_MAJOR={major} CARGO_PKG_VERSION_MINOR={minor} CARGO_PKG_VERSION_PATCH={patch} CARGO_PKG_VERSION_PRE=\nfi\nexec \"$@\"\n")).unwrap();
            fs::set_permissions(&compiler, fs::Permissions::from_mode(0o700)).unwrap();
            cli_support::wait_until_runnable(&compiler);
            command.env("RUSTC_WRAPPER", compiler);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return snapshot_binary(
            &shared.join("debug/cqlmatic"),
            &source,
            &directory,
            version,
            &fingerprint,
            label,
            None,
        );
    }
    snapshot_binary(
        &artifact,
        &source,
        &directory,
        version,
        &fingerprint,
        label,
        None,
    )
}

fn current_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let (_shared, _lock) = compilation_lock();
        let before = source_fingerprint(root);
        let binary = Path::new(env!("CARGO_BIN_EXE_cqlmatic"));
        let binary_sha256 = cqlmatic::sha256_hex(&fs::read(binary).unwrap());
        let directory = build_directory(root, env!("CARGO_PKG_VERSION"), "current")
            .join(format!("{before}-{binary_sha256}"));
        snapshot_binary(
            binary,
            root,
            &directory,
            env!("CARGO_PKG_VERSION"),
            &before,
            "current",
            Some(&binary_sha256),
        )
    })
}

// The default uses this checkout only; preserved-release testing is an explicit ignored case.
fn old() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    assert!(
        std::env::var_os("CQLMATIC_PREVIOUS_WRITER_MANIFEST").is_none(),
        "Run genuine_previous_release with --ignored instead of the relabelled cases"
    );
    BINARY.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        if env!("CARGO_PKG_VERSION") == PREVIOUS_PRODUCER {
            current_binary().into()
        } else {
            build(root, PREVIOUS_PRODUCER, "writer")
        }
    })
}
fn upgraded() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let version = reader_version_for(env!("CARGO_PKG_VERSION"), PREVIOUS_PRODUCER)
            .expect("Update previous-producer fixtures before testing an older package");
        if version == env!("CARGO_PKG_VERSION") {
            current_binary().into()
        } else {
            build(Path::new(env!("CARGO_MANIFEST_DIR")), &version, "reader")
        }
    })
}

fn released_writer() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let manifest = fs::canonicalize(
            std::env::var_os("CQLMATIC_PREVIOUS_WRITER_MANIFEST").expect(
                "Set CQLMATIC_PREVIOUS_WRITER_MANIFEST to the preserved release Cargo.toml",
            ),
        )
        .unwrap();
        let source = manifest.parent().unwrap();
        assert_eq!(
            manifest_version(source),
            PREVIOUS_PRODUCER,
            "Preserved writer must be the maintained previous release"
        );
        build(source, PREVIOUS_PRODUCER, "release")
    })
}
fn environment() -> Value {
    json!({"cloud":"us1","tenant":"00000000000000000000000000000000","view":"search-all"})
}
fn state(dir: &Path) -> PathBuf {
    dir.join("workflow/state.json")
}
fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn write(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}
fn command(binary: &Path, dir: &Path, action: Value) -> Output {
    command_with_flag(binary, dir, action, None)
}
fn command_with_flag(binary: &Path, dir: &Path, action: Value, flag: Option<&str>) -> Output {
    let request = dir.join("request.json");
    write(&request, &json!({"schema_version":1,"action":action}));
    let mut command = cli_support::binary_in(binary, dir);
    command
        .args(["env", "inventory", "--json", "--state"])
        .arg(state(dir))
        .arg("--request")
        .arg(request);
    if let Some(flag) = flag {
        command.arg(flag);
    }
    as_writer_ran(
        binary,
        || retained_checkpoints(dir),
        || command.output().unwrap(),
    )
}

/// The relabelled writer runs this checkout, which writes the current discovery plan, but the
/// release it stands for wrote bounded-discovery-v6. Its checkpoints are kept on disk as that
/// release wrote them and carry the current plan only while the relabelled writer runs.
fn as_writer_ran<T>(
    binary: &Path,
    checkpoints: impl Fn() -> Vec<PathBuf>,
    run: impl FnOnce() -> T,
) -> T {
    let relabelled = env!("CARGO_PKG_VERSION") != PREVIOUS_PRODUCER
        && binary.starts_with(build_directory(
            Path::new(env!("CARGO_MANIFEST_DIR")),
            PREVIOUS_PRODUCER,
            "writer",
        ));
    if relabelled {
        relabel_plan(
            &checkpoints(),
            "bounded-discovery-v6",
            "bounded-discovery-v8",
        );
    }
    let result = run();
    if relabelled {
        relabel_plan(
            &checkpoints(),
            "bounded-discovery-v8",
            "bounded-discovery-v6",
        );
    }
    result
}
fn relabel_plan(checkpoints: &[PathBuf], from: &str, to: &str) {
    for path in checkpoints {
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        let mut checkpoint: Value = serde_json::from_slice(&bytes).unwrap();
        if checkpoint["producer_version"] != PREVIOUS_PRODUCER
            || checkpoint["discovery_algorithm"] != from
        {
            continue;
        }
        checkpoint["discovery_algorithm"] = json!(to);
        if checkpoint.get("session").is_some() {
            save_checkpoint(path, &mut checkpoint);
        } else {
            write(path, &checkpoint);
        }
    }
}
fn retained_checkpoints(dir: &Path) -> Vec<PathBuf> {
    let Ok(bytes) = fs::read(state(dir)) else {
        return vec![];
    };
    let inventory: Value = serde_json::from_slice(&bytes).unwrap();
    inventory["discovery_runs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|run| run["state_path"].as_str().map(PathBuf::from))
        .collect()
}
fn call(binary: &Path, dir: &Path, action: Value) -> Value {
    let output = command(binary, dir, action);
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}
fn setup(dir: &Path) {
    setup_with(old(), dir);
}
fn setup_with(binary: &Path, dir: &Path) {
    call(
        binary,
        dir,
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}),
    );
    call(
        binary,
        dir,
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources","context":"Synthetic discovery target","expected_sources":[{"type":"synthetic"}]}),
    );
}
fn prepare(binary: &Path, dir: &Path, queries: u32) -> Value {
    call(
        binary,
        dir,
        json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","max_queries":queries,"max_seconds":120}),
    )
}
fn checkpoint(dir: &Path, index: usize) -> PathBuf {
    PathBuf::from(
        read(&state(dir))["discovery_runs"][index]["state_path"]
            .as_str()
            .unwrap(),
    )
}
fn answer(binary: &Path, dir: &Path, prepared: &Value, response: Value) -> Value {
    let index = prepared["action"]["run_index"].clone();
    let probe = prepared["action"]["relay"]["probes"][0]["probe_id"].clone();
    call(
        binary,
        dir,
        json!({"kind":"dispatch-discovery","run_index":index,"probe_id":probe}),
    );
    let file = dir.join("answer.json");
    write(&file, &response);
    call(
        binary,
        dir,
        json!({"kind":"discovery-step","run_index":index,"answers":[{"probe_id":probe,"result_file":file}]}),
    )
}
fn complete(binary: &Path, dir: &Path, prepared: &Value) {
    let result = answer(binary, dir, prepared, json!({"result":[{"events":10}]}));
    assert_eq!(result["action"]["relay"]["status"], "complete");
}
fn scout() -> Value {
    json!({"kind":"prepare-scout","environment":environment(),"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","max_seconds":60})
}
fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut paths = vec![state(dir)];
    for run in read(&state(dir))["discovery_runs"].as_array().unwrap() {
        paths.push(PathBuf::from(run["state_path"].as_str().unwrap()));
    }
    paths
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}
fn unchanged(before: &[(PathBuf, Vec<u8>)]) {
    for (path, bytes) in before {
        assert!(
            fs::read(path).unwrap() == *bytes,
            "Changed protected bytes: {}",
            path.display()
        );
    }
}
fn reject(binary: &Path, dir: &Path, action: Value, code: &str) {
    let before = snapshot(dir);
    let output = command(binary, dir, action.clone());
    unchanged(&before);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], code, "{action}: {diagnostic}");
}
fn remove_owner(path: &Path) {
    let mut checkpoint = read(path);
    checkpoint["session"]
        .as_object_mut()
        .unwrap()
        .remove("inventory_owner");
    save_checkpoint(path, &mut checkpoint);
}

fn save_checkpoint(path: &Path, checkpoint: &mut Value) {
    let mut binding = serde_json::to_vec(&(
        &checkpoint["request_sha256"],
        &checkpoint["created_at"],
        &checkpoint["pack"],
        &checkpoint["receipt"],
        &checkpoint["session"]["transport"],
        &checkpoint["session"]["predecessor_sha256"],
    ))
    .unwrap();
    if checkpoint["session"]["sparse_fieldset_fallback"] == true {
        binding.extend_from_slice(b"\0sparse-fieldset-fallback-v1");
    }
    if let Some(owner) = checkpoint["session"].get("inventory_owner") {
        binding.extend_from_slice(b"\0inventory-owner-v1\0");
        binding.extend_from_slice(&serde_json::to_vec(owner).unwrap());
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v8" {
        binding.extend_from_slice(b"\0bounded-discovery-v8");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v6" {
        binding.extend_from_slice(b"\0bounded-discovery-v6");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v5" {
        binding.extend_from_slice(b"\0bounded-discovery-v5");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v4" {
        binding.extend_from_slice(b"\0bounded-discovery-v4");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v3" {
        binding.extend_from_slice(b"\0bounded-discovery-v3");
    }
    checkpoint["session"]["binding_sha256"] = json!(cqlmatic::sha256_hex(&binding));
    write(path, checkpoint);
}

#[test]
fn bound_paused_previous_producer_allows_unrelated_scout() {
    let dir = Temp::new();
    setup(&dir.0);
    prepare(old(), &dir.0, 4);
    call(old(), &dir.0, json!({"kind":"pause-discovery"}));
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    call(old(), &dir.0, scout());
    call(upgraded(), &dir.0, scout());
    assert_eq!(fs::read(&path).unwrap(), retained);
}

#[test]
#[ignore = "Set CQLMATIC_V019_BINARY to the unmodified release executable and run with CQLmatic 0.1.10 or later"]
fn genuine_version_019_timed_out_attempt_allows_unrelated_scout() {
    let writer = PathBuf::from(
        std::env::var_os("CQLMATIC_V019_BINARY")
            .expect("Set CQLMATIC_V019_BINARY to the unmodified CQLmatic 0.1.9 executable"),
    );
    verify_binary(&writer, "0.1.9");
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let prepared = prepare(&writer, &dir.0, 4);
    let response = serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
    let paused = answer(&writer, &dir.0, &prepared, response);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], "0.1.9");
    assert_eq!(saved["session"]["attempts"][0]["outcome"], "timed-out");

    call(reader, &dir.0, scout());
    assert_eq!(fs::read(path).unwrap(), retained);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

#[test]
#[ignore = "Set CQLMATIC_V0110_BINARY to the unmodified release executable and run with CQLmatic 0.1.11 or later"]
fn genuine_version_0110_timed_out_attempt_allows_unrelated_scout() {
    let writer = PathBuf::from(
        std::env::var_os("CQLMATIC_V0110_BINARY")
            .expect("Set CQLMATIC_V0110_BINARY to the unmodified CQLmatic 0.1.10 executable"),
    );
    verify_binary(&writer, "0.1.10");
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let prepared = prepare(&writer, &dir.0, 4);
    let response = serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
    let paused = answer(&writer, &dir.0, &prepared, response);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], "0.1.10");
    assert_eq!(saved["session"]["attempts"][0]["outcome"], "timed-out");

    call(reader, &dir.0, scout());
    assert_eq!(fs::read(path).unwrap(), retained);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

#[test]
#[ignore = "Set CQLMATIC_V0111_BINARY to the unmodified release executable and run with CQLmatic 0.1.12 or later"]
fn genuine_version_0111_timed_out_attempt_allows_unrelated_scout() {
    let writer = PathBuf::from(
        std::env::var_os("CQLMATIC_V0111_BINARY")
            .expect("Set CQLMATIC_V0111_BINARY to the unmodified CQLmatic 0.1.11 executable"),
    );
    verify_binary(&writer, "0.1.11");
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let prepared = prepare(&writer, &dir.0, 4);
    let response = serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
    let paused = answer(&writer, &dir.0, &prepared, response);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], "0.1.11");
    assert_eq!(saved["session"]["attempts"][0]["outcome"], "timed-out");

    call(reader, &dir.0, scout());
    assert_eq!(fs::read(path).unwrap(), retained);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

#[test]
#[ignore = "Set CQLMATIC_V0112_BINARY to the unmodified release executable and run with CQLmatic 0.1.13 or later"]
fn genuine_version_0112_timed_out_attempt_allows_unrelated_scout() {
    let writer = PathBuf::from(
        std::env::var_os("CQLMATIC_V0112_BINARY")
            .expect("Set CQLMATIC_V0112_BINARY to the unmodified CQLmatic 0.1.12 executable"),
    );
    verify_binary(&writer, "0.1.12");
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let prepared = prepare(&writer, &dir.0, 4);
    let response = serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
    let paused = answer(&writer, &dir.0, &prepared, response);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], "0.1.12");
    assert_eq!(saved["session"]["attempts"][0]["outcome"], "timed-out");

    call(reader, &dir.0, scout());
    assert_eq!(fs::read(path).unwrap(), retained);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

#[test]
#[ignore = "Set CQLMATIC_V0113_BINARY to the unmodified release executable and run with CQLmatic 0.1.14 or later"]
fn genuine_version_0113_timed_out_attempt_allows_unrelated_scout() {
    let writer = PathBuf::from(
        std::env::var_os("CQLMATIC_V0113_BINARY")
            .expect("Set CQLMATIC_V0113_BINARY to the unmodified CQLmatic 0.1.13 executable"),
    );
    verify_binary(&writer, "0.1.13");
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let prepared = prepare(&writer, &dir.0, 4);
    let response = serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
    let paused = answer(&writer, &dir.0, &prepared, response);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], "0.1.13");
    assert_eq!(saved["session"]["attempts"][0]["outcome"], "timed-out");

    call(reader, &dir.0, scout());
    assert_eq!(fs::read(path).unwrap(), retained);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

#[test]
#[ignore = "Set CQLMATIC_V0114_BINARY to the unmodified release executable and run with CQLmatic 0.1.15 or later"]
fn genuine_version_0114_timed_out_attempt_allows_unrelated_scout() {
    let writer = PathBuf::from(
        std::env::var_os("CQLMATIC_V0114_BINARY")
            .expect("Set CQLMATIC_V0114_BINARY to the unmodified CQLmatic 0.1.14 executable"),
    );
    verify_binary(&writer, "0.1.14");
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let prepared = prepare(&writer, &dir.0, 4);
    let response = serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
    let paused = answer(&writer, &dir.0, &prepared, response);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], "0.1.14");
    assert_eq!(saved["session"]["attempts"][0]["outcome"], "timed-out");

    call(reader, &dir.0, scout());
    assert_eq!(fs::read(path).unwrap(), retained);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

#[test]
#[ignore = "Set CQLMATIC_V0115_BINARY to the unmodified release executable and run with CQLmatic 0.1.16 or later"]
fn genuine_version_0115_timed_out_attempt_allows_unrelated_scout() {
    let writer = PathBuf::from(
        std::env::var_os("CQLMATIC_V0115_BINARY")
            .expect("Set CQLMATIC_V0115_BINARY to the unmodified CQLmatic 0.1.15 executable"),
    );
    verify_binary(&writer, "0.1.15");
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let prepared = prepare(&writer, &dir.0, 4);
    let response = serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
    let paused = answer(&writer, &dir.0, &prepared, response);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], "0.1.15");
    assert_eq!(saved["session"]["attempts"][0]["outcome"], "timed-out");

    call(reader, &dir.0, scout());
    assert_eq!(fs::read(path).unwrap(), retained);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

#[test]
#[ignore = "Set CQLMATIC_V0116_BINARY to the unmodified release executable and run with CQLmatic 0.1.17 or later"]
fn genuine_version_0116_timed_out_attempt_allows_unrelated_scout() {
    let writer = PathBuf::from(
        std::env::var_os("CQLMATIC_V0116_BINARY")
            .expect("Set CQLMATIC_V0116_BINARY to the unmodified CQLmatic 0.1.16 executable"),
    );
    verify_binary(&writer, "0.1.16");
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let prepared = prepare(&writer, &dir.0, 4);
    let response = serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
    let paused = answer(&writer, &dir.0, &prepared, response);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], "0.1.16");
    assert_eq!(saved["discovery_algorithm"], "bounded-discovery-v5");
    assert_eq!(saved["session"]["attempts"][0]["outcome"], "timed-out");

    call(reader, &dir.0, scout());
    assert_eq!(fs::read(path).unwrap(), retained);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

#[test]
#[ignore = "Set CQLMATIC_V0117_BINARY to the unmodified release executable and run with CQLmatic 0.1.18 or later"]
fn genuine_version_0117_timed_out_attempt_allows_unrelated_scout() {
    assert_v6_timeout_allows_unrelated_scout("CQLMATIC_V0117_BINARY", "0.1.17");
}

#[test]
#[ignore = "Set CQLMATIC_V0118_BINARY to the unmodified release executable and run with CQLmatic 0.1.19 or later"]
fn genuine_version_0118_timed_out_attempt_allows_unrelated_scout() {
    assert_v6_timeout_allows_unrelated_scout("CQLMATIC_V0118_BINARY", "0.1.18");
}

#[test]
#[ignore = "Set CQLMATIC_V0119_BINARY to the unmodified release executable and run with CQLmatic 0.1.20 or later"]
fn genuine_version_0119_timed_out_attempt_allows_unrelated_scout() {
    assert_v6_timeout_allows_unrelated_scout("CQLMATIC_V0119_BINARY", "0.1.19");
}

#[test]
#[ignore = "Set CQLMATIC_V0120_BINARY to the unmodified release executable and run with CQLmatic 0.2.0 or later"]
fn genuine_version_0120_timed_out_attempt_allows_unrelated_scout() {
    assert_v6_timeout_allows_unrelated_scout("CQLMATIC_V0120_BINARY", "0.1.20");
}

fn assert_v6_timeout_allows_unrelated_scout(variable: &str, version: &str) {
    let writer = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("Set {variable} to the unmodified CQLmatic {version} executable")
    }));
    verify_binary(&writer, version);
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let prepared = prepare(&writer, &dir.0, 4);
    let response = serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
    let paused = answer(&writer, &dir.0, &prepared, response);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], version);
    assert_eq!(saved["discovery_algorithm"], "bounded-discovery-v6");
    assert_eq!(saved["session"]["attempts"][0]["outcome"], "timed-out");

    call(reader, &dir.0, scout());
    assert_eq!(fs::read(path).unwrap(), retained);
    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

/// Prepare the same discovery each time and run it to its end over a source with 5,000 field names.
fn discover_wide(binary: &Path, dir: &Path) -> Value {
    let mut progress = prepare(binary, dir, 40);
    while progress["action"]["relay"]["status"] == "needs-probes" {
        let probe = &progress["action"]["relay"]["probes"][0];
        let rows = match probe["kind"].as_str().unwrap() {
            "volume-dataset" => json!([{"total":10}]),
            "fieldset" => (0..5_000)
                .map(|i| json!({"field":format!("f_{i:04}")}))
                .collect(),
            "value-sample" => json!([]),
            kind => {
                let mut row = json!({"total":10});
                for i in 0..probe["fields"].as_array().unwrap().len() {
                    row[format!("c{i}")] = json!(if kind == "population" { 10 } else { 0 });
                }
                json!([row])
            }
        };
        progress = answer(binary, dir, &progress, json!({"result":rows}));
    }
    progress
}

#[test]
#[ignore = "Set CQLMATIC_V0120_BINARY to the unmodified release executable"]
fn genuine_version_0120_run_that_hit_the_listing_limit_can_be_repeated() {
    let writer = release_binary("CQLMATIC_V0120_BINARY", "0.1.20");
    let reader = current_binary();
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    call(
        &writer,
        &dir.0,
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-and-fields"}),
    );
    let stopped = discover_wide(&writer, &dir.0);
    let relay = &stopped["action"]["relay"];
    assert_eq!(relay["status"], "paused", "{stopped}");
    assert_eq!(relay["diagnostics"][0]["code"], "DISCOVERY_EVIDENCE");
    let path = checkpoint(&dir.0, 0);
    let retained = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(saved["producer_version"], "0.1.20");
    assert_eq!(saved["discovery_algorithm"], "bounded-discovery-v6");

    reject(
        reader,
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
    let completed = discover_wide(reader, &dir.0);
    assert_eq!(
        completed["action"]["relay"]["status"], "complete",
        "{completed}"
    );
    let inventory = read(&state(&dir.0));
    let map = read(Path::new(
        inventory["active_pack"]["path"].as_str().unwrap(),
    ));
    let fields = map["data"]["fields"].as_array().unwrap();
    let listed = |field: &&Value| field["path"].as_str().unwrap().starts_with("f_");
    assert_eq!(fields.iter().filter(listed).count(), 5_000);
    assert_eq!(fs::read(path).unwrap(), retained);
}

#[test]
#[ignore = "Set CQLMATIC_V0120_BINARY to the unmodified release executable"]
fn genuine_version_0120_parser_inventory_keeps_its_catalog_and_definitions() {
    let writer = release_binary("CQLMATIC_V0120_BINARY", "0.1.20");
    let dir = Temp::new();
    setup_with(&writer, &dir.0);
    let page = dir.0.join("page.json");
    let detail = dir.0.join("parser.json");
    write(
        &page,
        &json!({"resources":["example-parser"],"meta":{"pagination":{"offset":0,"total":1}}}),
    );
    write(
        &detail,
        &json!({"resources":[{"id":"example-parser","name":"Example","script":"user := true"}]}),
    );
    call(
        &writer,
        &dir.0,
        json!({
            "kind":"import-parsers",
            "pages":[{"offset":0,"limit":100,"result_file":page}],
            "details":[{"parser_id":"example-parser","result_file":detail}],
            "retrieved_at":"2026-01-02T00:00:00Z"
        }),
    );
    let status = |binary: &Path| {
        let output = cli_support::binary_in(binary, &dir.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(state(&dir.0))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let before = status(&writer);
    let after = status(current_binary());
    assert_eq!(before["parser_catalog"], "done", "{before}");
    assert_eq!(after["parser_catalog"], before["parser_catalog"]);
    assert_eq!(after["parser_count"], before["parser_count"]);
    assert_eq!(after["parsers"], before["parsers"]);
    assert_eq!(after["parsers"][0]["id"], "example-parser");
}

#[test]
fn foreign_completed_step_preserves_version_three_inventory_and_every_checkpoint() {
    let dir = Temp::new();
    setup(&dir.0);
    let prepared = prepare(old(), &dir.0, 4);
    complete(old(), &dir.0, &prepared);
    prepare(old(), &dir.0, 5);
    let mut inventory = read(&state(&dir.0));
    inventory["schema_version"] = json!(3);
    inventory
        .as_object_mut()
        .unwrap()
        .remove("field_evidence_schema_version");
    write(&state(&dir.0), &inventory);
    reject(
        upgraded(),
        &dir.0,
        json!({"kind":"discovery-step","run_index":0,"answers":[]}),
        "MCP_STATE_PRODUCER",
    );
}

#[test]
fn foreign_completed_resume_does_not_associate_current_unowned_sibling() {
    let dir = Temp::new();
    setup(&dir.0);
    let prepared = prepare(old(), &dir.0, 4);
    complete(old(), &dir.0, &prepared);
    // Prepare the sibling before retaining the older completed checkpoint.
    let path = checkpoint(&dir.0, 0);
    let old_bytes = fs::read(&path).unwrap();
    let mut inventory = read(&state(&dir.0));
    let history = inventory["discovery_runs"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    write(&state(&dir.0), &inventory);
    prepare(upgraded(), &dir.0, 5);
    let sibling = checkpoint(&dir.0, 0);
    remove_owner(&sibling);
    let mut inventory = read(&state(&dir.0));
    inventory["discovery_runs"]
        .as_array_mut()
        .unwrap()
        .insert(0, history);
    write(&state(&dir.0), &inventory);
    fs::write(path, old_bytes).unwrap();
    reject(
        upgraded(),
        &dir.0,
        json!({"kind":"resume-discovery","run_index":0}),
        "MCP_STATE_PRODUCER",
    );
}

const PHASES: [&str; 8] = [
    "needs-probes",
    "paused",
    "cancel-requested",
    "cleanup-pending",
    "activation-blocked",
    "activating",
    "activated",
    "failed",
];
const ROUTES: [&str; 9] = [
    "prepare-discovery",
    "dispatch-discovery",
    "resume-discovery",
    "prepare-refresh",
    "dispatch-refresh",
    "prepare-scout",
    "prepare-capabilities",
    "dispatch-capability",
    "resume-capabilities",
];

fn retained_phase(dir: &Path, phase: &str) -> Value {
    setup(dir);
    let baseline = prepare(old(), dir, 4);
    complete(old(), dir, &baseline);
    let prepared = prepare(old(), dir, 5);
    let path = checkpoint(dir, 1);
    let before = fs::read(state(dir)).unwrap();
    match phase {
        "needs-probes" => {}
        "paused" => {
            call(old(), dir, json!({"kind":"pause-discovery","run_index":1}));
        }
        "cancel-requested" => {
            call(
                old(),
                dir,
                json!({"kind":"dispatch-discovery","run_index":1,"probe_id":prepared["action"]["relay"]["probes"][0]["probe_id"]}),
            );
            call(old(), dir, json!({"kind":"pause-discovery","run_index":1}));
        }
        "cleanup-pending" => {
            answer(
                old(),
                dir,
                &prepared,
                json!({"result":[],"error":"Synthetic timeout"}),
            );
        }
        "activation-blocked" => {
            let pack = PathBuf::from(read(&path)["pack"].as_str().unwrap());
            let guard = cqlmatic::storage::Writer::acquire(&pack).unwrap();
            let result = answer(old(), dir, &prepared, json!({"result":[{"events":10}]}));
            assert_eq!(result["action"]["relay"]["status"], "activation-blocked");
            drop(guard);
        }
        "activated" => complete(old(), dir, &prepared),
        "activating" => {
            complete(old(), dir, &prepared);
            let mut checkpoint = read(&path);
            // Reconstruct frozen replacement before receipt and inventory completion.
            checkpoint["status"] = json!("activating");
            checkpoint["pack_sha256"] = Value::Null;
            fs::remove_file(checkpoint["receipt"].as_str().unwrap()).unwrap();
            write(&path, &checkpoint);
            fs::write(state(dir), before).unwrap();
        }
        "failed" => {
            let receipt = PathBuf::from(read(&path)["receipt"].as_str().unwrap());
            write(&receipt, &json!({"synthetic":"occupied"}));
            fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600)).unwrap();
            let result = answer(old(), dir, &prepared, json!({"result":[{"events":10}]}));
            assert_eq!(result["action"]["relay"]["status"], "failed");
        }
        _ => unreachable!(),
    }
    let raw = read(&path);
    assert_eq!(raw["producer_version"], PREVIOUS_PRODUCER);
    assert_eq!(raw["schema_version"], 3);
    assert_eq!(raw["status"], phase);
    assert_eq!(
        raw["session"]["inventory_owner"],
        json!(fs::canonicalize(state(dir)).unwrap())
    );
    read(&state(dir))["discovery_runs"][1].clone()
}
fn host(dir: &Path) -> PathBuf {
    let path = dir.join("host.json");
    write(
        &path,
        &json!({"schema_version":1,"environment":environment(),"session_id":"synthetic-session","verified_at":"2026-01-01T00:00:00Z","mechanism":"provider-enforced-search-lifetime","max_search_seconds":60,"capability_reference":"Synthetic provider capability","verification_evidence":"Synthetic session verification of provider search lifetime"}),
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}
fn capability(dir: &Path) -> Value {
    json!({"kind":"prepare-capabilities","execution_context_id":"synthetic-auth","session_id":"synthetic-session","case_ids":["array-union"],"host_evidence_file":host(dir),"max_queries":2,"max_seconds":120})
}
fn route(binary: &Path, dir: &Path, kind: &str) -> Value {
    match kind {
        "prepare-discovery" => {
            json!({"kind":kind,"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","max_queries":7,"max_seconds":120})
        }
        "dispatch-discovery" | "resume-discovery" => {
            let prepared = prepare(binary, dir, 6);
            if kind == "resume-discovery" {
                call(binary, dir, json!({"kind":"pause-discovery","run_index":0}));
                json!({"kind":kind,"run_index":0})
            } else {
                json!({"kind":kind,"run_index":0,"probe_id":prepared["action"]["relay"]["probes"][0]["probe_id"]})
            }
        }
        "prepare-refresh" => {
            json!({"kind":kind,"session_id":"synthetic-session","host_evidence_file":host(dir),"automatic":false})
        }
        "dispatch-refresh" => {
            let prepared = call(
                binary,
                dir,
                json!({"kind":"prepare-refresh","session_id":"synthetic-session","host_evidence_file":host(dir),"automatic":false}),
            );
            json!({"kind":kind,"attempt_id":prepared["action"]["attempt_id"],"session_id":"synthetic-session"})
        }
        "prepare-scout" => scout(),
        "prepare-capabilities" => capability(dir),
        "dispatch-capability" | "resume-capabilities" => {
            let prepared = call(binary, dir, capability(dir));
            let run_id = prepared["action"]["capability"]["run_id"].clone();
            if kind == "resume-capabilities" {
                call(
                    binary,
                    dir,
                    json!({"kind":"pause-capabilities","run_id":run_id}),
                );
                json!({"kind":kind,"run_id":run_id,"execution_context_id":"synthetic-auth"})
            } else {
                json!({"kind":kind,"run_id":run_id,"case_id":"array-union","execution_context_id":"synthetic-auth","session_id":"synthetic-session"})
            }
        }
        _ => unreachable!(),
    }
}

const HOSTED_FINAL_ANSWERS: [&[u8]; 4] = [
    include_bytes!("fixtures/mcp/hosted-timeout.json"),
    include_bytes!("fixtures/mcp/hosted-rejected.json"),
    include_bytes!("fixtures/mcp/hosted-poll-failed.json"),
    br#"{"result":[],"trace_id":"synthetic-empty"}"#,
];
const STUCK_START: &str = "2026-01-02T00:00:00Z";
const STUCK_EXPIRED: &str = "2026-01-02T00:02:00Z";

fn evidence(path: &Path, raw: &[u8]) -> Value {
    use std::fmt::Write;
    let mut hex = String::with_capacity(raw.len() * 2);
    for byte in raw {
        write!(hex, "{byte:02x}").unwrap();
    }
    json!({"file":path,"raw_hex":hex,"raw_sha256":cqlmatic::sha256_hex(raw)})
}

fn rejection(path: &Path, raw: &[u8]) -> Value {
    json!({
        "evidence":evidence(path, raw),
        "diagnostic":cqlmatic::contracts::Diagnostic::error("MCP_SHAPE", "Synthetic rejection")
    })
}

fn synthetic_stuck_run(dir: &Path, producer: &str, owned: bool, raw: &[u8]) -> PathBuf {
    let binary = current_binary();
    let prepared = prepare(binary, dir, 5);
    let index = prepared["action"]["run_index"].as_u64().unwrap() as usize;
    call(
        binary,
        dir,
        json!({"kind":"dispatch-discovery","run_index":index,
        "probe_id":prepared["action"]["relay"]["probes"][0]["probe_id"]}),
    );
    let path = checkpoint(dir, index);
    let mut saved = read(&path);
    saved["producer_version"] = json!(producer);
    // Released producers wrote the earlier discovery plan.
    saved["discovery_algorithm"] = json!("bounded-discovery-v2");
    saved["status"] = json!("cleanup-pending");
    saved["created_at"] = json!(STUCK_START);
    saved["session"]["periods"] = json!([{"start":STUCK_START,"end":null}]);
    let attempt = &mut saved["session"]["attempts"][0];
    attempt["dispatched_at"] = json!(STUCK_START);
    attempt["outcome"] = json!("cleanup-pending");
    attempt["rejected_results"] = json!([rejection(&dir.join("answer.json"), raw)]);
    if !owned {
        saved["session"]
            .as_object_mut()
            .unwrap()
            .remove("inventory_owner");
    }
    save_checkpoint(&path, &mut saved);
    let mut inventory = read(&state(dir));
    inventory["discovery_runs"][index]["status"] = json!("cleanup-pending");
    write(&state(dir), &inventory);
    path
}

#[test]
fn exhausted_earlier_discovery_allows_every_guarded_route() {
    let binary = current_binary();
    let producers = [("0.1.6", false), ("0.1.7", true), ("0.1.7", false)];
    for (index, kind) in ROUTES.into_iter().enumerate() {
        let dir = Temp::new();
        setup_with(binary, &dir.0);
        if kind.contains("capabilit") {
            complete(binary, &dir.0, &prepare(binary, &dir.0, 4));
        }
        let (producer, owned) = producers[index % producers.len()];
        let raw = HOSTED_FINAL_ANSWERS[index % HOSTED_FINAL_ANSWERS.len()];
        let path = synthetic_stuck_run(&dir.0, producer, owned, raw);
        let mut inventory = read(&state(&dir.0));
        let mut history = inventory["discovery_runs"]
            .as_array_mut()
            .unwrap()
            .pop()
            .unwrap();
        if index % 2 == 0 {
            let mut saved = read(&path);
            saved["status"] = json!("cancel-requested");
            write(&path, &saved);
            history["status"] = json!("cancel-requested");
        }
        write(&state(&dir.0), &inventory);
        let action = if kind == "prepare-discovery" {
            // Use the old run's exact request and predecessor.
            json!({"kind":kind,"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z",
                "max_queries":5,"max_seconds":120})
        } else {
            route(binary, &dir.0, kind)
        };
        let mut inventory = read(&state(&dir.0));
        let runs = inventory["discovery_runs"].as_array_mut().unwrap();
        let run_index = runs.len();
        runs.push(history);
        write(&state(&dir.0), &inventory);
        let before = fs::read(&path).unwrap();
        let reply = call(binary, &dir.0, action);
        assert_eq!(
            read(&state(&dir.0))["discovery_runs"][run_index]["status"],
            "failed",
            "{kind}"
        );
        assert_eq!(
            reply["action"]["notices"][0]["run_index"], run_index,
            "{kind}"
        );
        assert_eq!(fs::read(&path).unwrap(), before, "{kind}");
        if kind == "prepare-discovery" {
            assert_eq!(
                read(&checkpoint(&dir.0, run_index + 1))["request_sha256"],
                read(&path)["request_sha256"]
            );
        }
    }
}

#[test]
fn earlier_discovery_expiry_counts_only_active_intervals() {
    let dir = Temp::new();
    setup_with(current_binary(), &dir.0);
    let path = synthetic_stuck_run(&dir.0, "0.1.7", true, HOSTED_FINAL_ANSWERS[0]);
    let mut saved = read(&path);
    saved["session"]["periods"] = json!([
        {"start":STUCK_START,"end":"2026-01-02T00:00:20Z"},
        {"start":"2026-01-02T00:03:00Z","end":null}
    ]);
    saved["session"]["attempts"][0]["dispatched_at"] = json!("2026-01-02T00:03:00Z");
    write(&path, &saved);
    let relay = cqlmatic::mcp::inspect_state(&path).unwrap();
    for now in [
        STUCK_EXPIRED,
        "2026-01-02T00:04:39.999999999Z",
        "2026-01-01T00:00:00Z",
        "invalid",
    ] {
        assert!(!cqlmatic::mcp::earlier_release_ended(&relay, now), "{now}");
    }
    assert!(cqlmatic::mcp::earlier_release_ended(
        &relay,
        "2026-01-02T00:04:40Z"
    ));
}

#[test]
fn earlier_discovery_requires_recognized_final_bytes() {
    let dir = Temp::new();
    setup_with(current_binary(), &dir.0);
    let path = synthetic_stuck_run(&dir.0, "0.1.6", false, HOSTED_FINAL_ANSWERS[2]);
    let mut cases = vec![
        (
            "other wording",
            br#"{"result":{"error":"Unexpected failure","details":{"status_code":400,"body":{}}}}"#
                .to_vec(),
        ),
        (
            "plain text",
            b"Failed to poll NGSIEM search status: synthetic".to_vec(),
        ),
        (
            "error with list",
            br#"{"result":[],"error":"synthetic"}"#.to_vec(),
        ),
        ("incomplete", br#"{"result":[],"partial":true}"#.to_vec()),
        ("truncated", br#"{"result":["#.to_vec()),
        ("duplicate keys", br#"{"result":[],"result":[]}"#.to_vec()),
        (
            "differing repeats",
            [HOSTED_FINAL_ANSWERS[2], b"\n", HOSTED_FINAL_ANSWERS[0]].concat(),
        ),
    ];
    for status in [json!(503), json!(404), json!("400")] {
        let mut answer: Value = serde_json::from_slice(HOSTED_FINAL_ANSWERS[2]).unwrap();
        answer["result"]["details"]["status_code"] = status;
        cases.push(("other status", serde_json::to_vec(&answer).unwrap()));
    }
    let mut oversized = br#"{"result":[]}"#.to_vec();
    oversized.resize(cqlmatic::mcp::MAX_RESULT_BYTES + 1, b' ');
    cases.push(("oversized", oversized));
    let mut saved = read(&path);
    saved["session"]["attempts"][0]["rejected_results"] = json!([]);
    write(&path, &saved);
    reject(current_binary(), &dir.0, scout(), "MCP_STATE_PRODUCER");
    for (case, raw) in cases {
        saved["session"]["attempts"][0]["rejected_results"] =
            json!([rejection(&dir.0.join("answer.json"), &raw)]);
        write(&path, &saved);
        let relay = cqlmatic::mcp::inspect_state(&path).unwrap();
        assert!(
            !cqlmatic::mcp::earlier_release_ended(&relay, STUCK_EXPIRED),
            "{case}"
        );
    }
    saved["session"]["attempts"][0]["rejected_results"][0]["evidence"]["raw_hex"] = json!("00");
    write(&path, &saved);
    reject(current_binary(), &dir.0, scout(), "MCP_STATE_TAMPERED");
}

#[test]
fn earlier_discovery_refuses_conflicting_or_reused_answers_and_accepts_identical_copies() {
    use cqlmatic::mcp::{earlier_release_ended, inspect_state};
    let dir = Temp::new();
    setup_with(current_binary(), &dir.0);
    let path = synthetic_stuck_run(&dir.0, "0.1.7", true, HOSTED_FINAL_ANSWERS[2]);
    let original = read(&path);
    let retained = original["session"]["attempts"][0]["rejected_results"][0].clone();
    let file = dir.0.join("answer.json");
    for other in [HOSTED_FINAL_ANSWERS[0], b"unknown"] {
        let mut saved = original.clone();
        saved["session"]["attempts"][0]["rejected_results"] =
            json!([retained, rejection(&file, other)]);
        write(&path, &saved);
        assert!(!earlier_release_ended(
            &inspect_state(&path).unwrap(),
            STUCK_EXPIRED
        ));
    }
    let mut saved = original.clone();
    saved["session"]["attempts"][0]["rejected_results"] = json!(vec![retained.clone(); 16]);
    write(&path, &saved);
    assert!(earlier_release_ended(
        &inspect_state(&path).unwrap(),
        STUCK_EXPIRED
    ));
    saved["session"]["attempts"][0]["rejected_results"]
        .as_array_mut()
        .unwrap()
        .push(retained.clone());
    write(&path, &saved);
    assert_eq!(inspect_state(&path).unwrap_err().code, "MCP_STATE_TAMPERED");

    let completed = br#"{"result":[{"events":10}]}"#;
    for reuse_accepted in [false, true] {
        let mut saved = original.clone();
        let mut earlier = saved["session"]["attempts"][0].clone();
        earlier["outcome"] = json!("complete");
        let probe = &mut earlier["probe"];
        probe["query"] = json!(format!("{} ", probe["query"].as_str().unwrap()));
        let (query, start, end) = (
            probe["query"].as_str().unwrap(),
            probe["start"].as_str().unwrap(),
            probe["end"].as_str().unwrap(),
        );
        let repository = saved["request"]["environment"]["view"].as_str().unwrap();
        let id = cqlmatic::discovery::probe_id_for(repository, query, start, end);
        let accepted = evidence(&file, completed);
        saved["answers"][id] = json!({"query":query,"start":start,"end":end,"repository":repository,
            "outcome":"complete","trace_id":null,"raw_hex":accepted["raw_hex"],
            "raw_sha256":accepted["raw_sha256"],"ingested_at":STUCK_START,"diagnostic":null});
        if reuse_accepted {
            earlier["rejected_results"] = json!([]);
            saved["session"]["attempts"][0]["rejected_results"] =
                json!([rejection(&file, completed)]);
        }
        saved["session"]["attempts"]
            .as_array_mut()
            .unwrap()
            .insert(0, earlier);
        write(&path, &saved);
        assert!(
            !earlier_release_ended(&inspect_state(&path).unwrap(), STUCK_EXPIRED),
            "{reuse_accepted}"
        );
    }
}

#[test]
fn earlier_discovery_relief_requires_the_exact_producer_transport_attempt_and_owner() {
    use cqlmatic::mcp::{self, earlier_release_ended, inspect_state};
    let dir = Temp::new();
    setup_with(current_binary(), &dir.0);
    let path = synthetic_stuck_run(&dir.0, "0.1.7", true, HOSTED_FINAL_ANSWERS[2]);
    let original = read(&path);
    for (producer, diagnostic) in [
        (env!("CARGO_PKG_VERSION"), "INVENTORY_INPUT"),
        ("0.1.5", "MCP_STATE_TAMPERED"),
        ("999.0.0", "MCP_STATE_TAMPERED"),
        ("0.1.6", "INVENTORY_INPUT"), // An original 0.1.6 checkpoint cannot have an owner.
    ] {
        let mut saved = original.clone();
        saved["producer_version"] = json!(producer);
        write(&path, &saved);
        reject(current_binary(), &dir.0, scout(), diagnostic);
    }
    for (pointer, value, diagnostic) in [
        ("/status", json!("needs-probes"), "INVENTORY_INPUT"),
        (
            "/session/attempts/0/outcome",
            json!("dispatched"),
            "INVENTORY_INPUT",
        ),
        (
            "/session/attempts/0/job_id",
            json!("synthetic"),
            "MCP_STATE_TAMPERED",
        ),
        (
            "/session/attempts/0/no_start_confirmed",
            json!(true),
            "MCP_STATE_TAMPERED",
        ),
        (
            "/session/attempts/0/terminal",
            original["session"]["attempts"][0]["rejected_results"][0]["evidence"].clone(),
            "INVENTORY_INPUT",
        ),
        (
            "/session/inventory_owner",
            json!(dir.0.join("other-inventory.json")),
            "DISCOVERY_INVENTORY_OWNER",
        ),
    ] {
        let mut saved = original.clone();
        *saved.pointer_mut(pointer).unwrap() = value;
        save_checkpoint(&path, &mut saved);
        reject(current_binary(), &dir.0, scout(), diagnostic);
    }
    let mut saved = original.clone();
    let pending = saved["session"]["attempts"][0].clone();
    saved["session"]["attempts"]
        .as_array_mut()
        .unwrap()
        .insert(0, pending);
    write(&path, &saved);
    reject(current_binary(), &dir.0, scout(), "MCP_STATE_TAMPERED");

    let mut native = original.clone();
    native["session"]["transport"] = json!("native");
    write(&path, &native);
    remove_owner(&path);
    assert!(!earlier_release_ended(
        &inspect_state(&path).unwrap(),
        STUCK_EXPIRED
    ));
    reject(current_binary(), &dir.0, scout(), "DISCOVERY_TRANSPORT");

    let legacy = dir.0.join("legacy.json");
    mcp::init(
        serde_json::from_value(original["request"].clone()).unwrap(),
        &legacy,
        &dir.0.join("legacy-pack.json"),
        &dir.0.join("legacy-receipt.json"),
    )
    .unwrap();
    let mut saved = read(&legacy);
    saved["producer_version"] = json!("0.1.7");
    saved["discovery_algorithm"] = json!("bounded-discovery-v2");
    write(&legacy, &saved);
    assert!(!earlier_release_ended(
        &inspect_state(&legacy).unwrap(),
        STUCK_EXPIRED
    ));
}

#[test]
fn earlier_discovery_expiry_is_recorded_once_with_the_guarded_action() {
    let binary = current_binary();
    let dir = Temp::new();
    setup_with(binary, &dir.0);
    let path = synthetic_stuck_run(&dir.0, "0.1.6", false, HOSTED_FINAL_ANSWERS[2]);
    let before = fs::read(&path).unwrap();
    let status = cli_support::binary_in(binary, &dir.0)
        .args(["status", "--json", "--brief", "--state"])
        .arg(state(&dir.0))
        .output()
        .unwrap();
    assert!(status.status.success(), "{status:?}");
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["counts"]["discovery_recovery"], 1);
    assert_eq!(
        status["refresh"]["blocker"],
        "recorded-discovery-recovery-required"
    );
    assert!(
        status["notices"][0]["message"]
            .as_str()
            .unwrap()
            .contains("rechecked from their saved checkpoints")
    );

    let mut invalid = scout();
    invalid["max_seconds"] = json!(601);
    reject(binary, &dir.0, invalid, "INVENTORY_EVIDENCE");
    let output = command_with_flag(binary, &dir.0, scout(), Some("--brief"));
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.len() <= 4096);
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["status"]["counts"]["discovery_recovery"], 0);
    assert_eq!(reply["status"]["counts"]["discovery_unfinished"], 1);
    // The run is over and holds no search, so only the prepared census is left to wait for.
    assert_eq!(reply["status"]["refresh"]["blocker"], "pending-scouting");
    assert_eq!(reply["status"]["notices"][0]["severity"], "info");
    assert_eq!(
        reply["action"]["notices"],
        json!([
            {"severity":"info","code":"DISCOVERY_ALLOWANCE_EXPIRED","run_index":0}
        ])
    );
    let stored = read(&state(&dir.0));
    assert_eq!(stored["discovery_runs"][0]["status"], "failed");
    assert_eq!(stored["scout_plan"]["max_seconds"], 60);
    let failures = stored["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1);
    assert!(
        failures[0]["message"]
            .as_str()
            .unwrap()
            .contains("run_index 0 exhausted")
    );
    let repeat = call(binary, &dir.0, scout());
    assert!(repeat["action"].get("notices").is_none());
    assert_eq!(read(&state(&dir.0))["failures"], stored["failures"]);
    assert_eq!(fs::read(&path).unwrap(), before);

    let mut saved = read(&path);
    saved["session"]["attempts"][0]["rejected_results"] = json!([]);
    write(&path, &saved);
    reject(binary, &dir.0, scout(), "MCP_STATE_PRODUCER");
}

#[test]
fn exhausted_earlier_discovery_refuses_every_selected_lifecycle_action() {
    let binary = current_binary();
    let dir = Temp::new();
    setup_with(binary, &dir.0);
    let path = synthetic_stuck_run(&dir.0, "0.1.6", false, HOSTED_FINAL_ANSWERS[2]);
    call(binary, &dir.0, scout());
    let before = snapshot(&dir.0);
    for action in [
        json!({"kind":"resume-discovery","run_index":0}),
        json!({"kind":"dispatch-discovery","run_index":0,"probe_id":"p-0000000000000000"}),
        json!({"kind":"discovery-step","run_index":0,"answers":[]}),
        json!({"kind":"pause-discovery","run_index":0}),
    ] {
        reject(binary, &dir.0, action, "MCP_STATE_PRODUCER");
    }
    assert_eq!(
        cqlmatic::mcp::settle_cancelled(&path, "unused", &path)
            .unwrap_err()
            .code,
        "MCP_STATE_PRODUCER"
    );
    unchanged(&before);
}

#[test]
fn exhausted_earlier_discovery_leaves_other_blockers_in_force() {
    let binary = current_binary();
    for blocker in ["refresh", "capability", "discovery"] {
        let dir = Temp::new();
        setup_with(binary, &dir.0);
        if blocker == "capability" {
            complete(binary, &dir.0, &prepare(binary, &dir.0, 4));
        }
        let path = synthetic_stuck_run(&dir.0, "0.1.7", true, HOSTED_FINAL_ANSWERS[2]);
        let mut inventory = read(&state(&dir.0));
        let history = inventory["discovery_runs"]
            .as_array_mut()
            .unwrap()
            .pop()
            .unwrap();
        write(&state(&dir.0), &inventory);
        let resume = match blocker {
            "refresh" => {
                let resume = route(binary, &dir.0, "resume-discovery");
                let dispatch = route(binary, &dir.0, "dispatch-refresh");
                call(binary, &dir.0, dispatch);
                Some(resume)
            }
            "capability" => {
                let dispatch = route(binary, &dir.0, "dispatch-capability");
                call(binary, &dir.0, dispatch);
                None
            }
            _ => {
                answer(
                    binary,
                    &dir.0,
                    &prepare(binary, &dir.0, 7),
                    json!({"error":"Synthetic transport error"}),
                );
                None
            }
        };
        let mut inventory = read(&state(&dir.0));
        inventory["discovery_runs"]
            .as_array_mut()
            .unwrap()
            .push(history);
        write(&state(&dir.0), &inventory);
        let before = fs::read(&path).unwrap();
        reject(binary, &dir.0, scout(), "INVENTORY_INPUT");
        if let Some(resume) = resume {
            reject(binary, &dir.0, resume, "INVENTORY_INPUT");
        }
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}

fn release_binary(variable: &str, version: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("Set {variable} to the unmodified CQLmatic {version} executable")
    }));
    verify_binary(&path, version);
    path
}

fn standalone_command(binary: &Path, path: &Path, args: &[impl AsRef<std::ffi::OsStr>]) -> Output {
    let profile = path.parent().unwrap_or_else(|| Path::new("."));
    as_writer_ran(
        binary,
        || vec![path.to_path_buf()],
        || {
            cli_support::binary_in(binary, profile)
                .args(["env", "discover", "--mcp", "--state"])
                .arg(path)
                .args(args)
                .output()
                .unwrap()
        },
    )
}

#[test]
#[ignore = "Set CQLMATIC_V016_BINARY and CQLMATIC_V017_BINARY to unmodified release executables"]
fn genuine_earlier_discovery_exhausts_without_another_probe() {
    const ALLOWANCE: i64 = 8;
    for (version, variable) in [
        ("0.1.6", "CQLMATIC_V016_BINARY"),
        ("0.1.7", "CQLMATIC_V017_BINARY"),
    ] {
        let writer = release_binary(variable, version);
        let dir = Temp::new();
        setup_with(&writer, &dir.0);
        let prepared = call(
            &writer,
            &dir.0,
            json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z",
            "end":"2026-01-02T00:00:00Z","max_queries":5,"max_seconds":ALLOWANCE}),
        );
        let probe = prepared["action"]["relay"]["probes"][0]["probe_id"]
            .as_str()
            .unwrap();
        call(
            &writer,
            &dir.0,
            json!({"kind":"dispatch-discovery","probe_id":probe}),
        );
        let answer = dir.0.join("answer.json");
        fs::write(&answer, HOSTED_FINAL_ANSWERS[2]).unwrap();
        let stuck = call(
            &writer,
            &dir.0,
            json!({"kind":"discovery-step","answers":[{"probe_id":probe,"result_file":answer}]}),
        );
        assert_eq!(stuck["action"]["relay"]["status"], "cleanup-pending");
        let path = checkpoint(&dir.0, 0);
        let original = fs::read(&path).unwrap();
        let saved = read(&path);
        assert_eq!(saved["producer_version"], version);
        assert_eq!(
            saved["session"]["attempts"][0]["outcome"],
            "cleanup-pending"
        );
        assert_eq!(
            saved["session"].get("inventory_owner").is_some(),
            version == "0.1.7"
        );
        let expiry = cqlmatic::environment::parse_time(saved["created_at"].as_str().unwrap())
            .unwrap()
            + time::Duration::seconds(ALLOWANCE);
        if let Ok(wait) = std::time::Duration::try_from(expiry - time::OffsetDateTime::now_utc()) {
            std::thread::sleep(wait);
        }
        let producer_inventory = fs::read(state(&dir.0)).unwrap();
        call(current_binary(), &dir.0, scout());
        assert_eq!(
            read(&state(&dir.0))["discovery_runs"][0]["status"],
            "failed"
        );
        assert_eq!(fs::read(&path).unwrap(), original);

        // Exercise the producer's deadline with its original inventory. The
        // upgraded scout can write fields the old release does not recognize.
        fs::write(state(&dir.0), producer_inventory).unwrap();
        let resume = || {
            let output = if version == "0.1.6" {
                standalone_command(&writer, &path, &["--resume"])
            } else {
                command(
                    &writer,
                    &dir.0,
                    json!({"kind":"resume-discovery","run_index":0}),
                )
            };
            assert!(
                !String::from_utf8_lossy(&output.stdout).contains("\"probe_id\""),
                "{output:?}"
            );
            output
        };
        let blocked = resume();
        assert_eq!(blocked.status.code(), Some(2), "{blocked:?}");
        let late = dir.0.join("late-answer.json");
        write(&late, &json!({"result":[{"events":10}]}));
        let output = standalone_command(
            &writer,
            &path,
            &["--answer", &format!("{probe}={}", late.display())],
        );
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["status"], "failed", "{output:?}");
        assert_eq!(reply["diagnostics"][0]["code"], "MCP_DEADLINE");
        assert_eq!(reply["probes"], json!([]));
        resume();

        fs::write(&path, &original).unwrap();
        let attempt = &saved["session"]["attempts"][0];
        let proof = dir.0.join("cancelled.json");
        write(
            &proof,
            &json!({"schema_version":1,"request_sha256":saved["request_sha256"],
            "probe_id":probe,"repository":saved["request"]["environment"]["view"],
            "query_sha256":cqlmatic::sha256_hex(attempt["probe"]["query"].as_str().unwrap().as_bytes()),
            "start":attempt["probe"]["start"],"end":attempt["probe"]["end"],
            "dispatched_at":attempt["dispatched_at"],"outcome":"cancelled","cleanup":"confirmed",
            "caller_assertion":"exact-host-attempt-terminal-cleanup"}),
        );
        let output = standalone_command(
            &writer,
            &path,
            &[
                "--settle-cancelled",
                &format!("{probe}={}", proof.display()),
            ],
        );
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["status"], "paused", "{output:?}");
        assert_eq!(reply["probes"], json!([]));
        let expired = resume();
        assert!(
            String::from_utf8_lossy(&expired.stderr).contains("MCP_DEADLINE"),
            "{expired:?}"
        );
    }
}

#[test]
fn retained_history_covers_every_guarded_entrypoint() {
    for unowned_paused in [false, true] {
        for kind in ROUTES {
            let dir = Temp::new();
            let history = if unowned_paused {
                unowned_history(&dir.0, "paused")
            } else {
                retained_phase(&dir.0, "activated")
            };
            let mut inventory = read(&state(&dir.0));
            inventory["discovery_runs"] = json!([]);
            write(&state(&dir.0), &inventory);
            let action = route(upgraded(), &dir.0, kind);
            let mut inventory = read(&state(&dir.0));
            inventory["discovery_runs"]
                .as_array_mut()
                .unwrap()
                .push(history.clone());
            write(&state(&dir.0), &inventory);
            if unowned_paused {
                reject(upgraded(), &dir.0, action, "MCP_STATE_PRODUCER");
            } else {
                let path = Path::new(history["state_path"].as_str().unwrap());
                let before = fs::read(path).unwrap();
                call(upgraded(), &dir.0, action);
                assert!(fs::read(path).unwrap() == before);
            }
        }
    }
}

#[test]
#[ignore = "Exhaustive current-feature matrix; run exhaustive_policy with the previous-writer variable unset"]
fn exhaustive_policy_bound_lifecycle_matches_current_producer() {
    for phase in PHASES {
        for kind in ROUTES {
            for binary in [old(), upgraded()] {
                let dir = Temp::new();
                let history = retained_phase(&dir.0, phase);
                // Prepare selected work before retaining history that may block it.
                let mut inventory = read(&state(&dir.0));
                inventory["discovery_runs"] = json!([]);
                write(&state(&dir.0), &inventory);
                let action = route(binary, &dir.0, kind);
                let mut inventory = read(&state(&dir.0));
                inventory["discovery_runs"]
                    .as_array_mut()
                    .unwrap()
                    .push(history);
                write(&state(&dir.0), &inventory);
                let path = checkpoint(
                    &dir.0,
                    inventory["discovery_runs"].as_array().unwrap().len() - 1,
                );
                let retained = fs::read(&path).unwrap();
                let allowed = matches!(phase, "paused" | "activated" | "failed");
                if allowed {
                    call(binary, &dir.0, action);
                    assert!(fs::read(&path).unwrap() == retained, "{phase}: {kind}");
                } else {
                    reject(binary, &dir.0, action, "INVENTORY_INPUT");
                }
            }
        }
    }
}

#[test]
fn selected_previous_producer_actions_refuse_every_phase_without_writes() {
    for phase in PHASES {
        let dir = Temp::new();
        retained_phase(&dir.0, phase);
        for kind in [
            "dispatch-discovery",
            "resume-discovery",
            "discovery-step",
            "pause-discovery",
        ] {
            let mut action = json!({"kind":kind,"run_index":1});
            if kind == "dispatch-discovery" {
                action["probe_id"] = json!("p-0000000000000000");
            } else if kind == "discovery-step" {
                action["answers"] = json!([]);
            }
            reject(upgraded(), &dir.0, action, "MCP_STATE_PRODUCER");
        }
    }
}

#[test]
#[ignore = "Exhaustive current-feature matrix; run exhaustive_policy with the previous-writer variable unset"]
fn exhaustive_policy_unowned_lifecycle_guards_every_route() {
    for phase in PHASES {
        for kind in ROUTES {
            let dir = Temp::new();
            let history = unowned_history(&dir.0, phase);
            let mut inventory = read(&state(&dir.0));
            inventory["discovery_runs"] = json!([]);
            write(&state(&dir.0), &inventory);
            let action = route(upgraded(), &dir.0, kind);
            let mut inventory = read(&state(&dir.0));
            inventory["discovery_runs"]
                .as_array_mut()
                .unwrap()
                .push(history.clone());
            write(&state(&dir.0), &inventory);
            if matches!(phase, "activated" | "failed") {
                let path = PathBuf::from(history["state_path"].as_str().unwrap());
                let bytes = fs::read(&path).unwrap();
                call(upgraded(), &dir.0, action);
                assert!(fs::read(path).unwrap() == bytes);
            } else {
                reject(upgraded(), &dir.0, action, "MCP_STATE_PRODUCER");
            }
        }
    }
}

#[test]
fn identical_paused_request_preserves_allowance_across_producers() {
    for binary in [old(), upgraded()] {
        let dir = Temp::new();
        retained_phase(&dir.0, "paused");
        reject(
            binary,
            &dir.0,
            json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","max_queries":5,"max_seconds":120}),
            "INVENTORY_INPUT",
        );
    }
}

#[test]
fn a_run_stopped_by_an_earlier_listing_limit_does_not_block_its_request() {
    // The earlier release listed fields without a limit in the query and accepted 4,000 rows.
    for (without_limit, rows, repeats) in [
        (false, 4_001, false),
        (true, 4_000, false),
        (true, 4_001, true),
    ] {
        let dir = Temp::new();
        setup(&dir.0);
        call(
            old(),
            &dir.0,
            json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-and-fields"}),
        );
        let volume = prepare(old(), &dir.0, 40);
        let listing = answer(old(), &dir.0, &volume, json!({"result":[{"total":10}]}));
        // A row of another shape makes the listing unusable whatever its limit.
        let mut rows = vec![json!({"field":"user"}); rows];
        rows[0] = json!({"events":1});
        let paused = answer(old(), &dir.0, &listing, json!({"result":rows}));
        assert_eq!(paused["action"]["relay"]["status"], "paused", "{paused}");
        if without_limit {
            let path = checkpoint(&dir.0, 0);
            let mut saved = read(&path);
            let query = &mut saved["session"]["attempts"][1]["probe"]["query"];
            *query = json!(query.as_str().unwrap().strip_suffix(" | head(20000)"));
            save_checkpoint(&path, &mut saved);
        }
        let request = json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","max_queries":40,"max_seconds":120});
        if repeats {
            let prepared = call(upgraded(), &dir.0, request);
            assert_eq!(prepared["action"]["run_index"], 1, "{prepared}");
        } else {
            reject(upgraded(), &dir.0, request, "INVENTORY_INPUT");
        }
    }
}

#[test]
fn brief_selected_producer_refusals_keep_recovery_guidance_and_index() {
    let dir = Temp::new();
    retained_phase(&dir.0, "activated");
    for kind in [
        "dispatch-discovery",
        "resume-discovery",
        "discovery-step",
        "pause-discovery",
    ] {
        let mut action = json!({"kind":kind,"run_index":1});
        if kind == "dispatch-discovery" {
            action["probe_id"] = json!("p-0000000000000000");
        }
        if kind == "discovery-step" {
            action["answers"] = json!([]);
        }
        for flag in ["--summary", "--brief"] {
            let before = snapshot(&dir.0);
            let output = command_with_flag(upgraded(), &dir.0, action.clone(), Some(flag));
            unchanged(&before);
            assert_eq!(output.status.code(), Some(2), "{kind} {flag}: {output:?}");
            assert!(output.stdout.is_empty());
            let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
            assert_eq!(diagnostic["code"], "MCP_STATE_PRODUCER");
            assert_eq!(diagnostic["pointer"], "/discovery_runs/1");
            let message = diagnostic["message"].as_str().unwrap();
            assert!(message.contains("unowned"));
            assert!(message.contains("standalone"));
            assert!(message.contains("checkpoint"));
            assert!(message.contains("bound to inventory"));
            assert!(message.contains("outstanding inventory searches"));
            assert!(message.contains("concurrent inventory execution"));
            if flag == "--brief" {
                assert!(output.stderr.len() <= 4096);
                assert!(!String::from_utf8_lossy(&output.stderr).contains(dir.0.to_str().unwrap()));
                assert!(
                    diagnostic["message"]
                        .as_str()
                        .unwrap()
                        .contains("producing version")
                );
                assert!(!message.contains("--state"));
            } else {
                assert!(message.contains("env discover --mcp --state CHECKPOINT --resume"));
            }
        }
    }
}

#[test]
fn unsupported_producers_and_format_pairs_remain_rejected_without_writes() {
    let reader = reader_version_for(env!("CARGO_PKG_VERSION"), PREVIOUS_PRODUCER).unwrap();
    let future = reader_version_for(&reader, &reader).unwrap();
    for (producer, schema, expected) in [
        ("unknown".to_string(), 3, "MCP_STATE_TAMPERED"),
        (future, 3, "MCP_STATE_TAMPERED"),
        (
            format!("{PREVIOUS_PRODUCER}-invalid"),
            3,
            "MCP_STATE_TAMPERED",
        ),
        ("0.1.5".to_string(), 3, "MCP_STATE_TAMPERED"),
        (PREVIOUS_PRODUCER.to_string(), 4, "MCP_STATE_RESTART"),
    ] {
        let dir = Temp::new();
        retained_phase(&dir.0, "paused");
        let path = checkpoint(&dir.0, 1);
        let mut checkpoint = read(&path);
        checkpoint["producer_version"] = json!(producer);
        checkpoint["schema_version"] = json!(schema);
        write(&path, &checkpoint);
        reject(upgraded(), &dir.0, scout(), expected);
    }
}

#[test]
fn foreign_owner_must_still_match_locked_inventory() {
    let dir = Temp::new();
    retained_phase(&dir.0, "paused");
    let path = checkpoint(&dir.0, 1);
    let mut checkpoint = read(&path);
    let owner = dir.0.join("different-inventory.json");
    checkpoint["session"]["inventory_owner"] = json!(owner);
    let mut binding = serde_json::to_vec(&(
        &checkpoint["request_sha256"],
        &checkpoint["created_at"],
        &checkpoint["pack"],
        &checkpoint["receipt"],
        &checkpoint["session"]["transport"],
        &checkpoint["session"]["predecessor_sha256"],
    ))
    .unwrap();
    if checkpoint["session"]["sparse_fieldset_fallback"] == true {
        binding.extend_from_slice(b"\0sparse-fieldset-fallback-v1");
    }
    binding.extend_from_slice(b"\0inventory-owner-v1\0");
    binding
        .extend_from_slice(&serde_json::to_vec(&checkpoint["session"]["inventory_owner"]).unwrap());
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v8" {
        binding.extend_from_slice(b"\0bounded-discovery-v8");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v6" {
        binding.extend_from_slice(b"\0bounded-discovery-v6");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v5" {
        binding.extend_from_slice(b"\0bounded-discovery-v5");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v4" {
        binding.extend_from_slice(b"\0bounded-discovery-v4");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v3" {
        binding.extend_from_slice(b"\0bounded-discovery-v3");
    }
    checkpoint["session"]["binding_sha256"] = json!(cqlmatic::sha256_hex(&binding));
    write(&path, &checkpoint);
    reject(upgraded(), &dir.0, scout(), "DISCOVERY_INVENTORY_OWNER");
}

fn standalone(path: &Path, args: &[String]) -> Value {
    let output = standalone_command(old(), path, args);
    assert!(
        matches!(output.status.code(), Some(0 | 2 | 3)) && !output.stdout.is_empty(),
        "{output:?}"
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn unowned_history(dir: &Path, phase: &str) -> Value {
    let mut history = retained_phase(dir, "paused");
    let request = read(&checkpoint(dir, 1))["request"].clone();
    let directory = dir.join("standalone");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.join("state.json");
    let pack = directory.join("pack.json");
    let receipt = directory.join("receipt.json");
    let request_path = directory.join("request.json");
    write(&request_path, &request);
    let prepared = standalone(
        &path,
        &[
            "--request".into(),
            request_path.to_str().unwrap().into(),
            "--pack".into(),
            pack.to_str().unwrap().into(),
            "--receipt".into(),
            receipt.to_str().unwrap().into(),
        ],
    );
    match phase {
        "needs-probes" => {}
        "paused" => {
            standalone(&path, &["--cancel".into()]);
        }
        "cancel-requested" => {
            let probe = prepared["probes"][0]["probe_id"].as_str().unwrap();
            standalone(&path, &["--dispatch".into(), probe.into()]);
            standalone(&path, &["--cancel".into()]);
        }
        "cleanup-pending" | "activation-blocked" | "activating" | "activated" | "failed" => {
            let probe = prepared["probes"][0]["probe_id"].as_str().unwrap();
            standalone(&path, &["--dispatch".into(), probe.into()]);
            let answer = directory.join("answer.json");
            write(
                &answer,
                &if phase == "cleanup-pending" {
                    json!({"result":[],"error":"Synthetic timeout"})
                } else {
                    json!({"result":[{"events":10}]})
                },
            );
            if phase == "failed" {
                write(&receipt, &json!({"synthetic":"occupied"}));
                fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let guard = (phase == "activation-blocked")
                .then(|| cqlmatic::storage::Writer::acquire(&pack).unwrap());
            let output = standalone(
                &path,
                &["--answer".into(), format!("{probe}={}", answer.display())],
            );
            assert_eq!(
                output["status"],
                if matches!(phase, "activating" | "activated") {
                    "complete"
                } else {
                    phase
                }
            );
            drop(guard);
            if phase == "activating" {
                let mut checkpoint = read(&path);
                checkpoint["status"] = json!(phase);
                checkpoint["pack_sha256"] = Value::Null;
                fs::remove_file(&receipt).unwrap();
                write(&path, &checkpoint);
            }
        }
        _ => unreachable!(),
    }
    let checkpoint = read(&path);
    assert_eq!(checkpoint["status"], phase);
    assert_eq!(checkpoint["producer_version"], PREVIOUS_PRODUCER);
    assert!(checkpoint["session"].get("inventory_owner").is_none());
    history["state_path"] = json!(path);
    history["pack_path"] = json!(pack);
    history["receipt_path"] = json!(receipt);
    history["status"] = json!(if phase == "activated" {
        "complete"
    } else {
        phase
    });
    history["answered"] = json!(checkpoint["answers"].as_object().unwrap().len());
    history
}

#[test]
fn selected_current_producer_preserves_dispatch_and_resume_transitions() {
    for phase in PHASES {
        for kind in ["dispatch-discovery", "resume-discovery"] {
            let dir = Temp::new();
            retained_phase(&dir.0, phase);
            if kind == "dispatch-discovery" {
                let raw = read(&checkpoint(&dir.0, 1));
                let request: cqlmatic::discovery::DiscoverRequest =
                    serde_json::from_value(raw["request"].clone()).unwrap();
                let probe = cqlmatic::discovery::frontier(&request, &Default::default())
                    .unwrap()
                    .remove(0);
                let action = json!({"kind":kind,"run_index":1,"probe_id":cqlmatic::discovery::probe_id(&request.environment.view, &probe)});
                if phase == "needs-probes" {
                    call(old(), &dir.0, action);
                    let raw = read(&checkpoint(&dir.0, 1));
                    assert_eq!(raw["session"]["attempts"].as_array().unwrap().len(), 1);
                    assert_eq!(raw["session"]["attempts"][0]["outcome"], "dispatched");
                } else {
                    let before = snapshot(&dir.0);
                    let output = command(old(), &dir.0, action);
                    unchanged(&before);
                    assert_eq!(output.status.code(), Some(2), "{phase}: {output:?}");
                }
            } else if matches!(phase, "cancel-requested" | "cleanup-pending") {
                reject(
                    old(),
                    &dir.0,
                    json!({"kind":kind,"run_index":1}),
                    "DISCOVERY_CLEANUP_PENDING",
                );
            } else {
                let result = call(old(), &dir.0, json!({"kind":kind,"run_index":1}));
                let expected = match phase {
                    "paused" => "needs-probes",
                    "activating" | "activated" => "complete",
                    _ => phase,
                };
                assert_eq!(result["action"]["relay"]["status"], expected, "{phase}");
            }
        }
    }
}

#[test]
fn standalone_controls_keep_producer_pin_and_inventory_ownership() {
    let dir = Temp::new();
    let history = unowned_history(&dir.0, "paused");
    let path = PathBuf::from(history["state_path"].as_str().unwrap());
    let mut inventory = read(&state(&dir.0));
    inventory["discovery_runs"][1] = history;
    write(&state(&dir.0), &inventory);
    reject(upgraded(), &dir.0, scout(), "MCP_STATE_PRODUCER");
    let before = snapshot(&dir.0);
    let output = cli_support::binary_in(upgraded(), &dir.0)
        .args(["env", "discover", "--mcp", "--state"])
        .arg(&path)
        .arg("--resume")
        .output()
        .unwrap();
    unchanged(&before);
    assert_eq!(output.status.code(), Some(2));
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], "MCP_STATE_PRODUCER");
    let resumed = standalone(&path, &["--resume".into()]);
    assert_eq!(resumed["status"], "needs-probes");
    standalone(
        &path,
        &[
            "--dispatch".into(),
            resumed["probes"][0]["probe_id"].as_str().unwrap().into(),
        ],
    );
    assert_eq!(
        read(&path)["session"]["attempts"][0]["outcome"],
        "dispatched"
    );

    let owned = Temp::new();
    retained_phase(&owned.0, "paused");
    let before = snapshot(&owned.0);
    let output = standalone_command(old(), &checkpoint(&owned.0, 1), &["--resume"]);
    unchanged(&before);
    assert_eq!(output.status.code(), Some(2));
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], "DISCOVERY_INVENTORY_OWNER");
}
