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
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-inspect-paging-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_dir(&path);
        Self(path)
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

    fn ok_json(&self, args: &[&str]) -> Value {
        let output = self.binary().args(args).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "expected exit 0 for {args:?}, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "unexpected stderr for {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn fail(&self, args: &[&str]) -> (i32, String) {
        let output = self.binary().args(args).output().unwrap();
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private_dir(path: &Path) {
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

fn build_pack(field_count: usize, with_values: bool, marker: &str) -> Pack {
    let scope = Scope {
        repo: Some("wide_source".into()),
        ..Scope::default()
    };
    let source_id = discovery::source_id(&scope);
    let date = "2026-01-02T00:00:00Z";
    let mut fields = Vec::with_capacity(field_count);
    // Insert fields in scrambled order to prove deterministic paging order.
    for i in (0..field_count).rev() {
        let path = format!("field_{i:04}");
        fields.push(json!({
            "id": format!("env:field:wide:{path}"),
            "source_id": source_id,
            "path": path,
            "data_type": "string",
            "is_tag": false,
            "evidence_kind": "observed",
            "coverage": {"observed": true},
            "provenance_ids": ["prov:wide"]
        }));
    }
    let mut values = Vec::new();
    if with_values && field_count >= 106 {
        for (idx, field_idx) in [0usize, 0, 105].into_iter().enumerate() {
            values.push(json!({
                "id": format!("env:value:wide:{idx}"),
                "field_id": format!("env:field:wide:field_{field_idx:04}"),
                "value_kind": "sample",
                "vocabulary": "sampled",
                "evidence_kind": "observed",
                "provenance_ids": ["prov:wide"],
                "value": format!("{marker}-{idx}")
            }));
        }
    }
    Pack::new(
        environment(),
        date.into(),
        PackData {
            sources: vec![json!({
                "id": source_id,
                "kind": "repo",
                "name": format!("wide_source_{marker}"),
                "selectors": {"repo": "wide_source"},
                "inventory_status": "observed-only",
                "evidence": {"observed": true},
                "provenance_ids": ["prov:wide"]
            })],
            fields,
            values,
            provenance: vec![json!({
                "id": "prov:wide",
                "source_type": "ngsiem-api",
                "canonical_source": format!("Synthetic wide source {marker}"),
                "retrieved_at": date,
                "redaction_status": "none",
                "coverage_status": "complete"
            })],
            annotations: vec![],
        },
    )
    .unwrap()
}

fn save_pack(path: &Path, pack: &Pack) {
    private_dir(path.parent().unwrap());
    Writer::acquire(path).unwrap().commit(pack).unwrap();
}

#[test]
fn env_inspect_field_filter_ignores_ascii_case_in_both_formats() {
    let temp = Temp::new();
    let path = temp.0.join("pack.json");
    save_pack(&path, &build_pack(2, false, "case"));

    for (format, pointer) in [(&[][..], "/fields"), (&["--full"][..], "/data/fields")] {
        for filter in ["field_0001", "FIELD_0001", "Ld_0001"] {
            let mut args = vec!["env", "inspect", path.to_str().unwrap(), "--field", filter];
            args.extend_from_slice(format);
            let result = temp.ok_json(&args);
            let fields = result.pointer(pointer).unwrap().as_array().unwrap();
            assert_eq!(fields.len(), 1, "{filter}: {result}");
            assert_eq!(fields[0]["path"], "field_0001");
        }
    }
}

#[test]
fn env_inspect_limit_200_teaches_working_full_and_offset_commands() {
    let temp = Temp::new();
    let pack = build_pack(121, false, "a");
    let path = temp.0.join("pack.json");
    save_pack(&path, &pack);
    let file = path.to_str().unwrap();

    for bad_limit in ["0", "200", "5000"] {
        let (code, stderr) = temp.fail(&[
            "env",
            "inspect",
            file,
            "--source",
            "wide_source",
            "--limit",
            bad_limit,
        ]);
        assert_eq!(code, 2, "limit={bad_limit}: {stderr}");
        assert!(stderr.contains("1..=100"), "limit={bad_limit}: {stderr}");
        assert!(
            stderr.contains("env inspect --source <id> --full"),
            "limit={bad_limit}: {stderr}"
        );
        assert!(stderr.contains("--offset"), "limit={bad_limit}: {stderr}");
        assert!(
            stderr.contains("--continuation"),
            "limit={bad_limit}: {stderr}"
        );
        assert!(stderr.contains("data.*"), "limit={bad_limit}: {stderr}");
    }
}

#[test]
fn env_inspect_pages_100_101_121_and_2039_fields_with_stable_order_and_exact_full_export() {
    let temp = Temp::new();
    let source_id = discovery::source_id(&Scope {
        repo: Some("wide_source".into()),
        ..Scope::default()
    });

    for count in [100usize, 101, 121, 2_039] {
        let pack = build_pack(count, false, &format!("n{count}"));
        let path = temp.0.join(format!("pack-{count}.json"));
        save_pack(&path, &pack);
        let file = path.to_str().unwrap();

        // Walk all compact pages using --limit 100 and --offset / --continuation.
        let mut seen = Vec::new();
        let mut offset = 0usize;
        let mut continuation: Option<String> = None;
        let mut pages = 0usize;
        loop {
            pages += 1;
            let offset_text = offset.to_string();
            let mut args = vec![
                "env",
                "inspect",
                file,
                "--source",
                source_id.as_str(),
                "--limit",
                "100",
                "--offset",
                offset_text.as_str(),
            ];
            if let Some(token) = continuation.as_deref() {
                args.extend(["--continuation", token]);
            }
            let page = temp.ok_json(&args);
            assert!(
                page.get("content_digest").is_none(),
                "filtered page must never carry content_digest: {page}"
            );
            assert_eq!(page["source_pack_digest"], pack.content_digest);
            assert_eq!(page["matched_sources"], 1);
            assert_eq!(page["matched_fields"], count);
            assert_eq!(page["offset"], offset);
            assert_eq!(page["limit"], 100);
            let rows = page["fields"].as_array().unwrap();
            assert_eq!(page["omitted_fields"], count - rows.len());
            for row in rows {
                seen.push(row["path"].as_str().unwrap().to_string());
            }

            if let Some(next) = page["next_offset"].as_u64() {
                assert!(page["remaining_fields"].as_u64().unwrap() > 0);
                let hint = page["next_action"].as_str().unwrap();
                assert!(hint.contains("--full"), "{hint}");
                assert!(hint.contains("--offset"), "{hint}");
                assert!(hint.contains("data.fields"), "{hint}");
                offset = next as usize;
                continuation = Some(page["continuation"].as_str().unwrap().to_string());
            } else {
                assert!(page["continuation"].is_null());
                assert_eq!(page["remaining_fields"], 0);
                assert!(page.get("next_action").is_none(), "{page}");
                break;
            }
        }
        assert_eq!(pages, count.div_ceil(100), "count={count}");
        assert_eq!(seen.len(), count, "count={count}");
        let expected: Vec<String> = (0..count).map(|i| format!("field_{i:04}")).collect();
        assert_eq!(seen, expected, "stable ascending order for count={count}");

        // Filtered --full returns all records in data.* layout with no content_digest.
        let filtered_full =
            temp.ok_json(&["env", "inspect", file, "--source", &source_id, "--full"]);
        assert!(filtered_full.get("content_digest").is_none());
        assert_eq!(filtered_full["source_pack_digest"], pack.content_digest);
        assert_eq!(filtered_full["filtered"], true);
        assert_eq!(filtered_full["matched_fields"], count);
        assert_eq!(
            filtered_full["data"]["fields"].as_array().unwrap().len(),
            count
        );

        // Unfiltered --full preserves exact unmodified pack export including content_digest.
        let unfiltered_full = temp.ok_json(&["env", "inspect", file, "--full"]);
        assert_eq!(unfiltered_full, serde_json::to_value(&pack).unwrap());
    }
}

#[test]
fn env_inspect_changed_pack_changed_filter_and_incompatible_flags_are_rejected() {
    let temp = Temp::new();
    let pack_a = build_pack(121, false, "a");
    let pack_b = build_pack(121, false, "b");
    assert_ne!(pack_a.content_digest, pack_b.content_digest);

    let pack_path = temp.0.join("pack.json");
    save_pack(&pack_path, &pack_a);
    let file = pack_path.to_str().unwrap();

    // Also attach to a saved inventory to prove active-pack replacement forces restart too.
    let state_path = temp.0.join("state.json");
    let mut inv = InventoryState::new("2026-01-01T00:00:00Z").unwrap();
    inv.discovery_mode = DiscoveryMode::Quick;
    inv.confirm(
        environment(),
        TargetScope::SelectedSources,
        "Synthetic".into(),
        vec![Scope {
            repo: Some("wide_source".into()),
            ..Scope::default()
        }],
        "2026-01-01T00:00:00Z",
    )
    .unwrap();
    let ref_a = PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: file.into(),
        content_digest: pack_a.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-02T00:00:00Z".into(),
        discovery_run: None,
    };
    inv.packs.push(ref_a.clone());
    inv.active_pack = Some(ref_a);
    Writer::acquire(&state_path)
        .unwrap()
        .commit_bytes(&serde_json::to_vec(&inv).unwrap(), MAX_STATE_BYTES)
        .unwrap();
    let state_file = state_path.to_str().unwrap();

    let page1 = temp.ok_json(&[
        "env",
        "inspect",
        file,
        "--source",
        "wide_source",
        "--limit",
        "100",
    ]);
    let token = page1["continuation"].as_str().unwrap().to_string();

    // Missing --continuation for --offset > 0 is rejected.
    let (code, stderr) = temp.fail(&[
        "env",
        "inspect",
        file,
        "--source",
        "wide_source",
        "--offset",
        "100",
    ]);
    assert_eq!(code, 2);
    let err: Value = serde_json::from_slice(stderr.as_bytes()).unwrap();
    assert_eq!(err["code"], "CLI_INPUT");
    assert!(err["message"].as_str().unwrap().contains("--continuation"));

    // Changed filter with previous --continuation is rejected.
    let (code, stderr) = temp.fail(&[
        "env",
        "inspect",
        file,
        "--source",
        "wide_source",
        "--field",
        "field_00",
        "--offset",
        "100",
        "--continuation",
        &token,
    ]);
    assert_eq!(code, 2);
    let err: Value = serde_json::from_slice(stderr.as_bytes()).unwrap();
    assert_eq!(err["code"], "CLI_INPUT");
    assert!(err["message"].as_str().unwrap().contains("Filters"));

    // Malformed --continuation is rejected.
    let (code, stderr) = temp.fail(&[
        "env",
        "inspect",
        file,
        "--source",
        "wide_source",
        "--offset",
        "100",
        "--continuation",
        "bogus-token",
    ]);
    assert_eq!(code, 2);
    let err: Value = serde_json::from_slice(stderr.as_bytes()).unwrap();
    assert_eq!(err["code"], "CLI_INPUT");

    // Incompatible flags are rejected.
    for bad_args in [
        vec!["env", "inspect", file, "--summary", "--offset", "0"],
        vec![
            "env",
            "inspect",
            file,
            "--summary",
            "--continuation",
            &token,
        ],
        vec!["env", "inspect", file, "--full", "--offset", "0"],
        vec![
            "env",
            "inspect",
            file,
            "--full",
            "--source",
            "wide_source",
            "--offset",
            "0",
        ],
        vec!["env", "inspect", file, "--full", "--continuation", &token],
        vec!["env", "inspect", file, "--offset", "0"],
        vec!["env", "inspect", file, "--continuation", &token],
        vec![
            "env",
            "inspect",
            file,
            "--source",
            "wide_source",
            "--continuation",
            &token,
        ],
    ] {
        let (code, stderr) = temp.fail(&bad_args);
        assert_eq!(code, 2, "{bad_args:?}: {stderr}");
        let err: Value = serde_json::from_slice(stderr.as_bytes()).unwrap();
        assert_eq!(err["code"], "CLI_INPUT", "{bad_args:?}: {err}");
    }

    // Replace pack on disk (and update inventory active pack) -> continuation MUST fail and force restart.
    save_pack(&pack_path, &pack_b);
    let (code, stderr) = temp.fail(&[
        "env",
        "inspect",
        file,
        "--source",
        "wide_source",
        "--limit",
        "100",
        "--offset",
        "100",
        "--continuation",
        &token,
    ]);
    assert_eq!(code, 2);
    let err: Value = serde_json::from_slice(stderr.as_bytes()).unwrap();
    assert_eq!(err["code"], "CLI_INPUT");
    assert!(err["message"].as_str().unwrap().contains("Restart"));

    let ref_b = PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: file.into(),
        content_digest: pack_b.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-03T00:00:00Z".into(),
        discovery_run: None,
    };
    inv.packs.push(ref_b.clone());
    inv.active_pack = Some(ref_b);
    Writer::acquire(&state_path)
        .unwrap()
        .commit_bytes(&serde_json::to_vec(&inv).unwrap(), MAX_STATE_BYTES)
        .unwrap();
    let (code, stderr) = temp.fail(&[
        "env",
        "inspect",
        "--state",
        state_file,
        "--source",
        "wide_source",
        "--limit",
        "100",
        "--offset",
        "100",
        "--continuation",
        &token,
    ]);
    assert_eq!(code, 2);
    let err: Value = serde_json::from_slice(stderr.as_bytes()).unwrap();
    assert_eq!(err["code"], "CLI_INPUT");
    assert!(err["message"].as_str().unwrap().contains("Restart"));
}

#[test]
fn env_inspect_end_of_list_filter_misses_and_offset_independent_value_counts() {
    let temp = Temp::new();
    let pack = build_pack(121, true, "vals");
    let path = temp.0.join("pack.json");
    save_pack(&path, &pack);
    let file = path.to_str().unwrap();

    // Page 1: field_0000 has 2 values, field_0105 (on page 2) has 1 value -> matched_values == 3.
    let page1 = temp.ok_json(&[
        "env",
        "inspect",
        file,
        "--source",
        "wide_source",
        "--limit",
        "100",
        "--offset",
        "0",
    ]);
    assert_eq!(page1["matched_fields"], 121);
    assert_eq!(page1["matched_values"], 3);
    assert_eq!(page1["values"].as_array().unwrap().len(), 2);
    assert_eq!(page1["omitted_values"], 1);
    assert_eq!(page1["next_offset"], 100);
    let token = page1["continuation"].as_str().unwrap().to_string();

    // Page 2: returns field_0105's 1 value; matched_values stays 3 (independent of field offset).
    let page2 = temp.ok_json(&[
        "env",
        "inspect",
        file,
        "--source",
        "wide_source",
        "--limit",
        "100",
        "--offset",
        "100",
        "--continuation",
        &token,
    ]);
    assert_eq!(page2["fields"].as_array().unwrap().len(), 21);
    assert_eq!(page2["matched_fields"], 121);
    assert_eq!(page2["matched_values"], 3);
    assert_eq!(page2["values"].as_array().unwrap().len(), 1);
    assert_eq!(page2["omitted_values"], 2);
    assert_eq!(page2["remaining_fields"], 0);
    assert!(page2["next_offset"].is_null());
    assert!(page2["continuation"].is_null());

    // End-of-list offset (>= matched_fields) with valid continuation returns empty page cleanly
    // while keeping matched_values == 3 independent of field offset.
    let eol = temp.ok_json(&[
        "env",
        "inspect",
        file,
        "--source",
        "wide_source",
        "--limit",
        "100",
        "--offset",
        "200",
        "--continuation",
        &token,
    ]);
    assert_eq!(eol["fields"].as_array().unwrap().len(), 0);
    assert_eq!(eol["values"].as_array().unwrap().len(), 0);
    assert_eq!(eol["matched_fields"], 121);
    assert_eq!(eol["omitted_fields"], 121);
    assert_eq!(eol["matched_values"], 3);
    assert_eq!(eol["omitted_values"], 3);
    assert_eq!(eol["remaining_fields"], 0);
    assert!(eol["next_offset"].is_null());
    assert!(eol["continuation"].is_null());

    // Filter misses: missing source and absent field.
    for args in [
        vec!["env", "inspect", file, "--source", "no_such_source"],
        vec!["env", "inspect", file, "--field", "no_such_field"],
        vec![
            "env",
            "inspect",
            file,
            "--source",
            "wide_source",
            "--field",
            "no_such_field",
        ],
    ] {
        let miss = temp.ok_json(&args);
        assert!(miss.get("content_digest").is_none());
        assert_eq!(miss["source_pack_digest"], pack.content_digest);
        assert_eq!(miss["fields"].as_array().unwrap().len(), 0);
        assert_eq!(miss["values"].as_array().unwrap().len(), 0);
        assert_eq!(miss["matched_fields"], 0);
        assert_eq!(miss["matched_values"], 0);
        assert_eq!(miss["omitted_fields"], 0);
        assert_eq!(miss["omitted_values"], 0);
        assert_eq!(miss["remaining_fields"], 0);
        assert!(miss["next_offset"].is_null());
        assert!(miss["continuation"].is_null());
        assert!(miss.get("next_action").is_none(), "{miss}");
    }
}

/// Runs a command line that the program printed, the way a person pastes it into a shell.
fn paste(temp: &Temp, line: &str) -> Value {
    let program = env!("CARGO_BIN_EXE_cqlmatic");
    let mut shell = if cfg!(windows) {
        let mut shell = Command::new("powershell");
        shell.args(["-NoProfile", "-NonInteractive", "-Command"]);
        shell.arg(format!(
            "function cqlmatic {{ & '{program}' @args }}; {line}"
        ));
        shell
    } else {
        let mut shell = Command::new("sh");
        shell.arg("-c");
        shell.arg(format!("cqlmatic() {{ '{program}' \"$@\"; }}; {line}"));
        shell
    };
    for (key, value) in temp.binary().get_envs() {
        shell.env(key, value.unwrap_or_default());
    }
    let output = shell.output().unwrap();
    assert!(
        output.status.success(),
        "{line}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// The commands between backticks in a reply's next step.
fn printed_commands(page: &Value) -> Vec<String> {
    let hint = page["next_action"].as_str().unwrap();
    hint.split('`')
        .filter(|part| part.starts_with("cqlmatic "))
        .map(str::to_owned)
        .collect()
}

#[test]
fn env_inspect_prints_next_commands_that_read_the_same_map() {
    let temp = Temp::new();
    let pack = build_pack(121, true, "it's $HOME");
    let folder = temp.0.join("José's $HOME maps");
    let path = folder.join("other map.json");
    save_pack(&path, &pack);
    let file = path.to_str().unwrap();
    let mut inventory = InventoryState::new("2026-01-01T00:00:00Z").unwrap();
    inventory
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic".into(),
            vec![Scope {
                repo: Some("wide_source".into()),
                ..Scope::default()
            }],
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    let reference = PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: file.into(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-02T00:00:00Z".into(),
        discovery_run: None,
    };
    inventory.packs.push(reference.clone());
    inventory.active_pack = Some(reference);
    let state = folder.join("state.json");
    Writer::acquire(&state)
        .unwrap()
        .commit_bytes(&serde_json::to_vec(&inventory).unwrap(), MAX_STATE_BYTES)
        .unwrap();
    let state = state.to_str().unwrap();

    for input in [vec![file], vec!["--state", state]] {
        let mut args = vec!["env", "inspect"];
        args.extend(&input);
        args.extend(["--source", "wide_source_it's $HOME", "--limit", "50"]);
        let page = temp.ok_json(&args);
        let commands = printed_commands(&page);
        assert_eq!(commands.len(), 2, "{commands:?}");
        let next = paste(&temp, &commands[0]);
        assert_eq!(next["offset"], 50);
        assert_eq!(next["fields"][0]["path"], "field_0050");
        let full = paste(&temp, &commands[1]);
        assert_eq!(full["matched_fields"], 121);
        assert_eq!(full["source_pack_digest"], pack.content_digest);

        // A page that holds every field but not every value names the same map too.
        let mut args = vec!["env", "inspect"];
        args.extend(&input);
        args.extend([
            "--source",
            "wide_source_it's $HOME",
            "--field",
            "field_0000",
        ]);
        args.extend(["--limit", "1"]);
        let page = temp.ok_json(&args);
        assert_eq!(page["omitted_values"], 1);
        let commands = printed_commands(&page);
        assert_eq!(commands.len(), 1, "{commands:?}");
        let full = paste(&temp, &commands[0]);
        assert_eq!(full["data"]["values"].as_array().unwrap().len(), 2);
    }

    // Without a source filter, each printed command works alone too.
    let page = temp.ok_json(&["env", "inspect", file, "--field", "field"]);
    let commands = printed_commands(&page);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert_eq!(paste(&temp, &commands[0])["offset"], 20);
    let full = paste(&temp, &commands[1]);
    assert_eq!(full["matched_fields"], 121);
    assert_eq!(full["source_pack_digest"], pack.content_digest);
}

#[test]
fn env_inspect_finds_a_tag_by_the_name_a_query_uses() {
    let temp = Temp::new();
    let scope = Scope {
        repo: Some("wide_source".into()),
        ..Scope::default()
    };
    let source_id = discovery::source_id(&scope);
    let field = |id: &str, path: &str, is_tag: Value| {
        json!({
            "id": format!("env:field:{id}"), "source_id": source_id, "path": path, "data_type": "string",
            "is_tag": is_tag, "evidence_kind": "observed", "coverage": {"observed": true},
            "provenance_ids": ["prov:wide"]
        })
    };
    let mut pack = build_pack(0, false, "tags");
    pack.data.fields = vec![
        field("plain-type", "type", json!(false)),
        field("tag-type", "type", json!(true)),
        field("tag-kind", "event.kind", json!(true)),
        field("plain-kind", "other.event.kind", json!(false)),
        field("tag-old-name", "#event.dataset", json!(true)),
        field("unknown", "event.module", Value::Null),
        field("plain-with-sign", "issue#type", json!(false)),
        field("tag-with-sign", "issue#type", json!(true)),
    ];
    let pack = Pack::new(environment(), pack.created_at, pack.data).unwrap();
    let path = temp.0.join("pack.json");
    save_pack(&path, &pack);
    let file = path.to_str().unwrap();

    for (name, expected) in [
        ("#type", vec!["tag-type"]),
        ("#event.kind", vec!["tag-kind"]),
        ("#event.dataset", vec!["tag-old-name"]),
        // The map does not say whether this one is a tag, so it is shown with `is_tag` null.
        ("#event.module", vec!["unknown"]),
        ("#kind", vec![]),
        (
            "type",
            vec!["plain-type", "plain-with-sign", "tag-type", "tag-with-sign"],
        ),
        ("issue#type", vec!["plain-with-sign", "tag-with-sign"]),
        ("#issue#type", vec!["tag-with-sign"]),
        ("event.kind", vec!["plain-kind", "tag-kind"]),
    ] {
        let found = |rows: &Value| {
            let mut ids: Vec<String> = rows
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["id"].as_str().unwrap().replace("env:field:", ""))
                .collect();
            ids.sort();
            ids
        };
        let page = temp.ok_json(&["env", "inspect", file, "--field", name]);
        assert_eq!(found(&page["fields"]), expected, "{name}");
        let full = temp.ok_json(&["env", "inspect", file, "--field", name, "--full"]);
        assert_eq!(found(&full["data"]["fields"]), expected, "{name} --full");
    }
}

#[test]
fn env_inspect_summary_counts_the_fields_of_each_source() {
    let temp = Temp::new();
    let mut pack = build_pack(3, false, "counts");
    let mut second = pack.data.sources[0].clone();
    second["id"] = json!("env:repo:empty");
    second["name"] = json!("empty");
    second["selectors"] = json!({"repo": "empty"});
    let mut third = second.clone();
    third["id"] = json!("env:repo:small");
    third["name"] = json!("small");
    third["selectors"] = json!({"repo": "small"});
    pack.data.sources.extend([second, third]);
    let mut field = pack.data.fields[0].clone();
    field["id"] = json!("env:field:small:one");
    field["source_id"] = json!("env:repo:small");
    pack.data.fields.push(field);
    let pack = Pack::new(environment(), pack.created_at, pack.data).unwrap();
    let path = temp.0.join("pack.json");
    save_pack(&path, &pack);
    let summary = temp.ok_json(&["env", "inspect", path.to_str().unwrap(), "--summary"]);
    let counts: Vec<_> = summary["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (row["name"].as_str().unwrap(), row["field_count"].as_u64()))
        .collect();
    assert_eq!(counts.len(), 3);
    for expected in [
        ("wide_source_counts", Some(3)),
        ("empty", Some(0)),
        ("small", Some(1)),
    ] {
        assert!(counts.contains(&expected), "{counts:?}");
    }
    assert_eq!(summary["counts"]["fields"], 4);
}
