#[path = "support/cli.rs"]
mod cli_support;

use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cqlmatic-import-validation-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let input = root.join("input");
        fs::create_dir(&input).unwrap();
        for file in ["sources.jsonl", "fields.jsonl", "provenance.jsonl"] {
            fs::copy(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("examples/legacy-observation")
                    .join(file),
                input.join(file),
            )
            .unwrap();
        }
        Self(root)
    }

    fn input(&self) -> PathBuf {
        self.0.join("input")
    }

    fn edit(&self, file: &str, edit: impl FnOnce(&mut Value)) {
        let path = self.input().join(format!("{file}.jsonl"));
        let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        edit(&mut value);
        fs::write(path, format!("\n\n{value}\n")).unwrap();
    }

    fn command(&self) -> Command {
        let mut command = cli_support::command_in(&self.0);
        command
            .args(["env", "import", "--from"])
            .arg(self.input())
            .arg("--environment")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/environment.json"));
        command
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn checked(output: Output) -> Value {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn check_reports_independent_physical_locations_without_writes() {
    let fixture = Fixture::new();
    fixture.edit("sources", |value| {
        value["inventory_status"] = json!("inventoried-typo")
    });
    fixture.edit("fields", |value| {
        value["coverage"]["extra"] = json!(true);
        value["data_type"] = json!(false);
    });
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert_eq!(report["status"], "invalid");
    assert_eq!(report["error_count"], 3);
    let issues = report["issues"].as_array().unwrap();
    for (file, property) in [
        ("sources.jsonl", "/inventory_status"),
        ("fields.jsonl", "/coverage/extra"),
        ("fields.jsonl", "/data_type"),
    ] {
        assert!(
            issues.iter().any(|issue| {
                issue["file"] == file && issue["line"] == 3 && issue["property"] == property
            }),
            "{report}"
        );
    }
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
}

#[test]
fn ordinary_import_summarizes_issues_and_preserves_the_destination() {
    let fixture = Fixture::new();
    fixture.edit("sources", |value| value["extra"] = json!(null));
    fixture.edit("fields", |value| {
        value["extension"] = json!(["secret-value"])
    });
    let out = fixture.0.join("saved.json");
    fs::write(&out, b"existing user data").unwrap();
    let output = fixture
        .command()
        .arg("--out")
        .arg(&out)
        .arg("--replace")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("sources.jsonl") && message.contains("fields.jsonl"));
    assert!(!message.contains("secret-value"));
    assert_eq!(fs::read(&out).unwrap(), b"existing user data");
    assert!(!fixture.0.join(".saved.json.lock").exists());
}

#[test]
fn repair_is_a_fresh_review_copy_with_a_lossless_manifest() {
    let fixture = Fixture::new();
    let path = fixture.input().join("fields.jsonl");
    let original = String::from_utf8(fs::read(&path).unwrap()).unwrap();
    let changed = original.trim_end().strip_suffix('}').unwrap();
    let changed = format!(
        "\n{changed},\"extension\":{{\"n\":123456789012345678901234567890,\"v\":[null,1.2300]}}}}\n"
    );
    fs::write(&path, &changed).unwrap();
    let out = fixture.0.join("review-copy");
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let normalized: Value =
        serde_json::from_slice(&fs::read(out.join("fields.jsonl")).unwrap()).unwrap();
    assert!(normalized.get("extension").is_none());
    let manifest_bytes = fs::read(out.join("repair-manifest.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let file = manifest["original_files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["file"] == "fields.jsonl")
        .unwrap();
    assert_eq!(file["bytes"], changed);
    assert_eq!(manifest["changes"][0]["property"], "/extension");
    assert_eq!(manifest["changes"][0]["line"], 2);
    let text = String::from_utf8(manifest_bytes).unwrap();
    assert!(text.contains("123456789012345678901234567890"));
    assert!(text.contains("1.2300"));
    assert_eq!(fs::read(&path).unwrap(), changed.as_bytes());
    assert!(!out.join("active.json").exists());
    let second = fixture
        .command()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(2));
}

#[test]
fn preserving_extensions_requires_each_exact_path_and_keeps_values_out_of_the_pack() {
    let fixture = Fixture::new();
    fixture.edit("fields", |value| {
        value["extension"] = json!({"private_marker":"only-in-receipt"})
    });
    let out = fixture.0.join("preserved");
    let denied = fixture
        .command()
        .args(["--unknown-properties", "preserve", "--repair-out"])
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(2));
    assert!(!out.exists());
    let output = fixture
        .command()
        .args([
            "--unknown-properties",
            "preserve",
            "--unknown-property",
            "fields/extension",
            "--repair-out",
        ])
        .arg(&out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("only-in-receipt"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("only-in-receipt"));
    let pack = cqlmatic::storage::read_pack(&out.join("pack.json")).unwrap();
    assert!(pack.data.fields[0].get("extension").is_none());
    assert!(
        !fs::read_to_string(out.join("pack.json"))
            .unwrap()
            .contains("only-in-receipt")
    );
    assert!(
        fs::read_to_string(out.join("preservation-receipt.json"))
            .unwrap()
            .contains("only-in-receipt")
    );
}

#[test]
fn check_handles_missing_files_utf8_json_and_optional_records_independently() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.input().join("sources.jsonl")).unwrap();
    fs::write(fixture.input().join("fields.jsonl"), b"\n\n{broken json}\n").unwrap();
    fs::write(fixture.input().join("provenance.jsonl"), b"\n\n\xff\n").unwrap();
    fs::write(
        fixture.input().join("values.jsonl"),
        "{\"id\":null,\"value\":{}}\n",
    )
    .unwrap();
    fs::write(
        fixture.input().join("annotations.jsonl"),
        "{\"source_id\":null,\"reviewed_at\":false,\"notes\":[]}\n",
    )
    .unwrap();
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert_eq!(
        report["input_directory"],
        fixture.input().to_string_lossy().as_ref()
    );
    let issues = report["issues"].as_array().unwrap();
    for file in [
        "sources.jsonl",
        "fields.jsonl",
        "provenance.jsonl",
        "values.jsonl",
        "annotations.jsonl",
    ] {
        assert!(issues.iter().any(|issue| issue["file"] == file), "{report}");
    }
    assert!(
        issues
            .iter()
            .any(|issue| issue["code"] == "PACK_UTF8" && issue["line"] == 3)
    );
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
}

#[test]
fn duplicate_keys_are_rejected_even_inside_an_unknown_extension() {
    let fixture = Fixture::new();
    let path = fixture.input().join("fields.jsonl");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        format!(
            "{},\"extension\":{{\"a\":1,\"a\":2}}}}\n",
            original.trim_end().strip_suffix('}').unwrap()
        ),
    )
    .unwrap();
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert_eq!(report["error_count"], 1);
    assert_eq!(report["issues"][0]["code"], "IMPORT_DUPLICATE_KEY");
    assert_eq!(report["issues"][0]["property"], "/extension/a");
    let out = fixture.0.join("repair");
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!out.exists());
    assert!(!fixture.0.join(".repair.lock").exists());
}

#[test]
fn malformed_upstream_records_do_not_create_dangling_reference_noise() {
    let fixture = Fixture::new();
    fs::write(fixture.input().join("sources.jsonl"), "\n{bad}\n").unwrap();
    fixture.edit("fields", |value| value["data_type"] = json!(false));
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert_eq!(report["error_count"], 2, "{report}");
}

#[test]
fn broken_links_and_duplicate_ids_remain_errors_during_preservation() {
    let fixture = Fixture::new();
    fixture.edit("fields", |value| {
        value["source_id"] = json!("env:source:missing");
        value["extension"] = json!(true);
    });
    let field = fs::read_to_string(fixture.input().join("fields.jsonl")).unwrap();
    let mut second: Value = serde_json::from_str(&field).unwrap();
    second["path"] = json!("other");
    fs::write(
        fixture.input().join("fields.jsonl"),
        format!("{field}{second}\n"),
    )
    .unwrap();
    let out = fixture.0.join("preserved");
    let output = fixture
        .command()
        .args([
            "--unknown-properties",
            "preserve",
            "--unknown-property",
            "fields/extension",
            "--repair-out",
        ])
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    let message = error["message"].as_str().unwrap();
    assert!(
        message.contains("/source_id") && message.contains("unique record ID"),
        "{error}"
    );
    assert!(!out.exists());
}

#[test]
fn nested_unknowns_are_removed_but_invalid_known_values_are_never_repaired() {
    let fixture = Fixture::new();
    fixture.edit("fields", |value| {
        value["coverage"]["upstream"] = json!({"nested":[null,1]});
        value["coverage"]["rate"] = json!(1.1);
    });
    let out = fixture.0.join("repair");
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!out.exists());
    fixture.edit("fields", |value| value["coverage"]["rate"] = json!(0.5));
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let pack = cqlmatic::storage::read_pack(&out.join("pack.json")).unwrap();
    assert_eq!(pack.data.fields[0]["coverage"]["rate"], 0.5);
    assert!(pack.data.fields[0]["coverage"].get("upstream").is_none());
    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("repair-manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["changes"][0]["property"], "/coverage/upstream");
}

#[test]
fn check_and_repair_never_change_selector_restrictions() {
    let fixture = Fixture::new();
    fixture.edit("sources", |value| {
        value["selectors"]["repo"] = json!("alpha,beta");
        value["selectors"]["event_family"] = json!("Process");
        value["extension"] = json!(null);
    });
    let out = fixture.0.join("repair");
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        response["validation"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["code"] == "IMPORT_SELECTOR"
                && issue["property"] == "/selectors/repo")
    );
    let pack = cqlmatic::storage::read_pack(&out.join("pack.json")).unwrap();
    assert_eq!(pack.data.sources[0]["selectors"]["repo"], "alpha,beta");
    assert_eq!(pack.data.sources[0]["selectors"]["event_family"], "Process");
    fixture.edit("sources", |value| {
        value["selectors"]["event_family"] = json!("  ")
    });
    let denied = fixture
        .command()
        .arg("--repair-out")
        .arg(fixture.0.join("denied"))
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(2));
    assert!(!fixture.0.join("denied").exists());
}

#[test]
fn check_accepts_a_clean_nested_directory_without_an_identity_or_any_writes() {
    let fixture = Fixture::new();
    let nested = fixture.input().join("environment");
    fs::create_dir(&nested).unwrap();
    for file in ["sources.jsonl", "fields.jsonl", "provenance.jsonl"] {
        fs::rename(fixture.input().join(file), nested.join(file)).unwrap();
    }
    let output = cli_support::command_in(&fixture.0)
        .args(["env", "import", "--from"])
        .arg(fixture.input())
        .arg("--check")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "records-valid");
    assert_eq!(report["validation_scope"], "records");
    assert_eq!(report["environment_required_for_import"], true);
    assert_eq!(report["input_directory"], nested.to_string_lossy().as_ref());
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
}

#[test]
fn check_conflicts_with_each_destination_flag() {
    let fixture = Fixture::new();
    for flag in ["--out", "--repair-out"] {
        let output = fixture
            .command()
            .args(["--check", flag])
            .arg(fixture.0.join("destination"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(!fixture.0.join("destination").exists());
    }
}

#[test]
fn repair_refuses_overlapping_paths_and_ordinary_import_protects_original_files() {
    let fixture = Fixture::new();
    let input = fixture.input();
    let out = input.join("repair");
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!out.exists());
    let original = fs::read(input.join("fields.jsonl")).unwrap();
    let output = fixture
        .command()
        .arg("--out")
        .arg(input.join("fields.jsonl"))
        .arg("--replace")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read(input.join("fields.jsonl")).unwrap(), original);
    assert!(!input.join(".fields.jsonl.lock").exists());
}

#[test]
fn preservation_preflight_requires_all_paths_and_creates_nothing() {
    let fixture = Fixture::new();
    fixture.edit("fields", |value| {
        value["extra_one"] = json!(null);
        value["extra_two"] = json!("private-marker");
    });
    let args = [
        "--check",
        "--unknown-properties",
        "preserve",
        "--unknown-property",
        "fields/extra_one",
    ];
    let report = checked(fixture.command().args(args).output().unwrap());
    assert_eq!(report["error_count"], 1);
    let output = fixture
        .command()
        .args(args)
        .args(["--unknown-property", "fields/extra_two"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private-marker"));
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
}

#[test]
fn bounded_diagnostics_report_omitted_issue_and_path_counts() {
    let fixture = Fixture::new();
    fixture.edit("fields", |value| {
        for index in 0..205 {
            value[format!("extension_{index:03}")] = json!("private-marker");
        }
    });
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert_eq!(report["error_count"], 205);
    assert_eq!(report["issues"].as_array().unwrap().len(), 100);
    assert_eq!(report["omitted_issues"], 105);
    assert_eq!(report["unknown_properties"].as_array().unwrap().len(), 100);
    assert_eq!(report["omitted_unknown_properties"], 105);
    assert!(!report.to_string().contains("private-marker"));
}

#[test]
fn normalized_control_and_preserved_pack_produce_the_same_checker_result() {
    let fixture = Fixture::new();
    let control = fixture.0.join("control.json");
    assert!(
        fixture
            .command()
            .arg("--out")
            .arg(&control)
            .output()
            .unwrap()
            .status
            .success()
    );
    let extended = fixture.0.join("extended.json");
    let mut pack = cqlmatic::storage::read_pack(&control).unwrap();
    pack.data.fields[0]["event_mapping"] = json!(["SyntheticEvent"]);
    pack.content_digest = pack.digest().unwrap();
    fs::write(&extended, serde_json::to_vec_pretty(&pack).unwrap()).unwrap();
    let out = fixture.0.join("preserved");
    let output = cli_support::command_in(&fixture.0)
        .args(["env", "import", "--from"])
        .arg(&extended)
        .args([
            "--unknown-properties",
            "preserve",
            "--unknown-property",
            "fields/event_mapping",
            "--repair-out",
        ])
        .arg(&out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let check = |pack: &Path| {
        let output = cli_support::command_in(&fixture.0)
            .args([
                "check",
                "#repo=example_repo | user=* | count()",
                "--json",
                "--require-observed",
                "--pack",
            ])
            .arg(pack)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert_eq!(check(&control), check(&out.join("pack.json")));
}

#[test]
fn native_digest_precedes_record_errors_and_is_preserved_by_repair() {
    let fixture = Fixture::new();
    let native = fixture.0.join("native.json");
    assert!(
        fixture
            .command()
            .arg("--out")
            .arg(&native)
            .output()
            .unwrap()
            .status
            .success()
    );
    let mut pack = cqlmatic::storage::read_pack(&native).unwrap();
    pack.data.fields[0]["extension"] = json!("private-marker");
    fs::write(&native, serde_json::to_vec_pretty(&pack).unwrap()).unwrap();
    let native_import = || {
        let mut command = cli_support::command_in(&fixture.0);
        command.args(["env", "import", "--from"]).arg(&native);
        command
    };
    let out = fixture.0.join("repair");
    let output = native_import()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "PACK_DIGEST");
    assert!(!out.exists());
    pack.content_digest = pack.digest().unwrap();
    fs::write(&native, serde_json::to_vec_pretty(&pack).unwrap()).unwrap();
    let report = checked(native_import().arg("--check").output().unwrap());
    assert_eq!(report["issues"][0]["property"], "/data/fields/0/extension");
    let output = native_import()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let repaired = cqlmatic::storage::read_pack(&out.join("pack.json")).unwrap();
    assert!(repaired.data.fields[0].get("extension").is_none());
    assert_ne!(repaired.content_digest, pack.content_digest);
}

#[cfg(unix)]
#[test]
fn review_copies_use_protected_files_and_directory() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    fixture.edit("fields", |value| value["extension"] = json!(true));
    let out = fixture.0.join("repair");
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for entry in fs::read_dir(&out).unwrap() {
        assert_eq!(
            entry.unwrap().metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn selector_key_typos_require_manual_correction_in_both_copy_modes() {
    let fixture = Fixture::new();
    fixture.edit("sources", |value| {
        value["selectors"]["event_famly"] = json!("Process")
    });
    for preserve in [false, true] {
        let out = fixture
            .0
            .join(if preserve { "preserved" } else { "repair" });
        let mut command = fixture.command();
        command.arg("--repair-out").arg(&out);
        if preserve {
            command.args([
                "--unknown-properties",
                "preserve",
                "--unknown-property",
                "sources/selectors/event_famly",
            ]);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(!out.exists());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert!(error["message"].as_str().unwrap().contains("broaden"));
    }
}

#[test]
fn malformed_source_metadata_does_not_hide_invalid_selectors() {
    let fixture = Fixture::new();
    fixture.edit("sources", |value| {
        value["description"] = json!(false);
        value["selectors"]["repo"] = json!("  ");
    });
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert_eq!(report["error_count"], 2);
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["property"] == "/selectors/repo")
    );
}

#[test]
fn capped_preservation_reports_keep_known_errors_visible() {
    let fixture = Fixture::new();
    fixture.edit("fields", |value| {
        for index in 0..150 {
            value[format!("extra_{index}")] = json!(true);
        }
        value["data_type"] = json!(false);
    });
    fs::remove_file(fixture.input().join("provenance.jsonl")).unwrap();
    let report = checked(
        fixture
            .command()
            .args(["--check", "--unknown-properties", "preserve"])
            .output()
            .unwrap(),
    );
    assert_eq!(report["error_count"], 2, "{report}");
    let errors: Vec<_> = report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|issue| issue["severity"] == "error")
        .collect();
    assert_eq!(errors.len(), 2, "{report}");
    assert!(errors.iter().any(|issue| issue["property"] == "/data_type"));
    assert!(
        errors
            .iter()
            .any(|issue| issue["file"] == "provenance.jsonl")
    );
}

#[test]
fn dropped_file_errors_and_duplicate_rows_do_not_cascade_into_references_or_proof() {
    let fixture = Fixture::new();
    fixture.edit("sources", |value| {
        value["evidence"]["measured_fields"] = json!(["user"])
    });
    let field: Value =
        serde_json::from_slice(&fs::read(fixture.input().join("fields.jsonl")).unwrap()).unwrap();
    let mut lines = String::new();
    for index in 0..150 {
        let mut row = field.clone();
        row["id"] = json!(format!("env:field:example_repo:field_{index}"));
        row["path"] = json!(format!("field_{index}"));
        row["data_type"] = json!(false);
        lines.push_str(&format!("{row}\n"));
    }
    fs::write(fixture.input().join("fields.jsonl"), lines).unwrap();
    fs::remove_file(fixture.input().join("provenance.jsonl")).unwrap();
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert_eq!(report["error_count"], 151, "{report}");
    let duplicate = Fixture::new();
    duplicate.edit("sources", |value| {
        value["evidence"]["measured_fields"] = json!(["user"])
    });
    let path = duplicate.input().join("provenance.jsonl");
    let raw = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        format!(
            "{},\"coverage_status\":\"complete\"}}",
            raw.trim_end().strip_suffix('}').unwrap()
        ),
    )
    .unwrap();
    let report = checked(duplicate.command().arg("--check").output().unwrap());
    assert_eq!(report["error_count"], 1, "{report}");
    assert_eq!(report["issues"][0]["code"], "IMPORT_DUPLICATE_KEY");
}

#[test]
fn known_numbers_cannot_be_rounded_and_unknown_numeric_lexemes_are_lossless() {
    let fixture = Fixture::new();
    let path = fixture.input().join("fields.jsonl");
    let raw = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        format!(
            "{},\"extension\":{{\"n\":1e999,\"p\":0.123456789012345678901234567890}}}}",
            raw.trim_end().strip_suffix('}').unwrap()
        ),
    )
    .unwrap();
    let out = fixture.0.join("repair");
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let manifest = fs::read_to_string(out.join("repair-manifest.json")).unwrap();
    assert!(manifest.contains("\"n\":1e999"));
    assert!(manifest.contains("0.123456789012345678901234567890"));
    let values = "{\"id\":\"env:value:precise\",\"field_id\":\"env:field:example_repo:user\",\"value_kind\":\"numeric\",\"vocabulary\":\"sampled\",\"evidence_kind\":\"observed\",\"provenance_ids\":[\"prov:example-observation\"],\"value\":18446744073709551617}";
    fs::write(fixture.input().join("values.jsonl"), values).unwrap();
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["file"] == "values.jsonl"
                && issue["property"] == "/value"
                && issue["code"] == "IMPORT_NUMBER")
    );
}

#[test]
fn unknown_paths_that_cannot_be_displayed_exactly_require_manual_correction() {
    let fixture = Fixture::new();
    fixture.edit("fields", |value| value["x".repeat(241)] = json!(true));
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(fixture.0.join("repair"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!fixture.0.join("repair").exists());
}

#[test]
fn native_check_failures_use_the_shared_bounded_issue_contract() {
    let fixture = Fixture::new();
    let native = fixture.0.join("bad.json");
    fs::write(&native, "{").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_cqlmatic"))
        .args(["env", "import", "--from"])
        .arg(&native)
        .arg("--check")
        .output()
        .unwrap();
    let report = checked(output);
    assert_eq!(report["validation_scope"], "pack");
    let issue = &report["issues"][0];
    assert_eq!(issue["file"], "bad.json");
    assert_eq!(issue["code"], "PACK_JSON");
    assert!(issue["expected"].is_string());
    assert!(issue["remedy"].is_string());
}

#[test]
fn invalid_utf8_on_one_line_does_not_hide_other_record_errors_in_the_file() {
    let fixture = Fixture::new();
    fixture.edit("fields", |value| value["extra"] = json!(true));
    let path = fixture.input().join("fields.jsonl");
    let mut bytes = vec![0xff, b'\n'];
    bytes.extend(fs::read(&path).unwrap());
    fs::write(path, bytes).unwrap();
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert_eq!(report["error_count"], 2, "{report}");
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["code"] == "IMPORT_UNKNOWN_PROPERTY" && issue["line"] == 4)
    );
}

#[test]
fn invalid_measurement_shapes_do_not_create_derived_proof_errors() {
    let fixture = Fixture::new();
    fixture.edit("sources", |value| {
        value["evidence"]["measured_fields"] = json!(["user"]);
        value["evidence"]["observed"] = json!("wrong-shape");
    });
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert_eq!(report["error_count"], 1, "{report}");
    assert_eq!(report["issues"][0]["property"], "/evidence/observed");
}

#[cfg(unix)]
#[test]
fn resolved_legacy_subdirectories_and_dangling_outputs_cannot_be_clobbered() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let wrapper = fixture.0.join("wrapper");
    fs::create_dir(&wrapper).unwrap();
    symlink(fixture.input(), wrapper.join("environment")).unwrap();
    let out = fixture.input().join("repair");
    let output = Command::new(env!("CARGO_BIN_EXE_cqlmatic"))
        .args(["env", "import", "--from"])
        .arg(&wrapper)
        .arg("--environment")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/environment.json"))
        .arg("--repair-out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!out.exists());
    let dangling = fixture.0.join("dangling");
    symlink(fixture.0.join("missing"), &dangling).unwrap();
    let output = fixture
        .command()
        .arg("--repair-out")
        .arg(&dangling)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        fs::symlink_metadata(dangling)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!fixture.0.join(".dangling.lock").exists());
    symlink(
        fixture.0.join("missing-values"),
        fixture.input().join("values.jsonl"),
    )
    .unwrap();
    let report = checked(fixture.command().arg("--check").output().unwrap());
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["file"] == "values.jsonl")
    );
}
