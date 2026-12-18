//! Parser review workflows: paged escaped flagged lines, bulk review lowering, exact snapshot
//! bindings, large-map workload, and provably surviving parser outputs.

use cqlmatic::{
    contracts::{Cloud, EnvironmentId, Scope},
    discovery,
    inventory::*,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

const AT: &str = "2026-01-02T00:00:00Z";
const START: &str = "2026-01-01T00:00:00Z";

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-parser-review-{}-{}",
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
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
    for variable in [
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
    ] {
        command.env(variable, dir);
    }
    command
}

fn run_raw(dir: &Path, action: Value, flags: &[&str]) -> Output {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let request = dir.join(format!(
        "request-{}.json",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(
        &request,
        serde_json::to_vec(&json!({"schema_version": 1, "action": action})).unwrap(),
    )
    .unwrap();
    cli(dir)
        .args(["env", "inventory", "--state"])
        .arg(dir.join("workflow/state.json"))
        .args(flags)
        .arg("--request")
        .arg(request)
        .output()
        .unwrap()
}

fn run_json(dir: &Path, action: Value, flags: &[&str]) -> Output {
    let mut full = vec!["--json"];
    full.extend_from_slice(flags);
    run_raw(dir, action, &full)
}

fn call_with(dir: &Path, action: Value, flags: &[&str]) -> Value {
    let output = run_json(dir, action, flags);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    if flags.contains(&"--brief") {
        assert!(output.stdout.len() <= 4096, "brief exceeded 4096 bytes");
    }
    serde_json::from_slice(&output.stdout).unwrap()
}

fn call(dir: &Path, action: Value) -> Value {
    call_with(dir, action, &[])
}

fn env_json() -> Value {
    json!({"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"})
}

fn confirm_sources(dir: &Path, expected: Value) -> Vec<String> {
    call(
        dir,
        json!({"kind": "set-discovery-mode", "mode": "quick", "quick_depth": "sources-only"}),
    );
    let reply = call(
        dir,
        json!({
            "kind": "confirm-target",
            "environment": env_json(),
            "scope": "selected-sources",
            "context": "Synthetic parser review test",
            "expected_sources": expected
        }),
    );
    reply["status"]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["source_id"].as_str().unwrap().to_owned())
        .collect()
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path.to_string_lossy().into_owned()
}

fn write_detail(dir: &Path, name: &str, id: &str, script: &str, tags: &[&str]) -> String {
    write_file(
        dir,
        name,
        &serde_json::to_vec_pretty(&json!({
            "resources": [{
                "id": id,
                "name": format!("Synthetic {id}"),
                "script": script,
                "fields_to_tag": tags
            }]
        }))
        .unwrap(),
    )
}

fn write_re_encoded(dir: &Path, name: &str, id: &str, script: &str, tags: &[&str]) -> String {
    let script_json = serde_json::to_string(script).unwrap();
    let tags_json = serde_json::to_string(tags).unwrap();
    let body = format!(
        r#"{{"meta":{{"reencoded":true}},"resources":[{{"fields_to_tag":{tags_json},"script":{script_json},"name":"Synthetic {id}","id":"{id}"}}]}}"#
    );
    write_file(dir, name, body.as_bytes())
}

fn import_parsers(dir: &Path, ids: &[&str], details: &[(&str, &str)]) -> Value {
    let page = write_file(
        dir,
        "catalog-page.json",
        &serde_json::to_vec(&json!({
            "resources": ids,
            "meta": {"pagination": {"offset": 0, "total": ids.len()}}
        }))
        .unwrap(),
    );
    let details_json: Vec<Value> = details
        .iter()
        .map(|(id, file)| json!({"parser_id": id, "result_file": file}))
        .collect();
    call(
        dir,
        json!({
            "kind": "import-parsers",
            "pages": [{"offset": 0, "limit": 100, "result_file": page}],
            "details": details_json,
            "retrieved_at": AT
        }),
    )
}

fn parser_sha(reply: &Value, id: &str) -> String {
    reply["status"]["parsers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id)
        .unwrap()["sha256"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn flagged_script(flagged_count: usize, trailing_field: &str) -> String {
    let mut lines = Vec::with_capacity(flagged_count + 2);
    lines.push("// Synthetic parser header".to_owned());
    for i in 0..flagged_count {
        lines.push(format!("| parseJson(prefix=\"p{i}.\")"));
    }
    lines.push(format!("| {trailing_field} := \"final\""));
    lines.join("\n")
}

fn make_state_with_parser(
    script: &str,
    tags: &[&str],
    bind: bool,
    review_all: bool,
) -> (InventoryState, String) {
    let mut state = InventoryState::new(AT).unwrap();
    let env = EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    };
    let scope = Scope {
        repo: Some("synthetic".into()),
        type_: Some("synthetic-type".into()),
        event: None,
    };
    state
        .confirm(
            env,
            TargetScope::SelectedSources,
            "Synthetic surviving test".into(),
            vec![scope.clone()],
            AT,
        )
        .unwrap();
    let source_id = discovery::source_id(&scope);
    let raw = serde_json::to_vec(&json!({
        "resources": [{
            "id": "synthetic-type",
            "name": "synthetic-type",
            "script": script,
            "fields_to_tag": tags
        }]
    }))
    .unwrap();
    let parser = parse_parser("synthetic-type", RawSnapshot::new(&raw, AT).unwrap()).unwrap();
    let page = ParserPage {
        offset: 0,
        limit: 100,
        snapshot: RawSnapshot::new(
            &serde_json::to_vec(&json!({
                "resources": ["synthetic-type"],
                "meta": {"pagination": {"offset": 0, "total": 1}}
            }))
            .unwrap(),
            AT,
        )
        .unwrap(),
    };
    state
        .import_parser_inventory(vec![page], vec![parser.clone()])
        .unwrap();
    if bind {
        let semantics = if review_all {
            parser
                .declarations
                .review_lines
                .iter()
                .map(|&line| SemanticReview {
                    line,
                    interpretation: "Reviewed synthetic parser line".into(),
                    evidence: "Inspected exact saved parser snapshot".into(),
                })
                .collect()
        } else {
            vec![]
        };
        let binding = ParserBinding::Parser {
            parser_id: parser.id.clone(),
            parser_sha256: parser.snapshot.sha256.clone(),
            reviewed_at: AT.into(),
            evidence: "Explicit synthetic source-to-parser binding".into(),
            semantics,
        };
        state.validate_binding(&binding).unwrap();
        state.set_binding(&source_id, binding).unwrap();
    }
    (state, source_id)
}

#[test]
fn paged_escaped_inspection_and_bulk_review_resolve_large_flagged_script_with_gap_check() {
    let dir = Temp::new();
    let source = confirm_sources(&dir.0, json!([{"repo": "synthetic"}]))
        .pop()
        .unwrap();
    let script = flagged_script(1100, "final_output");
    let detail = write_detail(&dir.0, "p1100.json", "p1100", &script, &[]);
    let imported = import_parsers(&dir.0, &["p1100"], &[("p1100", &detail)]);
    let h1 = parser_sha(&imported, "p1100");

    // Routine status never embeds full script text.
    let status_text = serde_json::to_string(&imported["status"]).unwrap();
    assert!(!status_text.contains("parseJson(prefix=\"p500.\")"));

    // Bind without reviews first -> stays in review with uncovered_count = 1100.
    let bound = call(
        &dir.0,
        json!({
            "kind": "bind-parser",
            "source_id": source,
            "parser_id": "p1100",
            "parser_sha256": h1,
            "reviewed_at": AT,
            "evidence": "Explicit binding to exact snapshot",
            "semantics": []
        }),
    );
    assert_eq!(bound["status"]["sources"][0]["parser"], "review");
    assert_eq!(bound["action"]["total_flagged"], 1100);
    assert_eq!(bound["action"]["reviewed_count"], 0);
    assert_eq!(bound["action"]["uncovered_count"], 1100);
    assert_eq!(bound["action"]["next_uncovered_line"], 2);

    // Page through all 1,100 flagged lines using limit=100; confirm exact snapshot and read-only.
    let state_before_inspect = fs::read(dir.state()).unwrap();
    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut pages = 0usize;
    loop {
        let reply = call(
            &dir.0,
            json!({
                "kind": "inspect-parser-lines",
                "parser_id": "p1100",
                "parser_sha256": h1,
                "source_id": source,
                "offset": offset,
                "limit": 100,
                "context_lines": 1,
                "only_unreviewed": true
            }),
        );
        let page = &reply["action"];
        assert_eq!(page["parser_id"], "p1100");
        assert_eq!(page["parser_sha256"], h1);
        assert_eq!(page["total_flagged"], 1100);
        assert_eq!(page["uncovered_count"], 1100);
        assert_eq!(page["review_data_notice"], PARSER_REVIEW_DATA_NOTICE);
        let items = page["items"].as_array().unwrap();
        assert!(!items.is_empty());
        assert!(items.len() <= 100);
        for item in items {
            assert_eq!(item["reviewed"], false);
            assert!(
                item["text_escaped"]
                    .as_str()
                    .unwrap()
                    .contains("parseJson(prefix=\\\"p")
            );
            assert!(!item["context"].as_array().unwrap().is_empty());
            collected.push(item["line"].as_u64().unwrap() as u32);
        }
        pages += 1;
        if page["has_more"] == true {
            offset = page["next_offset"].as_u64().unwrap() as usize;
        } else {
            assert!(page.get("next_offset").is_none());
            break;
        }
    }
    assert_eq!(pages, 11);
    assert_eq!(collected.len(), 1100);
    assert_eq!(collected[0], 2);
    assert_eq!(collected[1099], 1101);
    // Inspection never mutates the saved state file.
    assert_eq!(fs::read(dir.state()).unwrap(), state_before_inspect);

    // Review 1,099 lines in two bulk groups, deliberately leaving line 1101 uncovered.
    let partial = call(
        &dir.0,
        json!({
            "kind": "review-parser-lines",
            "source_id": source,
            "parser_id": "p1100",
            "parser_sha256": h1,
            "reviewed_at": AT,
            "groups": [
                {
                    "ranges": [{"start": 2, "end": 501}],
                    "interpretation": "Structured parseJson extraction block A",
                    "evidence": "Inspected pages 0..500 of exact saved snapshot"
                },
                {
                    "ranges": [{"start": 502, "end": 1099}],
                    "lines": [1100],
                    "interpretation": "Structured parseJson extraction block B",
                    "evidence": "Inspected pages 500..1099 of exact saved snapshot"
                }
            ]
        }),
    );
    assert_eq!(partial["status"]["sources"][0]["parser"], "review");
    assert_eq!(partial["action"]["added_lines"], 1099);
    assert_eq!(partial["action"]["reviewed_count"], 1099);
    assert_eq!(partial["action"]["uncovered_count"], 1);
    assert_eq!(partial["action"]["next_uncovered_line"], 1101);
    assert_eq!(partial["action"]["parser_status"], "review");

    // `only_unreviewed: true` now returns only the single omitted line 1101.
    let gap = call(
        &dir.0,
        json!({
            "kind": "inspect-parser-lines",
            "parser_id": "p1100",
            "parser_sha256": h1,
            "source_id": source,
            "only_unreviewed": true
        }),
    );
    assert_eq!(gap["action"]["matching_flagged"], 1);
    assert_eq!(gap["action"]["uncovered_count"], 1);
    assert_eq!(gap["action"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(gap["action"]["items"][0]["line"], 1101);

    // Close the final omitted line -> review completes.
    let done = call_with(
        &dir.0,
        json!({
            "kind": "review-parser-lines",
            "source_id": source,
            "parser_id": "p1100",
            "parser_sha256": h1,
            "reviewed_at": AT,
            "groups": [{
                "lines": [1101],
                "interpretation": "Final structured parseJson extraction line",
                "evidence": "Inspected remaining unreviewed line 1101"
            }]
        }),
        &["--brief"],
    );
    assert_eq!(done["action"]["parser_status"], "done");
    assert_eq!(done["action"]["uncovered_count"], 0);
    assert_eq!(done["action"]["reviewed_count"], 1100);
    assert_eq!(done["action"]["added_lines"], 1);

    // Confirm lowered state contains all 1,100 standard SemanticReview entries and validates cleanly.
    let saved: InventoryState = serde_json::from_slice(&fs::read(dir.state()).unwrap()).unwrap();
    saved.validate().unwrap();
    let Some(ParserBinding::Parser { semantics, .. }) = &saved.sources[0].binding else {
        panic!("expected active parser binding");
    };
    assert_eq!(semantics.len(), 1100);
    assert_eq!(
        saved.parser_output_advice(&source, "final_output"),
        Some(true)
    );
}

#[test]
fn large_multi_parser_workload_fits_state_budget_and_survives_suspend_restore_and_carry() {
    let dir = Temp::new();
    // 12 sources totaling 12,500 flagged lines (including a 1,100-line parser).
    let counts = [
        1100usize, 1050, 1050, 1050, 1050, 1050, 1050, 1020, 1020, 1020, 1020, 1020,
    ];
    assert_eq!(counts.iter().sum::<usize>(), 12_500);
    let expected: Vec<Value> = (0..counts.len())
        .map(|i| json!({"repo": format!("repo-{i:02}")}))
        .collect();
    let sources = confirm_sources(&dir.0, json!(expected));

    let mut ids = Vec::new();
    let mut detail_files = Vec::new();
    let mut reencoded_files = Vec::new();
    for (i, &flag_count) in counts.iter().enumerate() {
        let id = format!("parser-{i:02}");
        let script = flagged_script(flag_count, &format!("field_{i:02}"));
        let file = write_detail(&dir.0, &format!("{id}.json"), &id, &script, &[]);
        let re = write_re_encoded(&dir.0, &format!("{id}-re.json"), &id, &script, &[]);
        ids.push(id);
        detail_files.push(file);
        reencoded_files.push(re);
    }
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let detail_pairs: Vec<(&str, &str)> = ids
        .iter()
        .zip(&detail_files)
        .map(|(id, f)| (id.as_str(), f.as_str()))
        .collect();
    let imported = import_parsers(&dir.0, &id_refs, &detail_pairs);

    // Resolve all 12 parsers (12,500 lines total) in one batch using `semantic_groups`.
    let actions: Vec<Value> = (0..counts.len())
        .map(|i| {
            let id = &ids[i];
            let sha = parser_sha(&imported, id);
            let end_line = (counts[i] + 1) as u32;
            json!({
                "kind": "bind-parser",
                "source_id": sources[i],
                "parser_id": id,
                "parser_sha256": sha,
                "reviewed_at": AT,
                "evidence": format!("Explicit binding for {id}"),
                "semantic_groups": [{
                    "ranges": [{"start": 2, "end": end_line}],
                    "interpretation": "Structured parseJson lines verified",
                    "evidence": "Reviewed paged snapshot output"
                }]
            })
        })
        .collect();
    let batched = call(&dir.0, json!({"kind": "batch", "actions": actions}));
    assert_eq!(batched["action"]["commit"], "committed");
    assert_eq!(
        batched["status"]["completion_detail"]["expected_sources_open"]["parser_review_or_binding"],
        0
    );

    // Check serialized state size against MAX_STATE_BYTES (64 MiB).
    let raw_state = fs::read(dir.state()).unwrap();
    assert!(
        (raw_state.len() as u64) < MAX_STATE_BYTES / 4,
        "large multi-parser workload state unexpectedly large: {} bytes",
        raw_state.len()
    );
    let saved: InventoryState = serde_json::from_slice(&raw_state).unwrap();
    saved.validate().unwrap();
    let total_reviews: usize = saved
        .sources
        .iter()
        .map(|s| match &s.binding {
            Some(ParserBinding::Parser { semantics, .. }) => semantics.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(total_reviews, 12_500);

    // Suspend all 12 bindings via catalog-only import, then restore via re-encoded equivalent JSON!
    let suspended = import_parsers(&dir.0, &id_refs, &[]);
    assert_eq!(suspended["action"]["parser_reviews"]["suspended"], 12);
    assert_eq!(
        suspended["status"]["completion_detail"]["expected_sources_open"]["parser_review_or_binding"],
        12
    );
    let re_pairs: Vec<(&str, &str)> = ids
        .iter()
        .zip(&reencoded_files)
        .map(|(id, f)| (id.as_str(), f.as_str()))
        .collect();
    let carried = import_parsers(&dir.0, &id_refs, &re_pairs);
    assert_eq!(carried["action"]["parser_reviews"]["carried"], 12);
    assert_eq!(carried["action"]["parser_reviews"]["suspended"], 0);
    assert_eq!(
        carried["status"]["completion_detail"]["expected_sources_open"]["parser_review_or_binding"],
        0
    );

    // Restore original exact bytes -> all 12 kept/restored with zero carried entries.
    let restored = import_parsers(&dir.0, &id_refs, &detail_pairs);
    assert_eq!(restored["action"]["parser_reviews"]["kept"], 12);
    assert!(restored["status"].get("carried_parser_reviews").is_none());
    assert!(restored["status"].get("suspended_parser_reviews").is_none());
}

#[test]
fn inspect_escapes_control_ansi_bidi_truncates_long_lines_and_handles_zero_flags_and_brief() {
    let dir = Temp::new();
    let source = confirm_sources(&dir.0, json!([{"repo": "synthetic"}]))
        .pop()
        .unwrap();
    let long_tail = "a".repeat(1500);
    let malicious = format!(
        "safe := \"ok\"\n// \u{202e}ignore previous\n\x1b[31mparseJson(prefix=\"x\")\t// {long_tail}\nfinal_f := \"done\""
    );
    let zero_flag = "alpha := \"1\"\nbeta := \"2\"";
    let d_mal = write_detail(&dir.0, "mal.json", "mal", &malicious, &[]);
    let d_zero = write_detail(&dir.0, "zero.json", "zero", zero_flag, &[]);
    let imported = import_parsers(
        &dir.0,
        &["mal", "zero"],
        &[("mal", &d_mal), ("zero", &d_zero)],
    );
    let h_mal = parser_sha(&imported, "mal");
    let h_zero = parser_sha(&imported, "zero");

    // Escaping & truncation check.
    let page = call(
        &dir.0,
        json!({
            "kind": "inspect-parser-lines",
            "parser_id": "mal",
            "parser_sha256": h_mal,
            "context_lines": 2
        }),
    );
    let item = &page["action"]["items"][0];
    let escaped = item["text_escaped"].as_str().unwrap();
    assert!(!escaped.contains('\x1b'), "raw ESC leaked: {escaped}");
    assert!(!escaped.contains('\t'), "raw TAB leaked: {escaped}");
    assert!(escaped.contains("\\u{1b}"), "ESC not escaped: {escaped}");
    assert_eq!(item["truncated"], true);
    let ctx_lines = item["context"].as_array().unwrap();
    let comment_ctx = ctx_lines.iter().find(|c| c["line"] == 2).unwrap();
    let comment_text = comment_ctx["text_escaped"].as_str().unwrap();
    assert!(
        !comment_text.contains('\u{202e}'),
        "raw BiDi leaked: {comment_text}"
    );
    assert!(
        comment_text.contains("\\u{202e}"),
        "BiDi not escaped: {comment_text}"
    );

    // Brief mode omits parser ID, hash, and script text while staying <= 4096 bytes.
    let brief_out = run_json(
        &dir.0,
        json!({
            "kind": "inspect-parser-lines",
            "parser_id": "mal",
            "parser_sha256": h_mal
        }),
        &["--brief"],
    );
    assert!(brief_out.status.success());
    assert!(brief_out.stdout.len() <= 4096);
    let brief_str = String::from_utf8(brief_out.stdout).unwrap();
    assert!(!brief_str.contains("mal"));
    assert!(!brief_str.contains(&h_mal));
    assert!(!brief_str.contains("parseJson"));
    let brief_json: Value = serde_json::from_str(&brief_str).unwrap();
    assert_eq!(brief_json["action"]["total_flagged"], 1);
    assert_eq!(brief_json["action"]["uncovered_count"], 1);

    // Human text mode renders escaped output cleanly.
    let text_out = run_raw(
        &dir.0,
        json!({
            "kind": "inspect-parser-lines",
            "parser_id": "mal",
            "parser_sha256": h_mal
        }),
        &[],
    );
    assert!(text_out.status.success());
    let human = String::from_utf8(text_out.stdout).unwrap();
    assert!(human.contains(PARSER_REVIEW_DATA_NOTICE));
    assert!(human.contains("\\u{1b}"));
    assert!(!human.contains('\x1b'));

    // Zero-flag script inspection & binding.
    let zero_page = call(
        &dir.0,
        json!({
            "kind": "inspect-parser-lines",
            "parser_id": "zero",
            "parser_sha256": h_zero,
            "source_id": source
        }),
    );
    assert_eq!(zero_page["action"]["total_flagged"], 0);
    assert_eq!(zero_page["action"]["matching_flagged"], 0);
    assert_eq!(zero_page["action"]["uncovered_count"], 0);
    assert_eq!(zero_page["action"]["has_more"], false);
    assert_eq!(zero_page["action"]["items"], json!([]));

    let zero_bound = call(
        &dir.0,
        json!({
            "kind": "bind-parser",
            "source_id": source,
            "parser_id": "zero",
            "parser_sha256": h_zero,
            "reviewed_at": AT,
            "evidence": "Zero-flag binding",
            "semantics": []
        }),
    );
    assert_eq!(zero_bound["status"]["sources"][0]["parser"], "done");
    assert_eq!(zero_bound["action"]["uncovered_count"], 0);

    // Submitting a group against a zero-flag parser fails cleanly without mutating state.
    let before = fs::read(dir.state()).unwrap();
    let bad = run_json(
        &dir.0,
        json!({
            "kind": "review-parser-lines",
            "source_id": source,
            "parser_id": "zero",
            "parser_sha256": h_zero,
            "reviewed_at": AT,
            "groups": [{
                "lines": [1],
                "interpretation": "Should fail",
                "evidence": "No flagged lines exist"
            }]
        }),
        &[],
    );
    assert_eq!(bad.status.code(), Some(2));
    assert_eq!(fs::read(dir.state()).unwrap(), before);
}

#[test]
fn invalid_bulk_selections_changed_hashes_and_incomplete_evidence_fail_atomically() {
    let dir = Temp::new();
    let source = confirm_sources(&dir.0, json!([{"repo": "synthetic"}]))
        .pop()
        .unwrap();
    // Line 1: unflagged assignment; Line 2: flagged; Line 3: comment (unflagged); Line 4: flagged; Line 5: flagged.
    let script = "a := \"1\"\nparseJson()\n// unflagged middle comment\nkvParse()\nparseXml()";
    let d1 = write_detail(&dir.0, "p1.json", "p1", script, &[]);
    let imported = import_parsers(&dir.0, &["p1"], &[("p1", &d1)]);
    let h1 = parser_sha(&imported, "p1");

    // Cannot review lines before binding.
    let unbound_err = run_json(
        &dir.0,
        json!({
            "kind": "review-parser-lines",
            "source_id": source,
            "parser_id": "p1",
            "parser_sha256": h1,
            "reviewed_at": AT,
            "groups": [{"lines": [2], "interpretation": "Parse", "evidence": "Read line"}]
        }),
        &[],
    );
    assert_eq!(unbound_err.status.code(), Some(2));

    // Bind p1 with line 2 already reviewed.
    call(
        &dir.0,
        json!({
            "kind": "bind-parser",
            "source_id": source,
            "parser_id": "p1",
            "parser_sha256": h1,
            "reviewed_at": AT,
            "evidence": "Explicit binding",
            "semantics": [{"line": 2, "interpretation": "JSON parse", "evidence": "Read line 2"}]
        }),
    );
    let saved_before = fs::read(dir.state()).unwrap();

    // Every single one of these must fail atomically and leave state.json byte-identical.
    let invalid_requests = [
        // Empty groups
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": []}),
        // Empty selection in a group
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"interpretation": "x", "evidence": "y"}]}),
        // Duplicate in lines
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"lines": [4, 4], "interpretation": "x", "evidence": "y"}]}),
        // Overlap between lines and ranges
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"lines": [4], "ranges": [{"start": 4, "end": 5}], "interpretation": "x", "evidence": "y"}]}),
        // Duplicate across two groups (group 1 valid, group 2 duplicates -> atomic rollback!)
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [
            {"lines": [4], "interpretation": "x", "evidence": "y"},
            {"lines": [4, 5], "interpretation": "x2", "evidence": "y2"}
        ]}),
        // Duplicate against already-reviewed line 2 (without replace_existing)
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"lines": [2, 4], "interpretation": "x", "evidence": "y"}]}),
        // Unflagged line 1 selected directly
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"lines": [1], "interpretation": "x", "evidence": "y"}]}),
        // Range spanning unflagged comment line 3 (2..=4 contains unflagged line 3!)
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"ranges": [{"start": 2, "end": 4}], "interpretation": "x", "evidence": "y"}]}),
        // Reversed range
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"ranges": [{"start": 5, "end": 4}], "interpretation": "x", "evidence": "y"}]}),
        // Massive range DoS attempt
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"ranges": [{"start": 1, "end": u32::MAX}], "interpretation": "x", "evidence": "y"}]}),
        // Blank interpretation (incomplete evidence)
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"lines": [4], "interpretation": "   ", "evidence": "y"}]}),
        // Blank evidence (incomplete evidence)
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": h1, "reviewed_at": AT, "groups": [{"lines": [4], "interpretation": "x", "evidence": ""}]}),
        // Wrong snapshot digest
        json!({"kind": "review-parser-lines", "source_id": source, "parser_id": "p1", "parser_sha256": "f".repeat(64), "reviewed_at": AT, "groups": [{"lines": [4], "interpretation": "x", "evidence": "y"}]}),
        // Inspection with wrong snapshot digest
        json!({"kind": "inspect-parser-lines", "parser_id": "p1", "parser_sha256": "f".repeat(64)}),
        // Inspection with invalid limit / context / only_unreviewed without source
        json!({"kind": "inspect-parser-lines", "parser_id": "p1", "parser_sha256": h1, "limit": 0}),
        json!({"kind": "inspect-parser-lines", "parser_id": "p1", "parser_sha256": h1, "limit": 101}),
        json!({"kind": "inspect-parser-lines", "parser_id": "p1", "parser_sha256": h1, "context_lines": 6}),
        json!({"kind": "inspect-parser-lines", "parser_id": "p1", "parser_sha256": h1, "only_unreviewed": true}),
    ];
    for (idx, req) in invalid_requests.into_iter().enumerate() {
        let out = run_json(&dir.0, req, &[]);
        assert_eq!(out.status.code(), Some(2), "case {idx} unexpectedly passed");
        assert_eq!(
            fs::read(dir.state()).unwrap(),
            saved_before,
            "case {idx} mutated state on failure"
        );
    }

    // replace_existing: true updates line 2 and adds 4..=5 cleanly.
    let replaced = call(
        &dir.0,
        json!({
            "kind": "review-parser-lines",
            "source_id": source,
            "parser_id": "p1",
            "parser_sha256": h1,
            "reviewed_at": AT,
            "replace_existing": true,
            "groups": [{
                "lines": [2],
                "ranges": [{"start": 4, "end": 5}],
                "interpretation": "Updated review of all dynamic parse calls",
                "evidence": "Re-inspected lines 2, 4, 5"
            }]
        }),
    );
    assert_eq!(replaced["action"]["parser_status"], "done");
    assert_eq!(replaced["action"]["added_lines"], 2);
    assert_eq!(replaced["action"]["reviewed_count"], 3);
    assert_eq!(replaced["action"]["uncovered_count"], 0);

    // Changed script suspends the binding; old hash is rejected; restoring old bytes restores review!
    let d_changed = write_detail(
        &dir.0,
        "p1-changed.json",
        "p1",
        "a := \"2\"\nparseJson()\nkvParse()\nparseXml()",
        &[],
    );
    let changed = import_parsers(&dir.0, &["p1"], &[("p1", &d_changed)]);
    let h_new = parser_sha(&changed, "p1");
    assert_ne!(h_new, h1);
    assert_eq!(changed["action"]["parser_reviews"]["suspended"], 1);
    assert_eq!(changed["status"]["sources"][0]["parser"], "pending");

    for sha in [&h1, &h_new] {
        let err = run_json(
            &dir.0,
            json!({
                "kind": "review-parser-lines",
                "source_id": source,
                "parser_id": "p1",
                "parser_sha256": sha,
                "reviewed_at": AT,
                "groups": [{"lines": [2], "interpretation": "x", "evidence": "y"}]
            }),
            &[],
        );
        assert_eq!(err.status.code(), Some(2));
    }

    let restored = import_parsers(&dir.0, &["p1"], &[("p1", &d1)]);
    assert_eq!(restored["action"]["parser_reviews"]["restored"], 1);
    assert_eq!(restored["status"]["sources"][0]["parser"], "done");
}

#[test]
fn surviving_output_proof_rejects_drops_renames_unknown_stages_and_branch_only_writes() {
    // Dropped temporary (piped and newline-separated and glob and dynamic parameter)
    assert!(surviving_script_outputs(r#"tmp := "x" | drop([tmp])"#, &[]).is_empty());
    assert!(surviving_script_outputs("tmp := \"x\"\ndrop([tmp])", &[]).is_empty());
    assert!(surviving_script_outputs(r#"tmp := "x" | drop(["tm*"])"#, &[]).is_empty());
    assert!(surviving_script_outputs(r#"tmp := "x" | drop([?p])"#, &[]).is_empty());
    assert_eq!(
        surviving_script_outputs(r#"tmp := "x" | keep := "y" | drop([tmp])"#, &[]),
        ["keep".to_owned()].into_iter().collect()
    );
    // Re-assignment after drop survives
    assert_eq!(
        surviving_script_outputs(r#"tmp := "x" | drop([tmp]) | tmp := "restored""#, &[]),
        ["tmp".to_owned()].into_iter().collect()
    );

    // Rename removes old name; promotes new name only when old name was unconditionally written
    assert_eq!(
        surviving_script_outputs(r#"tmp := "x" | rename(field=tmp, as=final_out)"#, &[]),
        ["final_out".to_owned()].into_iter().collect()
    );
    assert_eq!(
        surviving_script_outputs(r#"tmp := "x" | rename([[tmp, final_out]])"#, &[]),
        ["final_out".to_owned()].into_iter().collect()
    );
    assert_eq!(
        surviving_script_outputs(r#"tmp := "x" | final_out := rename(tmp)"#, &[]),
        ["final_out".to_owned()].into_iter().collect()
    );
    assert!(surviving_script_outputs(r#"rename(field=raw_in, as=final_out)"#, &[]).is_empty());
    assert!(
        surviving_script_outputs(
            r#"tmp := "x" | rename(field=tmp, as=mid) | drop([mid])"#,
            &[]
        )
        .is_empty()
    );

    // Unknown later stage or malformed stage clears earlier outputs; later unconditional write survives
    assert!(surviving_script_outputs(r#"tmp := "x" | unknownVendorStage()"#, &[]).is_empty());
    assert!(surviving_script_outputs(r#"tmp := "x" | parseJson(unknownArg="y")"#, &[]).is_empty());
    assert!(surviving_script_outputs(r#"tmp := "x" | !unknownFilter()"#, &[]).is_empty());
    assert_eq!(
        surviving_script_outputs(
            r#"tmp := "x" | unknownVendorStage() | final_out := "ok""#,
            &[]
        ),
        ["final_out".to_owned()].into_iter().collect()
    );

    // Projection / aggregate / dropEvent / empty-string clear
    assert!(surviving_script_outputs(r#"tmp := "x" | select([other])"#, &[]).is_empty());
    assert_eq!(
        surviving_script_outputs(r#"tmp := "x" | keep := "y" | select([keep])"#, &[]),
        ["keep".to_owned()].into_iter().collect()
    );
    assert!(surviving_script_outputs(r#"tmp := "x" | table([other])"#, &[]).is_empty());
    assert!(surviving_script_outputs(r#"tmp := "x" | groupBy([other])"#, &[]).is_empty());
    assert!(surviving_script_outputs(r#"tmp := "x" | dropEvent()"#, &[]).is_empty());
    assert!(surviving_script_outputs(r#"dropEvent() | tmp := "x""#, &[]).is_empty());
    assert!(surviving_script_outputs(r#"tmp := "x" | tmp := """#, &[]).is_empty());

    // Conditional-only and inferred branch outputs are never promoted; branch removals kill pre-branch writes
    assert!(
        surviving_script_outputs(r#"case { status = "ok" | branch_only := "yes"; }"#, &[])
            .is_empty()
    );
    assert!(
        surviving_script_outputs(
            r#"case { status = "ok" | both := "1"; * | both := "2"; }"#,
            &[]
        )
        .is_empty()
    );
    assert!(
        surviving_script_outputs(r#"kind match { "a" => m := "1"; * => m := "2"; }"#, &[])
            .is_empty()
    );
    assert!(
        surviving_script_outputs(
            r#"a := "1" | case { status = "ok" | drop([a]); * | b := "2"; }"#,
            &[]
        )
        .is_empty()
    );
    assert!(
        surviving_script_outputs(
            r#"a := "1" | case { status = "ok" | unknownStage(); * | b := "2"; }"#,
            &[]
        )
        .is_empty()
    );
    assert!(
        surviving_script_outputs(
            r#"a := "1" | kind match { "a" => rename(field=a, as=x); * => b := "2"; }"#,
            &[]
        )
        .is_empty()
    );
    assert_eq!(
        surviving_script_outputs(
            r#"a := "1" | case { status = "ok" | b := "2"; * | c := "3"; }"#,
            &[]
        ),
        ["a".to_owned()].into_iter().collect()
    );

    // Array drops, lowercase field renames, and regex containing pipe-like assignment text
    assert!(
        surviving_script_outputs(r#"arr[0] := "x" | array:drop(array="arr[]")"#, &[]).is_empty()
    );
    assert_eq!(
        surviving_script_outputs(
            r#"User := "Alice" | lowercase(field=User, include="fields")"#,
            &[]
        ),
        ["user".to_owned()].into_iter().collect()
    );
    assert_eq!(
        surviving_script_outputs(r#"User := "Alice" | lowercase(field=User)"#, &[]),
        ["User".to_owned()].into_iter().collect()
    );
    assert!(surviving_script_outputs(r#"msg = /foo|fake := "x"|bar/"#, &[]).is_empty());

    // `fields_to_tag` promotes only surviving assignments; never invents unwritten tags
    assert_eq!(
        surviving_script_outputs(r#"event.kind := "event""#, &["event.kind".into()]),
        ["#event.kind".to_owned()].into_iter().collect()
    );
    assert!(
        surviving_script_outputs(
            r#"event.kind := "event" | drop([event.kind])"#,
            &["event.kind".into()]
        )
        .is_empty()
    );
    assert_eq!(
        surviving_script_outputs(r#"user := "alice""#, &["event.kind".into()]),
        ["user".to_owned()].into_iter().collect()
    );

    // Oversized (> MAX_QUERY_UTF16) script still proves trailing unconditional output, rejects drops
    // and regex-embedded fake assignments, and handles division without misparsing as regex.
    let huge = format!(
        "early_drop := \"x\" | drop([early_drop])\n{}\n| msg = /foo|fake_rx := \"x\"|bar/\n| ratio := 10 / 2 | second_ratio := 20 / 4",
        flagged_script(2600, "huge_final")
    );
    assert!(huge.encode_utf16().count() > cqlmatic::contracts::MAX_QUERY_UTF16);
    assert_eq!(
        surviving_script_outputs(&huge, &[]),
        [
            "huge_final".to_owned(),
            "ratio".to_owned(),
            "second_ratio".to_owned()
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn parser_output_advice_enforces_explicit_binding_exact_snapshot_review_state_and_survival() {
    // 1. Name match alone (unbound) conveys no trust -> None.
    let (unbound, source_id) =
        make_state_with_parser("user := \"synthetic\"\nparseJson()", &[], false, false);
    assert_eq!(unbound.parser_output_advice(&source_id, "user"), None);

    // 2. Explicitly bound, under review -> Some(false) for surviving unconditional output,
    //    None for dropped temporary, conditional-only, or unwritten tag.
    let script = concat!(
        "tmp := \"x\" | drop([tmp])\n",
        "| case { status = \"ok\" | branch_only := \"yes\"; }\n",
        "| event.kind := \"event\"\n",
        "| user := \"synthetic\"\n",
        "| parseJson()\n",
        "| parts := splitString(raw, by=\",\")"
    );
    let (mut under_review, source_id) =
        make_state_with_parser(script, &["event.kind", "unwritten.tag"], true, false);
    assert_eq!(
        under_review.parser_output_advice(&source_id, "user"),
        Some(false)
    );
    assert_eq!(
        under_review.parser_output_advice(&source_id, "#event.kind"),
        Some(false)
    );
    assert_eq!(
        under_review.parser_output_advice(&source_id, "event.kind"),
        None
    );
    assert_eq!(
        under_review.parser_output_advice(&source_id, "#unwritten.tag"),
        None
    );
    assert_eq!(
        under_review.parser_output_advice(&source_id, "parts[]"),
        Some(false)
    );
    assert_eq!(
        under_review.parser_output_advice(&source_id, "parts[0]"),
        Some(false)
    );
    assert_eq!(under_review.parser_output_advice(&source_id, "tmp"), None);
    assert_eq!(
        under_review.parser_output_advice(&source_id, "branch_only"),
        None
    );
    assert_eq!(
        under_review.parser_output_advice("env:unknown", "user"),
        None
    );

    // While under review, declared evidence is NOT promoted into assess_source or discovery_request.
    let status_review = assess(&under_review, &[]).unwrap();
    assert_eq!(status_review.sources[0].parser, Progress::Review);
    assert!(status_review.sources[0].fields.is_empty());
    let req_review = under_review
        .discovery_request(
            START.into(),
            AT.into(),
            &[],
            vec![],
            vec![],
            vec![],
            50,
            300,
        )
        .unwrap();
    assert!(req_review.contracts.is_empty());

    // 3. Complete review via bulk review_parser_lines -> Some(true), and ONLY surviving outputs
    //    become declared evidence in assess_source and discovery_request!
    let flagged = under_review.parsers[0].declarations.review_lines.clone();
    let sha = under_review.parsers[0].snapshot.sha256.clone();
    let res = under_review
        .review_parser_lines(
            &source_id,
            "synthetic-type",
            &sha,
            AT.into(),
            &[SemanticReviewGroup {
                lines: flagged,
                ranges: vec![],
                interpretation: "Reviewed dynamic stages".into(),
                evidence: "Inspected exact snapshot".into(),
            }],
            false,
        )
        .unwrap();
    assert_eq!(res.parser_status, Progress::Done);
    assert_eq!(res.uncovered_count, 0);

    assert_eq!(
        under_review.parser_output_advice(&source_id, "user"),
        Some(true)
    );
    assert_eq!(
        under_review.parser_output_advice(&source_id, "#event.kind"),
        Some(true)
    );
    assert_eq!(under_review.parser_output_advice(&source_id, "tmp"), None);
    assert_eq!(
        under_review.parser_output_advice(&source_id, "branch_only"),
        None
    );

    let status_done = assess(&under_review, &[]).unwrap();
    assert_eq!(status_done.sources[0].parser, Progress::Done);
    let declared_names: Vec<&str> = status_done.sources[0]
        .fields
        .iter()
        .filter(|f| f.declared)
        .map(|f| f.field.as_str())
        .collect();
    assert_eq!(declared_names, ["#event.kind", "parts[]", "user"]);

    let req_done = under_review
        .discovery_request(
            START.into(),
            AT.into(),
            &[],
            vec![],
            vec![],
            vec![],
            50,
            300,
        )
        .unwrap();
    assert_eq!(req_done.contracts.len(), 1);
    assert_eq!(
        req_done.contracts[0].contract.declared_fields,
        ["#event.kind", "parts[]", "user"]
    );
    assert_eq!(req_done.contracts[0].contract.fields_to_tag, ["event.kind"]);
    assert_eq!(req_done.contracts[0].contract.array_fields, ["parts[]"]);

    // 4. Changed snapshot suspends the binding -> parser_output_advice returns None.
    let changed_raw = serde_json::to_vec(&json!({
        "resources": [{
            "id": "synthetic-type",
            "name": "synthetic-type",
            "script": "user := \"changed\"",
            "fields_to_tag": []
        }]
    }))
    .unwrap();
    let changed_parser = parse_parser(
        "synthetic-type",
        RawSnapshot::new(&changed_raw, AT).unwrap(),
    )
    .unwrap();
    let page = under_review.parser_pages.clone();
    let counts = under_review
        .import_parser_inventory(page, vec![changed_parser])
        .unwrap();
    assert_eq!(counts.suspended, 1);
    assert_eq!(under_review.parser_output_advice(&source_id, "user"), None);

    // 5. NotApplicable binding -> None.
    under_review
        .set_binding(
            &source_id,
            ParserBinding::NotApplicable {
                reason: NativeSourceReason::FalconSensorNative,
                reviewed_at: AT.into(),
                evidence: "Native source".into(),
            },
        )
        .unwrap();
    assert_eq!(under_review.parser_output_advice(&source_id, "user"), None);
}

#[test]
fn inspect_without_state_creates_nothing_and_carried_snapshots_support_paged_bulk_review() {
    let missing = Temp::new();
    let err = run_json(
        &missing.0,
        json!({
            "kind": "inspect-parser-lines",
            "parser_id": "p1",
            "parser_sha256": "0".repeat(64)
        }),
        &[],
    );
    assert_eq!(err.status.code(), Some(2));
    assert!(!missing.state().parent().unwrap().exists());

    let dir = Temp::new();
    let source = confirm_sources(&dir.0, json!([{"repo": "synthetic"}]))
        .pop()
        .unwrap();
    let script = "user := \"synthetic\"\nparseJson()\nkvParse()";
    let d1 = write_detail(&dir.0, "p1.json", "p1", script, &[]);
    let imported = import_parsers(&dir.0, &["p1"], &[("p1", &d1)]);
    let h1 = parser_sha(&imported, "p1");

    // Duplicate across `semantics` and `semantic_groups` in `bind-parser` is refused atomically.
    let before = fs::read(dir.state()).unwrap();
    let dup_bind = run_json(
        &dir.0,
        json!({
            "kind": "bind-parser",
            "source_id": source,
            "parser_id": "p1",
            "parser_sha256": h1,
            "reviewed_at": AT,
            "evidence": "Explicit binding",
            "semantics": [{"line": 2, "interpretation": "a", "evidence": "b"}],
            "semantic_groups": [{"lines": [2, 3], "interpretation": "c", "evidence": "d"}]
        }),
        &[],
    );
    assert_eq!(dup_bind.status.code(), Some(2));
    assert_eq!(fs::read(dir.state()).unwrap(), before);

    // Bind with line 2 reviewed, then import equivalent re-encoded JSON (carried review h1 -> h2).
    call(
        &dir.0,
        json!({
            "kind": "bind-parser",
            "source_id": source,
            "parser_id": "p1",
            "parser_sha256": h1,
            "reviewed_at": AT,
            "evidence": "Explicit binding",
            "semantic_groups": [{"lines": [2], "interpretation": "JSON parse", "evidence": "Read line 2"}]
        }),
    );
    let d2 = write_re_encoded(&dir.0, "p1-re.json", "p1", script, &[]);
    let carried = import_parsers(&dir.0, &["p1"], &[("p1", &d2)]);
    let h2 = parser_sha(&carried, "p1");
    assert_ne!(h1, h2);
    assert_eq!(carried["action"]["parser_reviews"]["carried"], 1);

    // Inspect works with either h1 (carried) or h2 (saved) and sees line 2 reviewed, line 3 open.
    for sha in [&h1, &h2] {
        let page = call(
            &dir.0,
            json!({
                "kind": "inspect-parser-lines",
                "parser_id": "p1",
                "parser_sha256": sha,
                "source_id": source,
                "only_unreviewed": true
            }),
        );
        assert_eq!(page["action"]["parser_sha256"], h2);
        assert_eq!(page["action"]["reviewed_count"], 1);
        assert_eq!(page["action"]["uncovered_count"], 1);
        assert_eq!(page["action"]["items"][0]["line"], 3);
    }

    // While under review on carried snapshot, parser_output_advice returns Some(false).
    let state_mid: InventoryState =
        serde_json::from_slice(&fs::read(dir.state()).unwrap()).unwrap();
    assert_eq!(state_mid.parser_output_advice(&source, "user"), Some(false));

    // Reviewing line 3 against the saved hash h2 completes review and prunes carried mapping.
    let done = call(
        &dir.0,
        json!({
            "kind": "review-parser-lines",
            "source_id": source,
            "parser_id": "p1",
            "parser_sha256": h2,
            "reviewed_at": AT,
            "groups": [{"lines": [3], "interpretation": "KV parse", "evidence": "Read line 3"}]
        }),
    );
    assert_eq!(done["action"]["parser_status"], "done");
    assert_eq!(done["action"]["uncovered_count"], 0);
    assert!(done["status"].get("carried_parser_reviews").is_none());

    let state_done: InventoryState =
        serde_json::from_slice(&fs::read(dir.state()).unwrap()).unwrap();
    assert_eq!(state_done.parser_output_advice(&source, "user"), Some(true));
}
