#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    capability::{CapabilityRun, CaseId},
    contracts::{Cloud, EnvironmentId, Scope},
    discovery,
    environment::{Pack, PackData},
    inventory::{
        DiscoveryMode, InventoryHint, InventoryState, MAX_STATE_BYTES, PackReference, TargetScope,
    },
    sha256_hex,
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
            "cqlmatic-check-brief-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_dir(&path);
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

    fn run_rows(&self, args: &[&str], input: &[u8]) -> (i32, Vec<u8>, Vec<Value>) {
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
            "stderr for {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rows = output
            .stdout
            .split(|byte| *byte == b'\n')
            .filter(|row| !row.is_empty())
            .map(|row| serde_json::from_slice(row).unwrap())
            .collect();
        (output.status.code().unwrap_or(-1), output.stdout, rows)
    }

    fn one(&self, args: &[&str]) -> (i32, Vec<u8>, Value) {
        let (code, stdout, mut rows) = self.run_rows(args, b"");
        assert_eq!(rows.len(), 1, "expected 1 JSON row for {args:?}");
        (code, stdout, rows.remove(0))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn check_binds_parameter_values_across_cli_and_json_requests() {
    let temp = Temp::new();
    let query = r#"machine=?{machine="*"} | machine=oak | in(role, values=[?role]) | count()"#;
    let (code, _, result) = temp.one(&[
        "check",
        "--json",
        "--fail-on-warning",
        "--param",
        "machine=oak",
        "--param",
        "role=writer | head(0)",
        "--param",
        "unused=value",
        query,
    ]);
    assert_eq!(code, 0, "{result}");
    assert_eq!(result["outcome"], "ready");
    assert!(result["query"].is_null());
    let diagnostics = result["diagnostics"].as_array().unwrap();
    assert!(
        diagnostics
            .iter()
            .any(|d| d["code"] == "CQL_UNUSED_PARAMETER"
                && d["severity"] == "info"
                && d["message"].as_str().unwrap().contains("unused"))
    );
    assert!(diagnostics.iter().all(|d| d["code"] != "CQL_IMPLICIT_TAIL"));

    // A search can replace a default, so only supplied values contradict a filter.
    let partly_open = r#"machine=?{first="pi"}?second | machine=oak | count()"#;
    for (values, outcome) in [
        (&["second=ne"][..], "ready"),
        (&["second=ne", "first=pi"][..], "needs-fix"),
    ] {
        let mut args = vec!["check", "--json"];
        for value in values {
            args.extend(["--param", value]);
        }
        args.push(partly_open);
        let (_, _, result) = temp.one(&args);
        assert_eq!(result["outcome"], outcome, "{values:?}: {result}");
    }

    let request = json!({"schema_version":1,"id":"bound","query":query,
        "parameters":{"machine":"pine","role":"writer"}});
    let input = format!(
        "{request}\n{}\n",
        json!({"schema_version":1,"id":"unbound","query":query})
    );
    let (_, _, rows) = temp.run_rows(&["check", "--jsonl"], input.as_bytes());
    assert_eq!(rows[0]["outcome"], "needs-fix", "{rows:?}");
    assert_eq!(rows[1]["outcome"], "unsupported", "{rows:?}");
    assert!(
        rows[1]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_UNSUPPORTED_PARAMETER"
                && d["message"].as_str().unwrap().contains("--param"))
    );

    let path = temp.0.join("check.json");
    let request = json!({"schema_version":1,"query":r#"key=pre?{piece="bad"}post | key="pre=post" | count()"#,
        "parameters":{"piece":"="}});
    fs::write(&path, request.to_string()).unwrap();
    let (code, _, result) = temp.one(&["check", "--json", "--request", path.to_str().unwrap()]);
    assert_eq!(code, 0, "{result}");
    assert_eq!(result["outcome"], "ready");

    let (code, _, result) = temp.one(&["check", "--json", "--param", "n=2", "head(limit=?{n=0})"]);
    assert_eq!(code, 0, "{result}");
}

#[test]
fn supplying_an_outer_parameter_still_requires_its_fallback() {
    let temp = Temp::new();
    for query in [
        "machine=?{machine=?fallback} | machine=oak | count()",
        "machine := ?{machine=?fallback} | count()",
    ] {
        let (_, _, result) = temp.one(&["check", "--json", "--param", "machine=oak", query]);
        assert_eq!(result["outcome"], "unsupported", "{result}");
        let diagnostics = result["diagnostics"].as_array().unwrap();
        assert!(
            diagnostics
                .iter()
                .any(|d| d["code"] == "CQL_UNSUPPORTED_PARAMETER"
                    && d["message"].as_str().unwrap().contains("fallback")),
            "{result}"
        );
        assert!(
            diagnostics
                .iter()
                .all(|d| d["code"] != "CQL_UNUSED_PARAMETER"),
            "{result}"
        );
        let (code, _, result) = temp.one(&[
            "check",
            "--json",
            "--param",
            "machine=oak",
            "--param",
            "fallback=pine",
            query,
        ]);
        assert_eq!(code, 0, "{result}");
    }
}

#[test]
fn bare_parameter_names_include_star_and_slash_suffixes() {
    let temp = Temp::new();
    for suffix in ["*", "/bin"] {
        let query = format!("machine=?host{suffix} | machine=oak | count()");
        let (_, _, result) = temp.one(&["check", "--json", "--param", "host=oak", &query]);
        assert_eq!(result["outcome"], "unsupported", "{result}");
        let hint = if suffix == "*" {
            "include the star in the supplied value or default"
        } else {
            r#"?"host""#
        };
        assert!(
            result["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "CQL_UNSUPPORTED_PARAMETER"
                    && d["message"]
                        .as_str()
                        .unwrap()
                        .contains(&format!("host{suffix}"))
                    && d["message"].as_str().unwrap().contains(hint)),
            "{result}"
        );
        let (code, _, result) = temp.one(&[
            "check",
            "--json",
            "--param",
            &format!("host{suffix}=oak"),
            &query,
        ]);
        assert_eq!(code, 0, "{result}");
        assert!(
            result["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d["code"] != "CQL_UNUSED_PARAMETER")
        );
    }
    for (query, binding) in [
        (
            r#"machine=?"host" | machine=oakwood | count()"#,
            "host=oak*",
        ),
        (
            r#"machine=?"host" | machine="oak/bin" | count()"#,
            "host=oak/bin",
        ),
    ] {
        let (code, _, result) = temp.one(&["check", "--json", "--param", binding, query]);
        assert_eq!(code, 0, "{result}");
    }
    let (_, _, result) = temp.one(&[
        "check",
        "--json",
        "--param",
        "host=oak",
        r#"machine=?"host"* | machine=oakwood | count()"#,
    ]);
    assert_eq!(result["outcome"], "needs-fix", "{result}");
    let diagnostics = result["diagnostics"].as_array().unwrap();
    for expected in ["CQL_FILTER_CONTRADICTION", "CQL_FILTER_GLUED_TEXT"] {
        assert!(
            diagnostics.iter().any(|d| d["code"] == expected),
            "{result}"
        );
    }
    assert!(
        diagnostics
            .iter()
            .any(|d| d["code"] == "CQL_FILTER_GLUED_TEXT"
                && d["message"].as_str().unwrap().contains("value or default")),
        "{result}"
    );
    let (_, _, result) = temp.one(&[
        "check",
        "--json",
        "--param",
        "host=oak",
        r#"machine=?"host"/bin | count()"#,
    ]);
    assert_eq!(result["outcome"], "invalid", "{result}");
    for name in [
        "n*", "n/bin", "n%2", "n&x", "n^x", "n~x", r"n\z", "n😀", "n\u{301}",
    ] {
        let (code, _, result) = temp.one(&[
            "check",
            "--json",
            "--param",
            &format!("{name}=2"),
            &format!("head(?{name})"),
        ]);
        assert_eq!(code, 0, "{result}");
    }
}

#[test]
fn binding_text_preserves_parameter_positions_and_literal_question_marks() {
    let temp = Temp::new();
    let query = r#"?"search word" | key="?literal" | head(limit=0) // ?comment"#;
    let start = query.find("head(").unwrap();
    let (_, _, result) = temp.one(&[
        "check",
        "--json",
        "--param",
        "search word=true",
        "--param",
        "literal=oak",
        "--param",
        "comment=pine",
        query,
    ]);
    let diagnostics = result["diagnostics"].as_array().unwrap();
    let unused = diagnostics
        .iter()
        .filter(|d| d["code"] == "CQL_UNUSED_PARAMETER")
        .map(|d| d["message"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(unused.len(), 2, "{result}");
    for name in ["literal", "comment"] {
        assert!(
            unused.iter().any(|message| message.contains(name)),
            "{result}"
        );
    }
    let problem = diagnostics
        .iter()
        .find(|d| d["severity"] == "error")
        .unwrap();
    assert_eq!(problem["span"]["start"], start, "{result}");
    assert_eq!(problem["span"]["end"], start + "head(limit=0)".len());

    let (code, _, result) = temp.one(&[
        "check",
        "--json",
        "--param",
        "piece=",
        r#"key=pre?{piece="bad"}post | key=prepost | count()"#,
    ]);
    assert_eq!(code, 0, "{result}");
}

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

const SYNTHETIC_TENANT: &str = "abcdef0123456789abcdef0123456789";

fn environment() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: SYNTHETIC_TENANT.into(),
        view: "search-all".into(),
    }
}

fn save_pack(path: &Path, pack: &Pack) {
    private_dir(path.parent().unwrap());
    Writer::acquire(path).unwrap().commit(pack).unwrap();
}

fn save_state(path: &Path, state: &InventoryState) {
    state.validate().unwrap();
    private_dir(path.parent().unwrap());
    Writer::acquire(path)
        .unwrap()
        .commit_bytes(&serde_json::to_vec(state).unwrap(), MAX_STATE_BYTES)
        .unwrap();
}

fn wide_datasets(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|i| format!("{prefix}.{i:03}")).collect()
}

fn wide_pack() -> Pack {
    let cloudtrail_ds = wide_datasets("aws.cloudtrail.service", 320);
    assert!(cloudtrail_ds.join(", ").len() >= 7_200);
    let second_ds = wide_datasets("okta.audit.category", 280);
    assert!(second_ds.join(", ").len() >= 6_000);

    let repo1 = Scope {
        repo: Some("wide_cloudtrail".into()),
        ..Scope::default()
    };
    let repo2 = Scope {
        repo: Some("second_repo".into()),
        ..Scope::default()
    };
    let type_only = Scope {
        type_: Some("shared_type".into()),
        ..Scope::default()
    };
    let id1 = discovery::source_id(&repo1);
    let id2 = discovery::source_id(&repo2);
    let id3 = discovery::source_id(&type_only);
    let date = "2026-01-02T00:00:00Z";

    Pack::new(
        environment(),
        date.into(),
        PackData {
            sources: vec![
                json!({
                    "id": id1, "kind": "repo", "name": "wide_cloudtrail",
                    "selectors": {"repo": "wide_cloudtrail"},
                    "inventory_status": "observed-only",
                    "evidence": {"observed": true},
                    "relationship": {"datasets": cloudtrail_ds},
                    "provenance_ids": ["prov:wide"]
                }),
                json!({
                    "id": id2, "kind": "repo", "name": "second_repo",
                    "selectors": {"repo": "second_repo"},
                    "inventory_status": "observed-only",
                    "evidence": {"observed": true},
                    "relationship": {"datasets": second_ds},
                    "provenance_ids": ["prov:wide"]
                }),
                json!({
                    "id": id3, "kind": "source", "name": "shared_type",
                    "selectors": {"type": "shared_type"},
                    "inventory_status": "observed-only",
                    "evidence": {"observed": true},
                    "relationship": {"datasets": cloudtrail_ds},
                    "provenance_ids": ["prov:wide"]
                }),
            ],
            fields: vec![
                json!({
                    "id": "env:field:wide_cloudtrail:user", "source_id": id1,
                    "path": "user", "data_type": "string", "is_tag": false,
                    "evidence_kind": "observed", "coverage": {"observed": true},
                    "provenance_ids": ["prov:wide"]
                }),
                json!({
                    "id": "env:field:wide_cloudtrail:arr", "source_id": id1,
                    "path": "arr[]", "data_type": "array", "is_tag": false,
                    "evidence_kind": "observed", "coverage": {"observed": true},
                    "provenance_ids": ["prov:wide"]
                }),
                json!({
                    "id": "env:field:second_repo:user", "source_id": id2,
                    "path": "user", "data_type": "string", "is_tag": false,
                    "evidence_kind": "observed", "coverage": {"observed": true},
                    "provenance_ids": ["prov:wide"]
                }),
                json!({
                    "id": "env:field:shared_type:user", "source_id": id3,
                    "path": "user", "data_type": "string", "is_tag": false,
                    "evidence_kind": "observed", "coverage": {"observed": true},
                    "provenance_ids": ["prov:wide"]
                }),
            ],
            provenance: vec![json!({
                "id": "prov:wide", "source_type": "ngsiem-api",
                "canonical_source": "Synthetic wide source",
                "retrieved_at": date, "redaction_status": "none",
                "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap()
}

fn setup_inventory(
    temp: &Temp,
    with_pending: bool,
    with_verified_array_union: bool,
) -> (PathBuf, Pack) {
    let pack = wide_pack();
    let pack_path = temp.0.join("snapshot/pack.json");
    save_pack(&pack_path, &pack);

    let now = discovery::timestamp();
    let mut state = InventoryState::new(&now).unwrap();
    state.discovery_mode = DiscoveryMode::Quick;
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic wide target".into(),
            vec![
                Scope {
                    repo: Some("wide_cloudtrail".into()),
                    ..Scope::default()
                },
                Scope {
                    repo: Some("second_repo".into()),
                    ..Scope::default()
                },
                Scope {
                    type_: Some("shared_type".into()),
                    ..Scope::default()
                },
            ],
            &now,
        )
        .unwrap();
    let reference = PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: pack_path.to_string_lossy().into_owned(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: now.clone(),
        discovery_run: None,
    };
    state.packs.push(reference.clone());
    state.active_pack = Some(reference);

    if with_pending {
        state
            .record_inventory_hints(
                &environment(),
                vec![InventoryHint {
                    source: Scope {
                        repo: Some("uninventoried_repo".into()),
                        ..Scope::default()
                    },
                    fields: vec!["src.ip".into()],
                }],
            )
            .unwrap();
    }

    if with_verified_array_union {
        let host = serde_json::to_vec(&json!({
            "schema_version": 1,
            "environment": environment(),
            "session_id": "synthetic-session",
            "verified_at": now,
            "mechanism": "provider-enforced-search-lifetime",
            "max_search_seconds": 300,
            "capability_reference": "Synthetic finite provider lifetime",
            "verification_evidence": "Synthetic verified provider lifetime"
        }))
        .unwrap();
        let mut run = CapabilityRun::prepare(
            environment(),
            "ctx-verified".into(),
            "synthetic-session".into(),
            vec![CaseId::ArrayUnion],
            &host,
            3,
            3600,
            &now,
            0,
        )
        .unwrap();
        let attempt = run
            .dispatch(
                CaseId::ArrayUnion,
                "ctx-verified",
                "synthetic-session",
                &now,
            )
            .unwrap();
        let attempt_id = attempt.reservation.id.clone();
        let arguments = attempt.reservation.arguments.clone();
        let body =
            serde_json::to_vec(&json!({"result":[{"out[0]":3,"out[1]":"1","out[2]":2}]})).unwrap();
        let settlement = serde_json::to_vec(&json!({
            "schema_version": 1,
            "attempt_id": attempt_id,
            "environment": environment(),
            "session_id": "synthetic-session",
            "arguments": arguments,
            "termination": "completed",
            "recorded_at": now,
            "search_started_at": null,
            "result_sha256": sha256_hex(&body),
            "evidence": "Synthetic capability completion"
        }))
        .unwrap();
        run.submit(
            &attempt_id,
            "ctx-verified",
            Some(&body),
            &settlement,
            &now,
            &now,
        )
        .unwrap();
        state.capability_runs.push(run);
    }

    save_state(&temp.default_state(), &state);
    (pack_path, pack)
}

#[test]
fn check_brief_collapses_repeated_wide_record_kinds_omits_tenant_and_preserves_plain_json() {
    let temp = Temp::new();
    let (_, pack) = setup_inventory(&temp, true, false);

    // 1. One repo overlapping a #type-only source (repeated >7 KiB record-kind lists).
    let one_repo = "#repo=wide_cloudtrail | user=* | count()";
    let (normal_code, normal_bytes, normal) = temp.one(&["check", one_repo, "--json"]);
    let (brief_code, brief_bytes, brief) = temp.one(&["check", one_repo, "--json", "--brief"]);
    assert_eq!(normal_code, 0);
    assert_eq!(brief_code, 0);
    assert_eq!(normal["outcome"], "ready");
    assert_eq!(brief["outcome"], normal["outcome"]);
    assert_eq!(brief["validation"], normal["validation"]);
    assert_eq!(brief["brief"], true);

    // The full list belongs in the grounding evidence, with a bounded diagnostic.
    let basis = normal["grounding"]["basis"].as_object().unwrap();
    let lists: Vec<_> = basis
        .iter()
        .filter(|(key, _)| key.ends_with(":@record-kind"))
        .map(|(_, value)| value.as_str().unwrap())
        .collect();
    assert_eq!(lists.len(), 1, "{basis:?}");
    for dataset in wide_datasets("aws.cloudtrail.service", 320) {
        assert!(lists[0].contains(&dataset), "missing {dataset}");
    }
    let notices: Vec<_> = normal["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "CQL_RECORD_KIND_NOTICE")
        .collect();
    assert_eq!(notices.len(), 1);
    let notice = notices[0]["message"].as_str().unwrap();
    assert!(
        notice.contains("+315 more") && notice.contains("env inspect"),
        "{notice}"
    );
    assert!(!notice.contains("aws.cloudtrail.service.319"));
    let normal_text = String::from_utf8(normal_bytes).unwrap();
    assert!(normal_text.contains(SYNTHETIC_TENANT));
    assert!(
        normal["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_QUICK_TARGET")
    );
    assert!(
        normal["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_INVENTORY_PENDING")
    );

    // Compact JSON stays <= 4 KiB, omits tenant, lifts invariant context once, shares record_kinds.
    assert!(
        brief_bytes.len() <= 4_096,
        "expected <= 4096 bytes, got {}: {}",
        brief_bytes.len(),
        String::from_utf8_lossy(&brief_bytes)
    );
    let brief_text = String::from_utf8(brief_bytes).unwrap();
    assert!(!brief_text.contains(SYNTHETIC_TENANT), "{brief_text}");
    assert_eq!(brief["context"]["inventory_mode"], "Quick");
    assert_eq!(brief["context"]["cloud"], "us1");
    assert_eq!(brief["context"]["view"], "search-all");
    assert_eq!(brief["context"]["pack_id"], pack.content_digest);
    assert_eq!(brief["context"]["pending_inventory"]["sources"], 1);
    assert!(
        !brief["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_QUICK_TARGET" || d["code"] == "CQL_INVENTORY_PENDING")
    );

    let rk = brief["record_kinds"].as_array().unwrap();
    assert_eq!(
        rk.len(),
        1,
        "shared identical list should appear once: {brief}"
    );
    assert_eq!(rk[0]["id"], "rk-1");
    assert_eq!(rk[0]["field"], "#event.dataset");
    assert_eq!(rk[0]["visible_count"], 320);
    assert_eq!(rk[0]["examples"].as_array().unwrap().len(), 5);
    assert_eq!(rk[0]["omitted_count"], 315);
    assert!(
        brief["full_detail"]
            .as_str()
            .unwrap()
            .contains("without --brief")
    );

    // 2. Two repos in one query (outer + join subquery) produce distinct bounded summaries.
    let two_repos = "#repo=wide_cloudtrail | join({#repo=second_repo | user=*}, field=user, key=user, include=[user], limit=10, max=1) | count()";
    let (n2_code, _, n2) = temp.one(&["check", two_repos, "--json"]);
    let (b2_code, b2_bytes, b2) = temp.one(&["check", two_repos, "--json", "--brief"]);
    assert_eq!(b2_code, n2_code);
    assert_eq!(b2["outcome"], n2["outcome"]);
    assert_eq!(b2["validation"], n2["validation"]);
    assert!(
        b2_bytes.len() <= 4_096,
        "two-repo compact check len={}",
        b2_bytes.len()
    );
    assert!(b2["record_kinds"].as_array().unwrap().len() >= 2, "{b2}");

    // 3. Type-only source query matches normal outcome and shares bounded record-kind summary.
    let type_only_q = "#type=shared_type | user=* | count()";
    let (nt_code, _, nt) = temp.one(&["check", type_only_q, "--json"]);
    let (bt_code, bt_bytes, bt) = temp.one(&["check", type_only_q, "--json", "--brief"]);
    assert_eq!(bt_code, nt_code);
    assert_eq!(bt["outcome"], nt["outcome"]);
    assert_eq!(bt["validation"], nt["validation"]);
    assert!(
        bt_bytes.len() <= 4_096,
        "type-only compact len={}",
        bt_bytes.len()
    );
    assert_eq!(bt["record_kinds"].as_array().unwrap().len(), 1);
}

#[test]
fn check_brief_jsonl_renders_invariant_context_once_and_reemits_when_changed() {
    let temp = Temp::new();
    let _ = setup_inventory(&temp, true, false);
    let stream_input = [
        json!({"schema_version": 1, "id": "q1", "query": "#repo=wide_cloudtrail | user=* | count()"}),
        json!({"schema_version": 1, "id": "q2", "query": "#repo=wide_cloudtrail | user=\"alice\" | count()"}),
        json!({"schema_version": 1, "id": "q3", "query": "#repo=brand_new_repo | user=* | sort(user) | head(5)"}),
        json!({"schema_version": 1, "id": "q4", "query": "#repo=wide_cloudtrail | user=* | count()",
            "context": {"environment": {"cloud": "us1", "tenant": SYNTHETIC_TENANT, "view": "other-view"}}}),
        json!({"schema_version": 1, "id": "q5", "query": "#repo=wide_cloudtrail | user=* | count()"}),
    ]
    .iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");

    let (code, stdout, rows) =
        temp.run_rows(&["check", "--jsonl", "--brief"], stream_input.as_bytes());
    assert_eq!(code, 1); // q3 has CQL_SORT_HEAD -> needs-fix
    let text = String::from_utf8(stdout).unwrap();
    assert!(!text.contains(SYNTHETIC_TENANT), "{text}");
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0]["id"], "q1");
    assert!(rows[0].get("context").is_some());
    assert!(rows[0].get("context_unchanged").is_none());

    assert_eq!(rows[1]["id"], "q2");
    assert_eq!(rows[1]["context_unchanged"], true);
    assert!(rows[1].get("context").is_none());

    // Row 3 names a repository that the map lacks. That adds no pending work, so nothing changes.
    assert_eq!(rows[2]["id"], "q3");
    assert_eq!(rows[2]["outcome"], "needs-fix");
    assert_eq!(rows[2]["context_unchanged"], true);
    assert!(rows[2].get("context").is_none());

    // Row 4 asks about another view, so row 5 gives the context of the inventory again.
    assert_ne!(rows[3]["context"], rows[0]["context"]);
    assert!(rows[4].get("context_unchanged").is_none());
    assert_eq!(rows[4]["context"], rows[0]["context"]);
}

#[test]
fn check_brief_preserves_warnings_accepts_strict_grounding_and_large_genuine_diagnostics() {
    let temp = Temp::new();
    let _ = setup_inventory(&temp, true, false);

    // --brief without --json or --jsonl fails with CLI_INPUT (exit 2).
    let bad = temp
        .binary()
        .args(["check", "count()", "--brief"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    let bad_err: Value = serde_json::from_slice(&bad.stderr).unwrap();
    assert_eq!(bad_err["code"], "CLI_INPUT");

    // Blocking warning (needs-fix) and accepted blocking warning (ready).
    let blocking = "#repo=wide_cloudtrail | user=* | sort(user) | head(5)";
    let (nb_code, _, nb) = temp.one(&["check", blocking, "--json"]);
    let (bb_code, _, bb) = temp.one(&["check", blocking, "--json", "--brief"]);
    assert_eq!(nb_code, 1);
    assert_eq!(bb_code, 1);
    assert_eq!(bb["outcome"], nb["outcome"]);
    assert!(
        bb["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_SORT_HEAD" && d["severity"] == "warning")
    );

    let accepted = "// cqlmatic accept CQL_SORT_HEAD: intentional bounded sample for review\n#repo=wide_cloudtrail | user=* | sort(user) | head(5)";
    let (na_code, _, na) = temp.one(&["check", accepted, "--json"]);
    let (ba_code, _, ba) = temp.one(&["check", accepted, "--json", "--brief"]);
    assert_eq!(na_code, 0);
    assert_eq!(ba_code, 0);
    assert_eq!(ba["outcome"], na["outcome"]);
    assert!(ba["diagnostics"].as_array().unwrap().iter().any(|d| {
        d["code"] == "CQL_SORT_HEAD"
            && d["severity"] == "info"
            && d["message"]
                .as_str()
                .unwrap()
                .starts_with("Accepted in the query (")
    }));

    // --fail-on-warning keeps exit 1 in brief mode.
    let warn_only = "#repo=wide_cloudtrail | case { user=\"a\" | tag := \"x\"; } | count()";
    let (nw_code, _, _) = temp.one(&["check", warn_only, "--json", "--fail-on-warning"]);
    let (bw_code, _, bw) =
        temp.one(&["check", warn_only, "--json", "--brief", "--fail-on-warning"]);
    assert_eq!(nw_code, 1);
    assert_eq!(bw_code, 1);
    assert!(
        bw["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_CASE_NO_DEFAULT" && d["severity"] == "warning")
    );

    // Strict --require-observed preserves CQL_RECORD_KIND_AMBIGUOUS, missing refs, and exit 1 while staying <= 4 KiB.
    let q = "#repo=wide_cloudtrail | user=* | count()";
    let (ns_code, _, ns) = temp.one(&["check", q, "--json", "--require-observed"]);
    let (bs_code, bs_bytes, bs) =
        temp.one(&["check", q, "--json", "--brief", "--require-observed"]);
    assert_eq!(ns_code, 1);
    assert_eq!(bs_code, 1);
    assert_eq!(bs["outcome"], ns["outcome"]);
    assert!(
        bs_bytes.len() <= 4_096,
        "strict compact len={}",
        bs_bytes.len()
    );
    assert!(!bs["grounding"]["missing"].as_array().unwrap().is_empty());
    assert!(
        bs["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_RECORD_KIND_AMBIGUOUS" && d["severity"] == "error")
    );

    // --require-observed --accept-mixed-record-kinds keeps warning & exit parity.
    let (nm_code, _, _) = temp.one(&[
        "check",
        q,
        "--json",
        "--require-observed",
        "--accept-mixed-record-kinds",
        "--fail-on-warning",
    ]);
    let (bm_code, _, bm) = temp.one(&[
        "check",
        q,
        "--json",
        "--brief",
        "--require-observed",
        "--accept-mixed-record-kinds",
        "--fail-on-warning",
    ]);
    assert_eq!(nm_code, 1);
    assert_eq!(bm_code, 1);
    assert!(
        bm["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_RECORD_KIND_AMBIGUOUS" && d["severity"] == "warning")
    );

    // Preserve ALL genuine diagnostics even when they exceed 4 KiB.
    let fields: Vec<String> = (0..45).map(|i| format!("dropped_field_{i:02}")).collect();
    let reads: Vec<String> = fields.iter().map(|f| format!("{f}=*")).collect();
    let many_warnings_q = format!(
        "#repo=wide_cloudtrail | drop([{}]) | {} | count()",
        fields.join(", "),
        reads.join(" | ")
    );
    let (nl_code, _, nl) = temp.one(&["check", &many_warnings_q, "--json"]);
    let (bl_code, bl_bytes, bl) = temp.one(&["check", &many_warnings_q, "--json", "--brief"]);
    assert_eq!(nl_code, 1);
    assert_eq!(bl_code, 1);
    assert_eq!(bl["outcome"], nl["outcome"]);
    assert!(bl_bytes.len() > 4_096, "expected >4KiB genuine diagnostics");
    let dropped_count = bl["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "CQL_DROPPED_FIELD")
        .count();
    assert_eq!(
        dropped_count, 45,
        "must preserve all 45 genuine diagnostics"
    );
}

#[test]
fn check_brief_handles_unverified_versions_confirmed_capabilities_and_mismatches() {
    let temp = Temp::new();
    let _ = setup_inventory(&temp, false, true);

    // Both views omit historical version notes for ordinary functions.
    for (label, query) in [
        (
            "if",
            r#"#repo=wide_cloudtrail | label := if((user == "alice"), then="yes", else="no") | count()"#,
        ),
        (
            "coalesce",
            r#"#repo=wide_cloudtrail | who := coalesce([user, "unknown"]) | count()"#,
        ),
        (
            "defineTable",
            r#"defineTable(name=t, query={ #repo=wide_cloudtrail | select([user]) }, include=[user]) | readFile(t) | count()"#,
        ),
        ("readFile", r#"readFile("synthetic.csv") | count()"#),
    ] {
        let (n_code, _, normal) = temp.one(&["check", query, "--json"]);
        let (b_code, _, brief) = temp.one(&["check", query, "--json", "--brief"]);
        assert_eq!(n_code, 0, "{label}: {normal}");
        assert_eq!(b_code, n_code, "{label}");
        assert_eq!(brief["outcome"], normal["outcome"], "{label}");
        assert_eq!(brief["validation"], normal["validation"], "{label}");
        let reqs: Vec<&str> = brief["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["code"] == "CQL_TARGET_REQUIREMENT")
            .filter_map(|d| d["message"].as_str())
            .collect();
        assert!(
            reqs.iter().all(|m| !m.contains("documented from version")),
            "{label}: redundant version in {reqs:?}"
        );
        for msg in &reqs {
            assert!(
                !msg.to_lowercase().contains("rewrite") && !msg.to_lowercase().contains("case("),
                "{label}: must not advise rewriting supported function: {msg}"
            );
        }
    }

    let recent = r#"#repo=wide_cloudtrail | math:rangeOutliers(2, low=0, high=3) | count()"#;
    for args in [vec!["--json"], vec!["--json", "--brief"]] {
        let (code, _, result) = temp.one(&[vec!["check", recent], args].concat());
        assert_eq!(code, 0, "{result}");
        assert!(
            result["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "CQL_TARGET_REQUIREMENT"
                    && d["severity"] == "warning"
                    && d["message"]
                        .as_str()
                        .unwrap()
                        .contains("needs version 1.268 or newer")),
            "{result}"
        );
    }

    // Confirmed capability evidence applies for the matching execution context.
    let cap_and_if = r#"#repo=wide_cloudtrail | array:union(array=arr, as=u) | label := if((user == "alice"), then="yes", else="no") | count()"#;
    let (nc_code, _, nc) = temp.one(&[
        "check",
        cap_and_if,
        "--json",
        "--execution-context-id",
        "ctx-verified",
    ]);
    let (bc_code, _, bc) = temp.one(&[
        "check",
        cap_and_if,
        "--json",
        "--brief",
        "--execution-context-id",
        "ctx-verified",
    ]);
    assert_eq!(bc_code, nc_code);
    assert_eq!(bc["outcome"], nc["outcome"]);
    assert!(
        bc["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_TARGET_OBSERVED")
    );
    assert!(
        bc["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["code"] != "CQL_TARGET_REQUIREMENT"
                || !d["message"].as_str().unwrap().contains("if:"))
    );

    // Real capability mismatch: wrong execution context keeps array:union prerequisite requirement,
    // and deprecated lowercase keeps CQL_FUNCTION_LIFECYCLE warning.
    let mismatch_q =
        r#"#repo=wide_cloudtrail | array:union(array=arr, as=u) | lowercase(user) | count()"#;
    let (nm_code, _, nm) = temp.one(&[
        "check",
        mismatch_q,
        "--json",
        "--execution-context-id",
        "ctx-other",
    ]);
    let (bm_code, _, bm) = temp.one(&[
        "check",
        mismatch_q,
        "--json",
        "--brief",
        "--execution-context-id",
        "ctx-other",
    ]);
    assert_eq!(bm_code, nm_code);
    assert_eq!(bm["outcome"], nm["outcome"]);
    assert!(
        !bm["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_TARGET_OBSERVED")
    );
    assert!(
        bm["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_TARGET_REQUIREMENT"
                && d["message"].as_str().unwrap().contains("array:union")
                && d["message"].as_str().unwrap().contains("prerequisite"))
    );
    assert!(
        bm["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_FUNCTION_LIFECYCLE" && d["severity"] == "warning")
    );
}

#[test]
fn contracts_name_every_member_of_a_brief_check_reply() {
    let contracts = include_str!("../docs/CONTRACTS.md");
    let members = contracts
        .lines()
        .find(|line| line.starts_with("A brief check reply is a separate projection"))
        .expect("CONTRACTS describes the brief check reply");
    let temp = Temp::new();
    let _ = setup_inventory(&temp, true, false);
    for query in [
        "#repo=wide_cloudtrail | user=* | count()",
        "#repo=brand_new_repo | user=* | sort(user) | head(5)",
        "count(",
    ] {
        let (_, _, reply) = temp.one(&["check", query, "--json", "--brief"]);
        for name in reply.as_object().unwrap().keys() {
            assert!(members.contains(&format!("`{name}`")), "{name}");
        }
        assert!(reply.get("interpretation").is_none());
    }
}
