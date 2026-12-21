#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{EnvironmentId, Scope},
    discovery,
    environment::{Pack, PackData},
    inventory::{InventoryState, MAX_STATE_BYTES, PackReference},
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

const SERVER: &str = "synthetic-server";
const VIEW: &str = "third-party";

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-group-capture-{}-{}",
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

    fn saved(&self) -> Value {
        serde_json::from_slice(&fs::read(self.state()).unwrap()).unwrap()
    }

    fn tally(&self) -> Value {
        let path = self.0.join("workflow/state.json.captures/tally.json");
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    fn inventory(&self, action: Value) -> Value {
        let request = self.0.join("request.json");
        fs::write(
            &request,
            json!({"schema_version": 1, "action": action}).to_string(),
        )
        .unwrap();
        let output = cli_in(&self.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.state())
            .arg("--request")
            .arg(&request)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn confirm_with_pack(
        &self,
        sources: &[(&str, &str)],
        created_at: &str,
        extra_pack: impl FnOnce(&mut PackData),
    ) {
        let env: EnvironmentId = serde_json::from_value(environment()).unwrap();
        let scopes: Vec<Scope> = sources
            .iter()
            .map(|(repo, kind)| Scope {
                repo: Some((*repo).into()),
                type_: Some((*kind).into()),
                event: None,
            })
            .collect();
        self.inventory(json!({
            "kind": "confirm-target",
            "environment": env,
            "scope": "selected-sources",
            "context": "Synthetic group-capture test map",
            "expected_sources": scopes,
        }));
        let mut data = PackData {
            provenance: vec![json!({
                "id": "prov:synthetic:fieldset",
                "source_type": "ngsiem-api",
                "canonical_source": "Synthetic measurement",
                "retrieved_at": "2026-01-02T00:00:00Z",
                "redaction_status": "none",
                "coverage_status": "complete",
                "observation_window": "2026-01-01T00:00:00Z/2026-01-01T12:00:00Z",
            })],
            ..PackData::default()
        };
        for (repo, kind) in sources {
            let scope = Scope {
                repo: Some((*repo).into()),
                type_: Some((*kind).into()),
                event: None,
            };
            let source_id = discovery::source_id(&scope);
            data.sources.push(json!({
                "id": source_id,
                "kind": "source",
                "name": kind,
                "inventory_status": "observed-only",
                "selectors": {"repo": repo, "type": kind},
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic:fieldset"],
            }));
            data.fields.push(json!({
                "id": format!("env:field:{repo}:{kind}:user"),
                "source_id": source_id,
                "path": "user",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic:fieldset"],
            }));
        }
        extra_pack(&mut data);
        let pack = Pack::new(env, created_at.into(), data).unwrap();
        let pack_path = self.state().with_file_name("pack.json");
        Writer::acquire(&pack_path).unwrap().commit(&pack).unwrap();
        let mut state: InventoryState =
            serde_json::from_slice(&fs::read(self.state()).unwrap()).unwrap();
        let active = PackReference {
            pruned_at: None,
            cleanup_pending: false,
            path: pack_path.to_string_lossy().into_owned(),
            content_digest: pack.content_digest.clone(),
            input_content_digest: None,
            imported_at: created_at.into(),
            discovery_run: None,
        };
        state.packs.push(active.clone());
        state.active_pack = Some(active);
        state.validate().unwrap();
        Writer::acquire(&self.state())
            .unwrap()
            .commit_bytes(&serde_json::to_vec(&state).unwrap(), MAX_STATE_BYTES)
            .unwrap();
    }

    fn capture(&self, query: &str, start: &str, end: &str, rows: Value) {
        let payload = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": format!("mcp__{SERVER}__execute_tool"),
            "tool_input": {
                "name": "falcon_search_ngsiem",
                "arguments": {
                    "repository": VIEW,
                    "query_string": query,
                    "start": start,
                    "end": end,
                }
            },
            "tool_response": json!({"result": rows}).to_string(),
        });
        let mut child = cli_in(&self.0)
            .args([
                "env",
                "capture",
                "--client",
                "claude-code",
                "--server",
                SERVER,
                "--state",
            ])
            .arg(self.state())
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
        assert!(
            output.status.success() && output.stdout.is_empty() && output.stderr.is_empty(),
            "{output:?}"
        );
    }

    fn guard(&self, query: &str) -> Option<Value> {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": format!("mcp__{SERVER}__execute_tool"),
            "tool_input": {
                "name": "falcon_search_ngsiem",
                "arguments": {
                    "repository": VIEW,
                    "query_string": query,
                    "start": "2026-02-01T00:00:00Z",
                    "end": "2026-02-01T01:00:00Z",
                }
            }
        });
        let mut child = cli_in(&self.0)
            .args([
                "env",
                "capture",
                "--client",
                "claude-code",
                "--server",
                SERVER,
                "--state",
            ])
            .arg(self.state())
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
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let text = String::from_utf8(output.stdout).unwrap();
        if text.trim().is_empty() {
            None
        } else {
            Some(serde_json::from_str(&text).unwrap())
        }
    }

    fn check(&self, query: &str, require_observed: bool) -> Value {
        let mut cmd = cli_in(&self.0);
        cmd.args(["check", query, "--inventory-state"])
            .arg(self.state())
            .arg("--json");
        if require_observed {
            cmd.arg("--require-observed");
        }
        let output = cmd.output().unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!("invalid JSON ({e}): {output:?}");
        })
    }

    fn inspect(&self, extra: &[&str]) -> Value {
        let output = cli_in(&self.0)
            .args(["env", "inspect", "--state"])
            .arg(self.state())
            .args(extra)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli_in(profile: &Path) -> Command {
    cli_support::command_in(profile)
}

fn environment() -> Value {
    json!({
        "cloud": "us1",
        "tenant": "00000000000000000000000000000000",
        "view": VIEW,
    })
}

fn assert_guard_denied_unmapped(answer: Option<Value>, context: &str) {
    let value = answer.unwrap_or_else(|| panic!("expected guard denial for {context}"));
    let out = &value["hookSpecificOutput"];
    assert_eq!(out["permissionDecision"], "deny", "{context}: {value}");
    assert!(
        out["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("CQL_UNMAPPED_FIELD"),
        "{context}: {value}"
    );
}

#[test]
fn repo_group_by_and_projections_inform_broad_checks_without_repo_to_type_inference() {
    let dir = Temp::new();
    dir.confirm_with_pack(
        &[("synthetic_repo", "alpha")],
        "2026-01-03T00:00:00Z",
        |_| {},
    );

    let repo_id = discovery::source_id(&Scope {
        repo: Some("synthetic_repo".into()),
        type_: None,
        event: None,
    });
    let typed_id = discovery::source_id(&Scope {
        repo: Some("synthetic_repo".into()),
        type_: Some("alpha".into()),
        event: None,
    });

    // Before any capture, both broad and typed queries referencing unmapped `target_x` are denied.
    assert_guard_denied_unmapped(
        dir.guard("#repo=synthetic_repo | target_x=* | count()"),
        "before capture broad",
    );
    assert_guard_denied_unmapped(
        dir.guard("#repo=synthetic_repo #type=alpha | target_x=* | count()"),
        "before capture typed",
    );

    // 1. Repo-only groupBy([target_x]) records target_x at repository scope with no value shapes.
    dir.capture(
        "#repo=synthetic_repo | groupBy([target_x], limit=max)",
        "2026-02-01T00:00:00Z",
        "2026-02-01T01:00:00Z",
        json!([{"target_x": "192.0.2.10", "_count": "7"}]),
    );
    assert_eq!(dir.tally(), json!({"recorded": 1}));
    let state = dir.saved();
    let captures = state["captured_observations"].as_array().unwrap();
    assert_eq!(captures.len(), 1, "{state}");
    assert_eq!(captures[0]["source_id"], repo_id);
    assert_eq!(
        captures[0]["fields"],
        json!([{"field": "target_x", "positive_rows": 1}])
    );

    // Reloading state validates cleanly, and inspect derives no value shapes from grouped rows.
    let reloaded: InventoryState = serde_json::from_value(state).unwrap();
    reloaded.validate().unwrap();
    let inspected = dir.inspect(&["--full"]);
    assert!(inspected.get("enriched").is_none(), "{inspected}");

    // Broad repo check passes guard silently; check reports advisory info CQL_CAPTURED_OBSERVATION.
    assert_eq!(
        dir.guard("#repo=synthetic_repo | target_x=* | count()"),
        None
    );
    let check_broad = dir.check("#repo=synthetic_repo | target_x=* | count()", false);
    assert_eq!(check_broad["outcome"], "ready", "{check_broad}");
    assert!(
        check_broad["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_CAPTURED_OBSERVATION" && d["severity"] == "info"),
        "{check_broad}"
    );

    // No repo -> type inference: narrower typed query is still denied.
    assert_guard_denied_unmapped(
        dir.guard("#repo=synthetic_repo #type=alpha | target_x=* | count()"),
        "after repo groupBy typed",
    );

    // 2. Repo-only select([target_x]) | head(10) also stores at repository scope and still does
    //    not credit the narrower typed source or inject value shapes into the typed pack source.
    dir.capture(
        "#repo=synthetic_repo | select([target_x]) | head(10)",
        "2026-02-02T00:00:00Z",
        "2026-02-02T01:00:00Z",
        json!([{"target_x": "192.0.2.10"}]),
    );
    assert_eq!(dir.tally(), json!({"recorded": 2}));
    assert_eq!(
        dir.guard("#repo=synthetic_repo | target_x=* | count()"),
        None
    );
    assert_guard_denied_unmapped(
        dir.guard("#repo=synthetic_repo #type=alpha | target_x=* | count()"),
        "after repo select typed",
    );
    let inspected = dir.inspect(&["--full"]);
    assert!(inspected.get("enriched").is_none(), "{inspected}");

    // 3. Exact typed projection credits the typed scope and clears the typed guard silently.
    dir.capture(
        "#repo=synthetic_repo #type=alpha | select([target_x]) | head(10)",
        "2026-02-03T00:00:00Z",
        "2026-02-03T01:00:00Z",
        json!([{"target_x": "192.0.2.10"}]),
    );
    assert_eq!(dir.tally(), json!({"recorded": 3}));
    let state = dir.saved();
    assert!(
        state["captured_observations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|obs| obs["source_id"] == typed_id),
        "{state}"
    );
    assert_eq!(
        dir.guard("#repo=synthetic_repo #type=alpha | target_x=* | count()"),
        None
    );
}

#[test]
fn typed_observation_alone_clears_ordinary_broad_guard_silently_without_widening_strict_or_siblings()
 {
    let dir = Temp::new();
    dir.confirm_with_pack(
        &[("synthetic_repo", "alpha"), ("synthetic_repo", "beta")],
        "2026-01-03T00:00:00Z",
        |_| {},
    );

    // Start with ONLY the exact typed projection on alpha.
    dir.capture(
        "#repo=synthetic_repo #type=alpha | select([target_x]) | head(10)",
        "2026-02-01T00:00:00Z",
        "2026-02-01T01:00:00Z",
        json!([{"target_x": "present"}]),
    );
    assert_eq!(dir.tally(), json!({"recorded": 1}));

    // Ordinary repo-only guard passes silently; check notes alpha only, not every type.
    assert_eq!(
        dir.guard("#repo=synthetic_repo | target_x=* | count()"),
        None
    );
    let ordinary = dir.check("#repo=synthetic_repo | target_x=* | count()", false);
    assert_eq!(ordinary["outcome"], "ready", "{ordinary}");
    let basis = ordinary["grounding"]["basis"]["synthetic_repo:*:target_x"]
        .as_str()
        .unwrap();
    assert!(
        basis.contains(r#"observed on #type="alpha" only, not every type"#),
        "{basis}"
    );
    assert!(
        ordinary["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_CAPTURED_OBSERVATION" && d["severity"] == "info"),
        "{ordinary}"
    );

    // Strict mode on repo-only still refuses; sibling type beta still denies.
    let strict = dir.check("#repo=synthetic_repo | target_x=* | count()", true);
    assert_eq!(strict["outcome"], "needs-context", "{strict}");
    assert_guard_denied_unmapped(
        dir.guard("#repo=synthetic_repo #type=beta | target_x=* | count()"),
        "sibling beta",
    );
}

#[test]
fn hidden_second_type_and_counterexamples_do_not_fabricate_or_contaminate_credit() {
    let dir = Temp::new();
    dir.confirm_with_pack(
        &[("synthetic_repo", "alpha")],
        "2026-01-03T00:00:00Z",
        |_| {},
    );

    // Repo-only mixed-type groupBy returning a hidden second type credits only repository scope.
    dir.capture(
        "#repo=synthetic_repo | groupBy([#type, hidden_only], limit=max)",
        "2026-02-01T00:00:00Z",
        "2026-02-01T01:00:00Z",
        json!([
            {"#type": "hidden_beta", "hidden_only": "v1", "_count": "3"},
            {"#type": "alpha", "hidden_only": "", "_count": "2"}
        ]),
    );
    assert_eq!(
        dir.guard("#repo=synthetic_repo | hidden_only=* | count()"),
        None
    );
    assert_guard_denied_unmapped(
        dir.guard("#repo=synthetic_repo #type=alpha | hidden_only=* | count()"),
        "hidden type cannot contaminate alpha",
    );

    // Counterexamples: count(as=X) collision, count(as=X) non-key alias, default(), empty groups, zero rows.
    dir.capture(
        "#repo=synthetic_repo | groupBy([bad_x], function=count(as=bad_x), limit=max)",
        "2026-02-02T00:00:00Z",
        "2026-02-02T01:00:00Z",
        json!([{"bad_x": "5"}]),
    );
    dir.capture(
        "#repo=synthetic_repo | groupBy([real_k], function=count(as=alias_x), limit=max)",
        "2026-02-02T02:00:00Z",
        "2026-02-02T03:00:00Z",
        json!([{"real_k": "ok", "alias_x": "5"}]),
    );
    dir.capture(
        r#"#repo=synthetic_repo | default(field=defaulted_x, value="none") | groupBy([defaulted_x], limit=max)"#,
        "2026-02-02T04:00:00Z",
        "2026-02-02T05:00:00Z",
        json!([{"defaulted_x": "none", "_count": "5"}]),
    );
    dir.capture(
        "#repo=synthetic_repo | groupBy([empty_x], limit=max)",
        "2026-02-02T06:00:00Z",
        "2026-02-02T07:00:00Z",
        json!([{"_count": "5"}]),
    );
    dir.capture(
        "#repo=synthetic_repo | groupBy([blank_x], limit=max)",
        "2026-02-02T08:00:00Z",
        "2026-02-02T09:00:00Z",
        json!([{"blank_x": "", "_count": "5"}]),
    );
    dir.capture(
        "#repo=synthetic_repo | groupBy([zero_x], limit=max)",
        "2026-02-02T10:00:00Z",
        "2026-02-02T11:00:00Z",
        json!([]),
    );
    assert_eq!(
        dir.tally(),
        json!({"recorded": 2, "not-creditable": 4, "no-rows": 1})
    );
    // real_k was credited; none of the fabricated/empty/aliased fields were credited.
    assert_eq!(dir.guard("#repo=synthetic_repo | real_k=* | count()"), None);
    for uncredited in [
        "bad_x",
        "alias_x",
        "defaulted_x",
        "empty_x",
        "blank_x",
        "zero_x",
    ] {
        assert_guard_denied_unmapped(
            dir.guard(&format!("#repo=synthetic_repo | {uncredited}=* | count()")),
            uncredited,
        );
    }

    // Repo-only select with #event_simpleName is recorded at repository scope with event_family.
    dir.capture(
        "#repo=synthetic_repo | #event_simpleName=Process | select([proc_x]) | head(5)",
        "2026-02-03T00:00:00Z",
        "2026-02-03T01:00:00Z",
        json!([{"proc_x": "seen"}]),
    );
    let state = dir.saved();
    assert!(
        state["captured_observations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|obs| obs["event_family"] == "Process"
                && obs["fields"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["field"] == "proc_x")),
        "{state}"
    );
}

#[test]
fn later_negative_still_blocks_older_repo_and_typed_captures() {
    let dir = Temp::new();
    dir.confirm_with_pack(
        &[("synthetic_repo", "alpha")],
        "2026-03-04T00:00:00Z",
        |d| {
            let alpha_id = discovery::source_id(&Scope {
                repo: Some("synthetic_repo".into()),
                type_: Some("alpha".into()),
                event: None,
            });
            d.provenance[0]["retrieved_at"] = json!("2026-03-03T00:00:00Z");
            d.provenance[0]["observation_window"] =
                json!("2026-03-01T00:00:00Z/2026-03-02T00:00:00Z");
            d.fields.push(json!({
                "id": "env:field:synthetic_repo:alpha:gone_x",
                "source_id": alpha_id,
                "path": "gone_x",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": false},
                "observation_window": "2026-03-01T00:00:00Z/2026-03-02T00:00:00Z",
                "provenance_ids": ["prov:synthetic:fieldset"],
            }));
        },
    );
    // Capture from February (strictly before March negative measurement).
    dir.capture(
        "#repo=synthetic_repo | groupBy([gone_x], limit=max)",
        "2026-02-01T00:00:00Z",
        "2026-02-01T01:00:00Z",
        json!([{"gone_x": "old", "_count": "3"}]),
    );
    dir.capture(
        "#repo=synthetic_repo #type=alpha | select([gone_x]) | head(5)",
        "2026-02-02T00:00:00Z",
        "2026-02-02T01:00:00Z",
        json!([{"gone_x": "old"}]),
    );
    assert_eq!(dir.tally(), json!({"recorded": 2}));
    assert_guard_denied_unmapped(
        dir.guard("#repo=synthetic_repo | gone_x=* | count()"),
        "later negative blocks broad",
    );
    assert_guard_denied_unmapped(
        dir.guard("#repo=synthetic_repo #type=alpha | gone_x=* | count()"),
        "later negative blocks typed",
    );
}

#[test]
fn hook_explicit_import_replay_and_pass_through_agree_on_repo_group_by_capture() {
    let query = "#repo=synthetic_repo | groupBy([shared_x], function=count(as=events), limit=max) | sort(events, order=desc, limit=10)";
    let rows = json!([{"shared_x": "192.0.2.10", "events": "9"}]);
    let start = "2026-02-01T00:00:00Z";
    let end = "2026-02-01T01:00:00Z";
    let retrieved = "2026-02-01T01:05:00Z";
    let repo_id = discovery::source_id(&Scope {
        repo: Some("synthetic_repo".into()),
        type_: None,
        event: None,
    });

    // 1. Hook capture.
    let hook_dir = Temp::new();
    hook_dir.confirm_with_pack(
        &[("synthetic_repo", "alpha")],
        "2026-01-03T00:00:00Z",
        |_| {},
    );
    hook_dir.capture(query, start, end, rows.clone());
    let hook_obs = &hook_dir.saved()["captured_observations"][0];
    assert_eq!(hook_obs["source_id"], repo_id);
    assert_eq!(
        hook_obs["fields"],
        json!([{"field": "shared_x", "positive_rows": 1}])
    );
    assert_eq!(
        hook_dir.guard("#repo=synthetic_repo | shared_x=* | count()"),
        None
    );

    // 2. Explicit import-query-observations + exact replay at repository scope.
    let import_dir = Temp::new();
    import_dir.confirm_with_pack(
        &[("synthetic_repo", "alpha")],
        "2026-01-03T00:00:00Z",
        |_| {},
    );
    let qfile = import_dir.0.join("group.cql");
    let rfile = import_dir.0.join("group.json");
    fs::write(&qfile, query).unwrap();
    fs::write(&rfile, json!({"result": rows}).to_string()).unwrap();
    let import_action = json!({
        "kind": "import-query-observations",
        "query_file": qfile,
        "result_file": rfile,
        "environment": environment(),
        "source": {"repo": "synthetic_repo"},
        "start": start,
        "end": end,
        "retrieved_at": retrieved,
        "caller_assertion": "exact-query-result-target-window",
    });
    let first = import_dir.inventory(import_action.clone());
    let replay = import_dir.inventory(import_action);
    assert_eq!(
        first["action"]["query_observation_id"],
        replay["action"]["query_observation_id"]
    );
    let imported_obs = &import_dir.saved()["query_observations"][0];
    assert_eq!(imported_obs["source_id"], repo_id);
    assert_eq!(imported_obs["fields"], hook_obs["fields"]);
    let check_import = import_dir.check("#repo=synthetic_repo | shared_x=* | count()", true);
    assert_eq!(check_import["outcome"], "ready", "{check_import}");
    let check_import_typed = import_dir.check(
        "#repo=synthetic_repo #type=alpha | shared_x=* | count()",
        false,
    );
    assert_eq!(
        check_import_typed["outcome"], "needs-fix",
        "{check_import_typed}"
    );

    // 3. Pass-through capture (Unix).
    #[cfg(unix)]
    {
        let pass_dir = Temp::new();
        pass_dir.confirm_with_pack(
            &[("synthetic_repo", "alpha")],
            "2026-01-03T00:00:00Z",
            |_| {},
        );
        let call = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "falcon_search_ngsiem",
                "arguments": {
                    "repository": VIEW,
                    "query_string": query,
                    "start": start,
                    "end": end,
                }
            }
        });
        let answer = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{"type": "text", "text": json!({"result": rows}).to_string()}],
                "isError": false,
                "_meta": {},
            }
        });
        let input = format!("{call}\n{answer}\n");
        let mut child = cli_in(&pass_dir.0)
            .args(["env", "pass-through", "--state"])
            .arg(pass_dir.state())
            .args(["--", "cat"])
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
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), input);
        let pass_obs = &pass_dir.saved()["captured_observations"][0];
        assert_eq!(pass_obs["source_id"], hook_obs["source_id"]);
        assert_eq!(pass_obs["fields"], hook_obs["fields"]);
        assert_eq!(
            pass_dir.guard("#repo=synthetic_repo | shared_x=* | count()"),
            None
        );
        assert_guard_denied_unmapped(
            pass_dir.guard("#repo=synthetic_repo #type=alpha | shared_x=* | count()"),
            "pass-through typed",
        );
    }
}

#[test]
fn stale_outcomes_raw_to_alias_unrelated_scopes_and_conflicting_branches_do_not_leak() {
    let sample_messages = |check: &Value| -> Vec<String> {
        check["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["code"] == "CQL_CAPTURE_FIELD_SAMPLE")
            .map(|d| d["message"].as_str().unwrap().to_owned())
            .collect()
    };

    // 1. Replaying a saved outcome from an older release with a stale generated field (`n`)
    //    must drop `n` even when query_sha256 matches exactly, while keeping genuine inputs.
    {
        let dir = Temp::new();
        dir.confirm_with_pack(
            &[("repo_a", "alpha"), ("repo_a", "gamma"), ("repo_b", "beta")],
            "2026-01-03T00:00:00Z",
            |_| {},
        );
        let query = "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect grouped keys\n#repo=repo_a #type=alpha | groupBy([key_a, key_b], function=count(as=n), limit=max) | sort(n, order=desc, limit=max)";
        let fb = dir.state().with_file_name("state.json.capture-feedback");
        fs::create_dir_all(&fb).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fb, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let legacy_outcomes = json!({
            "schema_version": 1,
            "outcomes": [{
                "query_sha256": cqlmatic::sha256_hex(query.as_bytes()),
                "repository": VIEW,
                "scopes": [{"repo": "repo_a", "type": "alpha", "event": null}],
                "accepted_codes": ["CQL_UNMAPPED_FIELD"],
                "field_source": "query-candidates",
                "current_evidence_version": "legacy",
                "evidence_changed": false,
                "observed_at": "2026-02-01T01:00:00Z",
                "capture_outcome": "not-creditable",
                "sample_status": "sampled",
                "sample_rows": 5,
                "fields": [
                    {"field": "key_a", "status": "populated", "populated_rows": 5, "sample_rows": 5},
                    {"field": "key_b", "status": "empty-in-sample", "populated_rows": 0, "sample_rows": 5, "reason": "sampled-emptiness-does-not-prove-absence"},
                    {"field": "n", "status": "empty-in-sample", "populated_rows": 0, "sample_rows": 5, "reason": "sampled-emptiness-does-not-prove-absence"}
                ]
            }]
        });
        fs::write(
            fb.join("accepted-outcomes.json"),
            serde_json::to_vec_pretty(&legacy_outcomes).unwrap(),
        )
        .unwrap();

        let replayed = dir.check(query, false);
        let msgs = sample_messages(&replayed);
        assert_eq!(msgs.len(), 2, "{msgs:?}");
        assert!(msgs.iter().any(|m| m.contains("field key_a")), "{msgs:?}");
        assert!(msgs.iter().any(|m| m.contains("field key_b")), "{msgs:?}");
        assert!(
            msgs.iter().all(|m| !m.contains("field n ")),
            "stale generated alias leaked on matching query hash: {msgs:?}"
        );

        // A stale check-records.json with matching evidence_version and a generated alias (`n`)
        // must also be revalidated against the current input set on capture.
        let mut check_records: Value =
            serde_json::from_slice(&fs::read(fb.join("check-records.json")).unwrap()).unwrap();
        check_records["records"][0]["accepted_fields"]
            .as_array_mut()
            .unwrap()
            .push(json!("n"));
        fs::write(
            fb.join("check-records.json"),
            serde_json::to_vec_pretty(&check_records).unwrap(),
        )
        .unwrap();
        dir.capture(
            query,
            "2026-02-01T01:00:00Z",
            "2026-02-01T02:00:00Z",
            json!([{"key_a": "v1", "n": "3"}]),
        );
        let status_out = cli_in(&dir.0)
            .args(["status", "--json", "--state"])
            .arg(dir.state())
            .output()
            .unwrap();
        assert!(status_out.status.success(), "{status_out:?}");
        let status: Value = serde_json::from_slice(&status_out.stdout).unwrap();
        let latest = status["capture"]["accepted_field_outcomes"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        assert_eq!(latest["field_source"], "check-record", "{latest}");
        let captured_fields: Vec<&str> = latest["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["field"].as_str().unwrap())
            .collect();
        assert_eq!(captured_fields, ["key_a", "key_b"], "{status}");
    }

    // 2. Raw-to-alias reuse: an empty sample for raw field `n` must NOT surface on a count alias
    //    `count(as=n) | sort(n)`, while still surfacing when `n` is a genuine input.
    {
        let dir = Temp::new();
        dir.confirm_with_pack(
            &[("repo_a", "alpha"), ("repo_a", "gamma"), ("repo_b", "beta")],
            "2026-01-03T00:00:00Z",
            |_| {},
        );
        let raw_n = "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect raw column n\n#repo=repo_a #type=alpha | table([n])";
        let initial = dir.check(raw_n, false);
        assert_eq!(initial["outcome"], "ready", "{initial}");
        dir.capture(
            raw_n,
            "2026-02-01T00:00:00Z",
            "2026-02-01T01:00:00Z",
            json!([{"user": "alice"}]),
        );

        let alias_check = dir.check(
            "#repo=repo_a #type=alpha | groupBy([key_a, key_b], function=count(as=n), limit=max) | sort(n, order=desc, limit=max)",
            false,
        );
        assert!(
            sample_messages(&alias_check).is_empty(),
            "raw n sample leaked onto count alias: {alias_check}"
        );

        let raw_check = dir.check("#repo=repo_a #type=alpha | table([n])", false);
        assert!(
            sample_messages(&raw_check)
                .iter()
                .any(|m| m.contains("Accepted field n") && m.contains("0/1")),
            "{raw_check}"
        );

        let read_before_overwrite = dir.check(
            "#repo=repo_a #type=alpha | n=* | groupBy([key_a], function=count(as=n), limit=max) | sort(n, order=desc, limit=max)",
            false,
        );
        assert!(
            sample_messages(&read_before_overwrite)
                .iter()
                .any(|m| m.contains("Accepted field n") && m.contains("0/1")),
            "{read_before_overwrite}"
        );
    }

    // 3. Unrelated repo/type scopes, no repo-to-type promotion, no false absence on broad repo,
    //    and conflicting branches.
    {
        let dir = Temp::new();
        dir.confirm_with_pack(
            &[("repo_a", "alpha"), ("repo_a", "gamma"), ("repo_b", "beta")],
            "2026-01-03T00:00:00Z",
            |_| {},
        );

        // Repo-only empty sample for `repo_only_f` and populated sample for `repo_pop_f`.
        let repo_query = "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect repo columns\n#repo=repo_a | table([repo_pop_f, repo_only_f])";
        dir.capture(
            repo_query,
            "2026-02-01T00:00:00Z",
            "2026-02-01T01:00:00Z",
            json!([{"repo_pop_f": "v1"}]),
        );
        // Unrelated type-only scope (`#type=beta`), different repo (`#repo=repo_b`), and narrower
        // typed scope (`#repo=repo_a #type=alpha`) must NOT inherit the repo-only sample or credit.
        for non_matching in [
            "#type=beta | table([repo_only_f])",
            "#repo=repo_b | table([repo_only_f])",
            "#repo=repo_a #type=alpha | table([repo_only_f])",
            "#repo=repo_a #type=alpha | table([repo_pop_f])",
        ] {
            let checked = dir.check(non_matching, false);
            assert!(
                sample_messages(&checked).is_empty(),
                "repo-only sample leaked onto {non_matching}: {checked}"
            );
        }
        assert_guard_denied_unmapped(
            dir.guard("#repo=repo_a #type=alpha | repo_pop_f=* | count()"),
            "no implicit repo-to-type promotion",
        );
        // Matching repo-only scope DOES surface the sample.
        let same_repo = dir.check("#repo=repo_a | table([repo_only_f])", false);
        assert!(
            sample_messages(&same_repo)
                .iter()
                .any(|m| m.contains("field repo_only_f") && m.contains("0/1")),
            "{same_repo}"
        );

        // Type-only empty sample must NOT surface on unrelated repo-only or narrower repo+type.
        let type_only_query = "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect type column\n#type=alpha | table([type_only_f])";
        dir.capture(
            type_only_query,
            "2026-02-01T02:00:00Z",
            "2026-02-01T03:00:00Z",
            json!([{"user": "alice"}]),
        );
        for non_matching in [
            "#repo=repo_a | table([type_only_f])",
            "#repo=repo_a #type=alpha | table([type_only_f])",
            "#type=beta | table([type_only_f])",
        ] {
            let checked = dir.check(non_matching, false);
            assert!(
                sample_messages(&checked).is_empty(),
                "type-only sample leaked onto {non_matching}: {checked}"
            );
        }
        let same_type = dir.check("#type=alpha | table([type_only_f])", false);
        assert!(
            sample_messages(&same_type)
                .iter()
                .any(|m| m.contains("field type_only_f") && m.contains("0/1")),
            "{same_type}"
        );

        // Typed empty sample on (repo_a, alpha) must NOT imply absence on broad repo_a (which also
        // contains gamma) or on conflicting branches.
        let typed_empty = "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect alpha column\n#repo=repo_a #type=alpha | table([alpha_empty_f])";
        dir.capture(
            typed_empty,
            "2026-02-01T04:00:00Z",
            "2026-02-01T05:00:00Z",
            json!([{"user": "alice"}]),
        );
        for non_matching in [
            "#repo=repo_a | table([alpha_empty_f])",
            "#repo=repo_a #type=gamma | table([alpha_empty_f])",
            "case { #repo=repo_a #type=alpha | alpha_empty_f=1; #repo=repo_a #type=gamma | alpha_empty_f=2 } | table([alpha_empty_f])",
            "case { #repo=repo_a #type=alpha | table([other_a]); #repo=repo_a #type=gamma | table([alpha_empty_f]) }",
        ] {
            let checked = dir.check(non_matching, false);
            assert!(
                sample_messages(&checked).is_empty(),
                "typed empty sample leaked onto {non_matching}: {checked}"
            );
        }

        // Conflicting-branch captured outcome must NOT leak onto a single-branch query.
        let conflicting_capture = "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect conflicting branches\ncase { #repo=repo_a #type=alpha | user=alice; #repo=repo_b #type=beta | x:=1 } | table([branch_f])";
        dir.capture(
            conflicting_capture,
            "2026-02-01T06:00:00Z",
            "2026-02-01T07:00:00Z",
            json!([{"branch_f": "from_beta"}]),
        );
        let single_branch = dir.check("#repo=repo_a #type=alpha | table([branch_f])", false);
        assert!(
            sample_messages(&single_branch).is_empty(),
            "conflicting-branch outcome leaked onto single branch: {single_branch}"
        );

        // Replacing the active pack invalidates earlier pack-bound sample reuse.
        dir.confirm_with_pack(
            &[("repo_a", "alpha"), ("repo_a", "gamma"), ("repo_b", "beta")],
            "2026-02-10T00:00:00Z",
            |_| {},
        );
        let after_new_pack = dir.check("#repo=repo_a #type=alpha | table([alpha_empty_f])", false);
        assert!(
            sample_messages(&after_new_pack).is_empty(),
            "stale sample from previous pack leaked after pack reload: {after_new_pack}"
        );
    }
}

#[test]
fn named_capture_rewriting_key_before_select_last_is_indeterminate_while_untouched_key_keeps_credit()
 {
    let dir = Temp::new();
    dir.confirm_with_pack(
        &[("synthetic_repo", "alpha")],
        "2026-01-03T00:00:00Z",
        |_| {},
    );

    // Without accepting CQL_ALIAS_COLLISION, rewriting a grouping key via named capture before
    // selectLast must be flagged as an alias collision.
    let unaccepted = "#repo=synthetic_repo #type=alpha | groupBy([untouched_k, rewritten_k], function={ untouched_k=/(?<rewritten_k>.*)/ | selectLast([rewritten_k]) }, limit=max)";
    let unaccepted_check = dir.check(unaccepted, false);
    assert_eq!(
        unaccepted_check["outcome"], "needs-fix",
        "{unaccepted_check}"
    );
    assert!(
        unaccepted_check["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_ALIAS_COLLISION"
                && d["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("'rewritten_k'"))),
        "{unaccepted_check}"
    );

    // Capturing that query (accepted for sample inspection) must mark `rewritten_k` indeterminate
    // and preserve `untouched_k` as populated, without crediting `rewritten_k` in evidence.
    let accepted = format!(
        "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect group keys\n// cqlmatic accept CQL_ALIAS_COLLISION: test rewritten key handling\n{unaccepted}"
    );
    let precheck = dir.check(&accepted, false);
    assert_eq!(precheck["outcome"], "ready", "{precheck}");
    dir.capture(
        &accepted,
        "2026-02-01T00:00:00Z",
        "2026-02-01T01:00:00Z",
        json!([{"untouched_k": "real_key", "rewritten_k": "captured_value"}]),
    );

    // Reload saved inventory state and verify no observation credited `rewritten_k`.
    let reloaded: InventoryState = serde_json::from_value(dir.saved()).unwrap();
    reloaded.validate().unwrap();
    assert!(
        reloaded
            .captured_observations
            .iter()
            .all(|obs| obs.fields.iter().all(|f| f.field != "rewritten_k")),
        "rewritten_k must not earn captured observation evidence: {reloaded:?}"
    );
    assert_guard_denied_unmapped(
        dir.guard("#repo=synthetic_repo #type=alpha | rewritten_k=* | count()"),
        "rewritten_k must still be denied after capture",
    );

    // Inspect both status JSON and follow-up check diagnostics after reload.
    let status_out = cli_in(&dir.0)
        .args(["status", "--json", "--state"])
        .arg(dir.state())
        .output()
        .unwrap();
    assert!(status_out.status.success(), "{status_out:?}");
    let status: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let fields = status["capture"]["accepted_field_outcomes"][0]["fields"]
        .as_array()
        .unwrap();
    let untouched = fields.iter().find(|f| f["field"] == "untouched_k").unwrap();
    let rewritten = fields.iter().find(|f| f["field"] == "rewritten_k").unwrap();
    assert_eq!(untouched["status"], "populated", "{status}");
    assert_eq!(untouched["populated_rows"], 1, "{status}");
    assert_eq!(rewritten["status"], "indeterminate", "{status}");
    assert_eq!(rewritten["reason"], "field-modified-or-aliased", "{status}");
    assert!(rewritten["populated_rows"].is_null(), "{status}");

    let follow_up = dir.check(
        "#repo=synthetic_repo #type=alpha | table([untouched_k, rewritten_k])",
        false,
    );
    assert_eq!(follow_up["outcome"], "needs-fix", "{follow_up}");
    let diags = follow_up["diagnostics"].as_array().unwrap();
    assert!(
        diags.iter().any(|d| d["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
            && d["message"].as_str().is_some_and(
                |m| m.contains("Accepted field untouched_k") && m.contains("populated in 1/1")
            )),
        "{follow_up}"
    );
    assert!(
        diags.iter().any(|d| d["code"] == "CQL_CAPTURE_FIELD_SAMPLE"
            && d["message"]
                .as_str()
                .is_some_and(|m| m.contains("Accepted field rewritten_k")
                    && m.contains("indeterminate")
                    && m.contains("modified")
                    && !m.contains("populated in"))),
        "{follow_up}"
    );

    // Counterexample: selecting both untouched_k and rewritten_k keeps untouched_k populated and
    // marks only rewritten_k indeterminate; a pure filter without named captures before selectLast
    // keeps the key populated and causes no alias collision.
    let both_query = "// cqlmatic accept CQL_UNMAPPED_FIELD: inspect both keys\n// cqlmatic accept CQL_ALIAS_COLLISION: test partial overwrite\n#repo=synthetic_repo #type=alpha | groupBy([untouched_k, rewritten_k], function={ untouched_k=/(?<rewritten_k>.*)/ | selectLast([untouched_k, rewritten_k]) }, limit=max)";
    dir.capture(
        both_query,
        "2026-02-01T02:00:00Z",
        "2026-02-01T03:00:00Z",
        json!([{"untouched_k": "real_key", "rewritten_k": "captured_value"}]),
    );
    let pure_filter_query = "// cqlmatic accept CQL_UNMAPPED_FIELD: pure filter before selectLast\n#repo=synthetic_repo #type=alpha | groupBy([clean_k], function={ user=\"alice\" | selectLast([clean_k]) }, limit=max)";
    assert_eq!(dir.check(pure_filter_query, false)["outcome"], "ready");
    dir.capture(
        pure_filter_query,
        "2026-02-01T04:00:00Z",
        "2026-02-01T05:00:00Z",
        json!([{"clean_k": "untouched"}]),
    );

    let status_out2 = cli_in(&dir.0)
        .args(["status", "--json", "--state"])
        .arg(dir.state())
        .output()
        .unwrap();
    let status2: Value = serde_json::from_slice(&status_out2.stdout).unwrap();
    let outcomes = status2["capture"]["accepted_field_outcomes"]
        .as_array()
        .unwrap();
    let both_fields = outcomes[1]["fields"].as_array().unwrap();
    assert_eq!(
        both_fields
            .iter()
            .find(|f| f["field"] == "untouched_k")
            .unwrap()["status"],
        "populated",
        "{outcomes:?}"
    );
    assert_eq!(
        both_fields
            .iter()
            .find(|f| f["field"] == "rewritten_k")
            .unwrap()["status"],
        "indeterminate",
        "{outcomes:?}"
    );
    let clean_fields = outcomes[2]["fields"].as_array().unwrap();
    assert_eq!(clean_fields[0]["field"], "clean_k", "{outcomes:?}");
    assert_eq!(clean_fields[0]["status"], "populated", "{outcomes:?}");
}
