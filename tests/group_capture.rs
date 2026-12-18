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
    path::PathBuf,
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
        let output = cli()
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.state())
            .arg("--request")
            .arg(&request)
            .env("HOME", &self.0)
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
        let mut child = cli()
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
            .env("HOME", &self.0)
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
        let mut child = cli()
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
            .env("HOME", &self.0)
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
        let mut cmd = cli();
        cmd.args(["check", query, "--inventory-state"])
            .arg(self.state())
            .arg("--json")
            .env("HOME", &self.0);
        if require_observed {
            cmd.arg("--require-observed");
        }
        let output = cmd.output().unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!("invalid JSON ({e}): {output:?}");
        })
    }

    fn inspect(&self, extra: &[&str]) -> Value {
        let output = cli()
            .args(["env", "inspect", "--state"])
            .arg(self.state())
            .args(extra)
            .env("HOME", &self.0)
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

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
    command
        .env_remove("FALCON_CLIENT_ID")
        .env_remove("FALCON_CLIENT_SECRET");
    command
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
        let mut child = cli()
            .args(["env", "pass-through", "--state"])
            .arg(pass_dir.state())
            .args(["--", "cat"])
            .env("HOME", &pass_dir.0)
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
