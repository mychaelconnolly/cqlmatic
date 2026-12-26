use cqlmatic::{
    contracts::{Cloud, EnvironmentId, Scope},
    discovery,
    environment::{Pack, PackData},
    inventory::{
        DiscoveryMode, InventoryState, MAX_STATE_BYTES, PackReference, Progress, TargetScope,
        UnverifiedFieldLead, assess, brief, summary,
    },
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

const T0: &str = "2026-01-01T00:00:00Z";
const T1: &str = "2026-01-02T00:00:00Z";
const T2: &str = "2026-01-03T00:00:00Z";
const VIEW: &str = "synthetic-view";
const SERVER: &str = "synthetic-server";

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-lead-filtering-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_dir(&path);
        Self(path)
    }

    fn state_path(&self) -> PathBuf {
        self.0.join("workflow/state.json")
    }

    fn binary(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
        command.env_clear().envs(
            std::env::vars_os()
                .filter(|(k, _)| matches!(k.to_str(), Some("PATH" | "SystemRoot" | "SYSTEMROOT"))),
        );
        let home = self.0.join("home");
        private_dir(&home);
        command
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("LOCALAPPDATA", self.0.join("data"))
            .env("APPDATA", self.0.join("data"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("TMPDIR", &self.0)
            .env("TMP", &self.0)
            .env("TEMP", &self.0);
        command
    }

    fn run_json(&self, args: &[&str]) -> (i32, Value) {
        let output = self.binary().args(args).output().unwrap();
        assert!(
            output.stderr.is_empty(),
            "unexpected stderr for {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        (
            output.status.code().unwrap_or(-1),
            serde_json::from_slice(&output.stdout).unwrap(),
        )
    }

    fn run_inventory(&self, action: Value, extra_args: &[&str]) -> (i32, Value, Value) {
        let request = self.0.join(format!(
            "request-{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(
            &request,
            serde_json::to_vec(&json!({
                "schema_version": 1,
                "action": action
            }))
            .unwrap(),
        )
        .unwrap();
        let state = self.state_path();
        let mut args = vec![
            "env",
            "inventory",
            "--state",
            state.to_str().unwrap(),
            "--request",
            request.to_str().unwrap(),
            "--json",
        ];
        args.extend_from_slice(extra_args);
        let output = self.binary().args(&args).output().unwrap();
        let stdout = if output.stdout.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&output.stdout).unwrap()
        };
        let stderr = if output.stderr.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&output.stderr).unwrap()
        };
        (output.status.code().unwrap_or(-1), stdout, stderr)
    }

    fn capture(&self, query: &str, rows: Value) {
        let payload = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"),
            "tool_input": {
                "repository": VIEW,
                "query_string": query,
                "start": T1,
                "end": T2
            },
            "tool_response": json!({"result": rows}).to_string()
        });
        let mut child = self
            .binary()
            .args([
                "env",
                "capture",
                "--client",
                "claude-code",
                "--server",
                SERVER,
                "--state",
                self.state_path().to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&payload).unwrap())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "capture failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn tally(&self) -> Value {
        let path = self.0.join("workflow/state.json.captures/tally.json");
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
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
        view: VIEW.into(),
    }
}

fn scope(repo: Option<&str>, type_: Option<&str>) -> Scope {
    Scope {
        repo: repo.map(str::to_owned),
        type_: type_.map(str::to_owned),
        event: None,
    }
}

fn save_state(path: &Path, state: &InventoryState) {
    state.validate().unwrap();
    private_dir(path.parent().unwrap());
    Writer::acquire(path)
        .unwrap()
        .commit_bytes(&serde_json::to_vec(state).unwrap(), MAX_STATE_BYTES)
        .unwrap();
}

fn read_state(path: &Path) -> InventoryState {
    let state: InventoryState = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    state.validate().unwrap();
    state
}

fn save_pack(path: &Path, pack: &Pack) {
    private_dir(path.parent().unwrap());
    Writer::acquire(path).unwrap().commit(pack).unwrap();
}

fn diagnostic(result: &Value, code: &str) -> bool {
    result["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == code)
}

struct FieldSpec<'a> {
    path: &'a str,
    is_tag: bool,
    observed: bool,
    rate: Option<f64>,
    refresh_status: Option<&'a str>,
}

impl<'a> FieldSpec<'a> {
    fn observed(path: &'a str) -> Self {
        Self {
            path,
            is_tag: false,
            observed: true,
            rate: Some(0.5),
            refresh_status: None,
        }
    }

    fn observed_tag(path: &'a str) -> Self {
        Self {
            path,
            is_tag: true,
            observed: true,
            rate: Some(0.5),
            refresh_status: None,
        }
    }

    fn negative(path: &'a str) -> Self {
        Self {
            path,
            is_tag: false,
            observed: false,
            rate: Some(0.0),
            refresh_status: None,
        }
    }
}

fn build_pack(sources: &[(Option<&str>, Option<&str>, &[FieldSpec<'_>])]) -> Pack {
    let mut pack_sources = Vec::new();
    let mut pack_fields = Vec::new();
    for (s_idx, (repo, type_, fields)) in sources.iter().enumerate() {
        let sel = scope(*repo, *type_);
        let source_id = discovery::source_id(&sel);
        let mut selectors_json = serde_json::Map::new();
        if let Some(r) = repo {
            selectors_json.insert("repo".into(), json!(r));
        }
        if let Some(t) = type_ {
            selectors_json.insert("type".into(), json!(t));
        }
        pack_sources.push(json!({
            "id": source_id,
            "kind": "repo",
            "name": format!("source-{s_idx}"),
            "selectors": selectors_json,
            "inventory_status": "observed-only",
            "evidence": {"observed": true},
            "provenance_ids": ["prov:synthetic"]
        }));
        for (f_idx, field) in fields.iter().enumerate() {
            let mut coverage = json!({"observed": field.observed});
            if let Some(rate) = field.rate {
                coverage["rate"] = json!(rate);
            }
            let mut record = json!({
                "id": format!("env:field:{s_idx}:{f_idx}"),
                "source_id": source_id,
                "path": field.path,
                "data_type": "string",
                "is_tag": field.is_tag,
                "evidence_kind": "observed",
                "coverage": coverage,
                "provenance_ids": ["prov:synthetic"]
            });
            if let Some(status) = field.refresh_status {
                record["refresh_status"] = json!(status);
            }
            pack_fields.push(record);
        }
    }
    Pack::new(
        environment(),
        T1.into(),
        PackData {
            sources: pack_sources,
            fields: pack_fields,
            provenance: vec![json!({
                "id": "prov:synthetic",
                "source_type": "ngsiem-api",
                "canonical_source": "Synthetic discovery measurement",
                "retrieved_at": T1,
                "redaction_status": "none",
                "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap()
}

fn setup_reconciled(
    dir: &Temp,
    mode: DiscoveryMode,
    expected: Vec<Scope>,
    pack: &Pack,
) -> (PathBuf, PathBuf) {
    let state_path = dir.state_path();
    let pack_path = dir.0.join("workflow/pack.json");
    save_pack(&pack_path, pack);

    let mut state = InventoryState::new(T0).unwrap();
    state.discovery_mode = mode;
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic target".into(),
            expected,
            T0,
        )
        .unwrap();
    let reference = PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: pack_path.to_string_lossy().into_owned(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: T1.into(),
        discovery_run: None,
    };
    state.packs.push(reference.clone());
    state.active_pack = Some(reference);
    let digest = state.evidence_digest().unwrap();
    state.reconciled_evidence_sha256 = Some(digest);
    state.reconciled_at = Some(T1.into());
    save_state(&state_path, &state);
    (state_path, pack_path)
}

#[test]
fn check_and_capture_repo_event_filter_separates_mapped_fields_from_typos_single_type() {
    let pack = build_pack(&[(
        Some("synth_repo"),
        Some("alpha_type"),
        &[
            FieldSpec::observed("known_field"),
            FieldSpec::observed_tag("#event_simpleName"),
            FieldSpec::observed_tag("#custom.tag"),
            FieldSpec::negative("neg_field"),
        ],
    )]);

    for mode in [DiscoveryMode::Quick, DiscoveryMode::Full] {
        // 1. Mapped-only repo aggregate with event filter emits no false Quick notice and writes nothing.
        let dir = Temp::new();
        let (state_path, _) = setup_reconciled(
            &dir,
            mode,
            vec![scope(Some("synth_repo"), Some("alpha_type"))],
            &pack,
        );
        let before = fs::read(&state_path).unwrap();
        let (code, mapped_only) = dir.run_json(&[
            "check",
            "#repo=synth_repo #event_simpleName=EventAlpha | known_field=* #custom.tag=* | count()",
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "{mode:?}: {mapped_only}");
        assert!(
            !diagnostic(&mapped_only, "CQL_QUICK_LEADS"),
            "{mode:?} must not emit false Quick lead notice: {mapped_only}"
        );
        assert!(
            !diagnostic(&mapped_only, "CQL_INVENTORY_PENDING"),
            "{mode:?}: {mapped_only}"
        );
        assert_eq!(
            fs::read(&state_path).unwrap(),
            before,
            "{mode:?} mapped-only check should not rewrite state"
        );

        // 2. Mixed mapped + typo + negative field retains only unresolved hints, no pending work.
        // The measured-negative field triggers CQL_UNMAPPED_FIELD (exit 1) while still recording
        // only the two unresolved hints (neg_field and typo_field).
        let (code, mixed) = dir.run_json(&[
            "check",
            "#repo=synth_repo #event_simpleName=EventAlpha | known_field=* #custom.tag=* neg_field=* typo_field=* | count()",
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 1, "{mode:?}: {mixed}");
        assert!(
            diagnostic(&mixed, "CQL_UNMAPPED_FIELD"),
            "{mode:?}: {mixed}"
        );
        assert!(
            !diagnostic(&mixed, "CQL_INVENTORY_PENDING"),
            "{mode:?}: {mixed}"
        );
        if mode == DiscoveryMode::Quick {
            let notice = mixed["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["code"] == "CQL_QUICK_LEADS")
                .expect("Quick mode should report only genuinely unresolved leads");
            assert!(
                notice["message"].as_str().unwrap().contains("Saved 2"),
                "expected 2 unresolved leads (neg_field + typo_field), got {notice}"
            );
        }
        let saved = read_state(&state_path);
        assert!(
            saved.pending_inventory.is_empty(),
            "{mode:?}: {:?}",
            saved.pending_inventory
        );
        let lead_fields: Vec<&str> = saved
            .unverified_leads
            .iter()
            .map(|l| l.field.as_str())
            .collect();
        assert_eq!(
            lead_fields,
            vec!["neg_field", "typo_field"],
            "{mode:?}: known_field and prefixed #custom.tag must be filtered out"
        );

        // 3. Repeating the exact query produces no duplicate work and no false Quick notice.
        let before_repeat = fs::read(&state_path).unwrap();
        let (code, repeat) = dir.run_json(&[
            "check",
            "#repo=synth_repo #event_simpleName=EventAlpha | known_field=* #custom.tag=* neg_field=* typo_field=* | count()",
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 1, "{mode:?}: {repeat}");
        assert!(
            !diagnostic(&repeat, "CQL_QUICK_LEADS"),
            "{mode:?}: {repeat}"
        );
        assert_eq!(fs::read(&state_path).unwrap(), before_repeat);

        // 4. Capture on a fresh state with the same aggregate + event filter keeps pending_inventory
        // empty and stores only unresolved hints in unverified_leads.
        let cap_dir = Temp::new();
        let (cap_state_path, _) = setup_reconciled(
            &cap_dir,
            mode,
            vec![scope(Some("synth_repo"), Some("alpha_type"))],
            &pack,
        );
        cap_dir.capture(
            "#repo=synth_repo #event_simpleName=EventAlpha | known_field=* #custom.tag=* typo_field=* | count()",
            json!([{"_count": "5"}]),
        );
        let after_cap = read_state(&cap_state_path);
        assert!(
            after_cap.pending_inventory.is_empty(),
            "{mode:?} capture must not put event filter or raw query terms in pending_inventory: {:?}",
            after_cap.pending_inventory
        );
        let cap_leads: Vec<(Scope, String)> = after_cap
            .unverified_leads
            .into_iter()
            .map(|l| (l.source, l.field))
            .collect();
        assert_eq!(
            cap_leads,
            vec![(scope(Some("synth_repo"), None), "typo_field".into())],
            "{mode:?}: capture must filter mapped fields and retain unresolved typo"
        );
        assert_eq!(cap_dir.tally(), json!({"not-creditable": 1}));

        // Repeating the capture is a no-op with no duplicates.
        let bytes_before = fs::read(&cap_state_path).unwrap();
        cap_dir.capture(
            "#repo=synth_repo #event_simpleName=EventAlpha | known_field=* #custom.tag=* typo_field=* | count()",
            json!([{"_count": "5"}]),
        );
        assert_eq!(fs::read(&cap_state_path).unwrap(), bytes_before);
    }
}

#[test]
fn check_and_capture_partial_scopes_multi_type_type_only_and_prefixed_tag() {
    let pack = build_pack(&[
        (
            Some("multi_repo"),
            Some("first_type"),
            &[
                FieldSpec::observed("shared_field"),
                FieldSpec::observed("first_only"),
                FieldSpec::observed("neg_on_second"),
                FieldSpec::observed_tag("#event_simpleName"),
                FieldSpec::observed_tag("#env.tag"),
            ],
        ),
        (
            Some("multi_repo"),
            Some("second_type"),
            &[
                FieldSpec::observed("shared_field"),
                FieldSpec::negative("neg_on_second"),
                FieldSpec::observed_tag("event_simpleName"),
                FieldSpec::observed_tag("env.tag"),
            ],
        ),
        (
            None,
            Some("solo_type"),
            &[
                FieldSpec::observed("solo_field"),
                FieldSpec::observed_tag("#event_simpleName"),
                FieldSpec::observed_tag("#solo.tag"),
                FieldSpec::negative("solo.tag"),
            ],
        ),
    ]);

    // Multiple types under one repository: shared_field and #env.tag are covered across all
    // compatible candidates; first_only (ambiguous), neg_on_second (negative), and typo stay.
    for mode in [DiscoveryMode::Quick, DiscoveryMode::Full] {
        let dir = Temp::new();
        let (state_path, _) = setup_reconciled(
            &dir,
            mode,
            vec![
                scope(Some("multi_repo"), Some("first_type")),
                scope(Some("multi_repo"), Some("second_type")),
                scope(None, Some("solo_type")),
            ],
            &pack,
        );
        let before = fs::read(&state_path).unwrap();
        let (code, shared_only) = dir.run_json(&[
            "check",
            "#repo=multi_repo #event_simpleName=EventAlpha | shared_field=* #env.tag=* | count()",
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "{mode:?}: {shared_only}");
        assert!(
            !diagnostic(&shared_only, "CQL_QUICK_LEADS"),
            "{shared_only}"
        );
        assert_eq!(fs::read(&state_path).unwrap(), before);

        let (code, checked) = dir.run_json(&[
            "check",
            "#repo=multi_repo #event_simpleName=EventAlpha | shared_field=* #env.tag=* first_only=* neg_on_second=* typo_field=* | count()",
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "{mode:?}: {checked}");
        let saved = read_state(&state_path);
        assert!(saved.pending_inventory.is_empty());
        let mut fields: Vec<&str> = saved
            .unverified_leads
            .iter()
            .map(|l| l.field.as_str())
            .collect();
        fields.sort_unstable();
        assert_eq!(fields, vec!["first_only", "neg_on_second", "typo_field"]);

        // Type-only scope matching a repo+type source (first_type) does not invent pending work,
        // filters known fields and prefixed tags, and keeps typos.
        let (code, type_only) = dir.run_json(&[
            "check",
            "#type=first_type #event_simpleName=EventAlpha | first_only=* #env.tag=* env.tag=* typo_type_only=* | count()",
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 1, "{mode:?}: {type_only}");
        assert!(diagnostic(&type_only, "CQL_UNMAPPED_FIELD"), "{type_only}");
        assert!(
            !diagnostic(&type_only, "CQL_INVENTORY_PENDING"),
            "{type_only}"
        );
        let saved = read_state(&state_path);
        assert!(
            saved.pending_inventory.is_empty(),
            "represented type-only scope must not invent pending work: {:?}",
            saved.pending_inventory
        );
        let type_only_leads: Vec<&str> = saved
            .unverified_leads
            .iter()
            .filter(|l| l.source == scope(None, Some("first_type")))
            .map(|l| l.field.as_str())
            .collect();
        assert_eq!(
            type_only_leads,
            vec!["env.tag", "typo_type_only"],
            "tag #env.tag is covered while non-tag env.tag and typo remain"
        );

        // Type-only source (solo_type) keeps tag vs non-tag distinct on capture too.
        dir.capture(
            "#type=solo_type #event_simpleName=EventAlpha | solo_field=* #solo.tag=* solo.tag=* solo_typo=* | count()",
            json!([{"_count": "3"}]),
        );
        let after_solo = read_state(&state_path);
        assert!(after_solo.pending_inventory.is_empty());
        let solo_leads: Vec<&str> = after_solo
            .unverified_leads
            .iter()
            .filter(|l| l.source == scope(None, Some("solo_type")))
            .map(|l| l.field.as_str())
            .collect();
        assert_eq!(solo_leads, vec!["solo.tag", "solo_typo"]);
    }
}

#[test]
fn a_duplicate_capture_needs_no_map_but_a_new_field_requires_the_bound_pack() {
    let dir = Temp::new();
    let pack = build_pack(&[(
        Some("synth_repo"),
        Some("alpha_type"),
        &[FieldSpec::observed("known_field")],
    )]);
    let (state, snapshot) = setup_reconciled(
        &dir,
        DiscoveryMode::Full,
        vec![scope(Some("synth_repo"), Some("alpha_type"))],
        &pack,
    );
    let first = "#type=novel_type | select([first_field])";
    let extended = "#type=novel_type | select([first_field, second_field])";
    dir.capture(first, json!([{"first_field":"x"}]));
    let saved = fs::read(&state).unwrap();
    let offline = snapshot.with_extension("offline");
    fs::rename(&snapshot, &offline).unwrap();
    dir.capture(first, json!([{"first_field":"x"}]));
    assert_eq!(dir.tally(), json!({"new-source-lead":1,"nothing-new":1}));
    dir.capture(extended, json!([{"first_field":"x","second_field":"y"}]));
    assert_eq!(dir.tally()["not-recorded"], 1);
    assert_eq!(fs::read(&state).unwrap(), saved);
    fs::rename(offline, snapshot).unwrap();
    dir.capture(extended, json!([{"first_field":"x","second_field":"y"}]));
    let after = read_state(&state);
    assert_eq!(after.pending_inventory.len(), 1);
    assert_eq!(after.unverified_leads.len(), 2);
    assert!(
        after
            .unverified_leads
            .iter()
            .any(|l| l.field == "second_field")
    );
}

#[test]
fn filters_do_not_create_sources_while_new_types_and_disjunctions_remain_actionable() {
    let pack = build_pack(&[(
        Some("synth_repo"),
        Some("alpha_type"),
        &[
            FieldSpec::observed("known_field"),
            FieldSpec::observed("expected_type"),
        ],
    )]);

    // 1. Filter-only queries (event filter, regex, wildcard, text:startsWith, negation) never
    // establish a new source in pending_inventory on either check or capture.
    for (query, expected_tally) in [
        (
            "#repo=synth_repo | test(#type == expected_type) | count()",
            "not-creditable",
        ),
        (
            "#repo=synth_repo | test(expected_type == #type) | count()",
            "not-creditable",
        ),
        (
            r##"#repo=synth_repo #event_simpleName=EventAlpha | known_field=* | count()"##,
            "not-creditable",
        ),
        (
            r##"#repo=synth_repo | in(field="#event_simpleName", values=["EventAlpha", "EventBeta"]) | known_field=* | count()"##,
            "not-creditable",
        ),
        (
            r##"#repo=synth_repo | regex("novel.*", field="#type") | known_field=* | count()"##,
            "not-creditable",
        ),
        (
            r##"#repo=synth_repo | wildcard("novel*", field="#type") | known_field=* | count()"##,
            "not-creditable",
        ),
        (
            r##"#repo=synth_repo | text:startsWith(#type, substring="novel") | known_field=* | count()"##,
            "not-creditable",
        ),
        (
            r##"#repo=synth_repo | NOT (#type=alpha_type) | known_field=* | count()"##,
            "no-single-source",
        ),
    ] {
        let dir = Temp::new();
        let (state_path, _) = setup_reconciled(
            &dir,
            DiscoveryMode::Quick,
            vec![scope(Some("synth_repo"), Some("alpha_type"))],
            &pack,
        );
        let (code, checked) = dir.run_json(&[
            "check",
            query,
            "--inventory-state",
            state_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "check {query}: {checked}");
        assert!(
            read_state(&state_path).pending_inventory.is_empty(),
            "check must not invent pending work for filter query: {query}"
        );

        dir.capture(query, json!([{"_count": "2"}]));
        assert!(
            read_state(&state_path).pending_inventory.is_empty(),
            "capture must not invent pending work for filter query: {query}"
        );
        assert_eq!(dir.tally(), json!({expected_tally: 1}), "query={query}");
    }

    // 2. Real new #type on an existing repo creates source-only pending work without raw query terms.
    let dir = Temp::new();
    let (state_path, _) = setup_reconciled(
        &dir,
        DiscoveryMode::Full,
        vec![scope(Some("synth_repo"), Some("alpha_type"))],
        &pack,
    );
    dir.capture(
        "#repo=synth_repo #type=novel_type | known_field=* novel_typo=* | count()",
        json!([{"_count": "4"}]),
    );
    let saved = read_state(&state_path);
    assert_eq!(saved.pending_inventory.len(), 1);
    assert_eq!(
        saved.pending_inventory[0].source,
        scope(Some("synth_repo"), Some("novel_type"))
    );
    assert!(saved.pending_inventory[0].new_source);
    assert!(
        saved.pending_inventory[0].fields.is_empty(),
        "raw query terms must stay out of pending_inventory.fields: {:?}",
        saved.pending_inventory[0].fields
    );
    assert_eq!(dir.tally(), json!({"new-source-lead": 1}));

    // 3. Supported disjunctions (OR, in(), test()) keep concrete new types actionable on capture
    // and check without duplicating already-known alpha_type.
    for (query, expected_new_types) in [
        (
            r##"#repo=synth_repo (#type=novel_one OR #type=novel_two) | select(known_field)"##,
            vec!["novel_one", "novel_two"],
        ),
        (
            r##"#repo=synth_repo | in(field="#type", values=["alpha_type", "novel_three"]) | count()"##,
            vec!["novel_three"],
        ),
        (
            r##"#repo=synth_repo | test(#type == "novel_four") | count()"##,
            vec!["novel_four"],
        ),
        (
            r##"#repo=synth_repo | test("expected_type" == #type) | count()"##,
            vec!["expected_type"],
        ),
    ] {
        let cap_dir = Temp::new();
        let (cap_state, _) = setup_reconciled(
            &cap_dir,
            DiscoveryMode::Full,
            vec![scope(Some("synth_repo"), Some("alpha_type"))],
            &pack,
        );
        cap_dir.capture(query, json!([{"known_field": "v"}]));
        let after = read_state(&cap_state);
        let mut new_types: Vec<String> = after
            .pending_inventory
            .iter()
            .map(|w| {
                assert!(w.new_source, "{query}: {w:?}");
                assert!(w.fields.is_empty(), "{query}: {w:?}");
                assert_eq!(w.source.repo.as_deref(), Some("synth_repo"));
                w.source.type_.clone().unwrap()
            })
            .collect();
        new_types.sort();
        assert_eq!(new_types, expected_new_types, "capture {query}");
        assert_eq!(cap_dir.tally()["new-source-lead"], 1, "{query}");

        // Repeating the disjunction capture adds no duplicate work.
        cap_dir.capture(query, json!([{"known_field": "v"}]));
        assert_eq!(cap_dir.tally()["nothing-new"], 1, "{query}");

        // The check path recognizes the same types, but queues them only without a map.
        let chk_dir = Temp::new();
        let (chk_state, _) = setup_reconciled(
            &chk_dir,
            DiscoveryMode::Full,
            vec![scope(Some("synth_repo"), Some("alpha_type"))],
            &pack,
        );
        let check = || {
            let (code, checked) = chk_dir.run_json(&[
                "check",
                query,
                "--inventory-state",
                chk_state.to_str().unwrap(),
                "--json",
            ]);
            assert!(code == 0 || code == 1, "{query}: {checked}");
            read_state(&chk_state)
        };
        assert!(check().pending_inventory.is_empty(), "check {query}");
        let mut without_map = read_state(&chk_state);
        without_map.packs.clear();
        without_map.active_pack = None;
        without_map.reconciled_at = None;
        without_map.reconciled_evidence_sha256 = None;
        save_state(&chk_state, &without_map);
        let mut chk_types: Vec<String> = check()
            .pending_inventory
            .iter()
            .map(|w| w.source.type_.clone().unwrap())
            .collect();
        chk_types.sort();
        assert_eq!(chk_types, expected_new_types, "check {query}");
    }
}

#[test]
fn historical_mixed_leads_resolve_consistently_without_read_rewrite_and_preserve_notice_hash() {
    let dir = Temp::new();
    let pack = build_pack(&[
        (
            Some("synth_repo"),
            Some("alpha_type"),
            &[
                FieldSpec::observed("known_field"),
                FieldSpec::observed_tag("#env.tag"),
                FieldSpec::negative("neg_field"),
            ],
        ),
        (
            Some("multi_repo"),
            Some("first_type"),
            &[
                FieldSpec::observed("shared_field"),
                FieldSpec::observed("first_only"),
            ],
        ),
        (
            Some("multi_repo"),
            Some("second_type"),
            &[FieldSpec::observed("shared_field")],
        ),
    ]);
    let (state_path, _) = setup_reconciled(
        &dir,
        DiscoveryMode::Full,
        vec![
            scope(Some("synth_repo"), Some("alpha_type")),
            scope(Some("multi_repo"), Some("first_type")),
            scope(Some("multi_repo"), Some("second_type")),
        ],
        &pack,
    );

    // Inject historical mixed entries directly as saved by an earlier build.
    let s_repo = scope(Some("synth_repo"), None);
    let s_exact = scope(Some("synth_repo"), Some("alpha_type"));
    let s_multi = scope(Some("multi_repo"), None);
    let s_other = scope(Some("other_repo"), Some("other_type"));

    let mut state = read_state(&state_path);
    state.unverified_leads = vec![
        UnverifiedFieldLead {
            source: s_repo.clone(),
            field: "known_field".into(),
        },
        UnverifiedFieldLead {
            source: s_repo.clone(),
            field: "#env.tag".into(),
        },
        UnverifiedFieldLead {
            source: s_repo.clone(),
            field: "neg_field".into(),
        },
        UnverifiedFieldLead {
            source: s_repo.clone(),
            field: "typo_lead".into(),
        },
        UnverifiedFieldLead {
            source: s_multi.clone(),
            field: "first_only".into(),
        },
    ];
    state.pending_inventory = serde_json::from_value(json!([
        {
            "id": discovery::source_id(&s_repo),
            "source": s_repo,
            "fields": ["#env.tag", "known_field", "typo_field"],
            "source_types": [],
            "new_source": false,
            "revision": 2,
            "notified_revision": 0,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_exact),
            "source": s_exact,
            "fields": ["known_field"],
            "source_types": [],
            "new_source": false,
            "revision": 1,
            "notified_revision": 0,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_multi),
            "source": s_multi,
            "fields": ["first_only", "shared_field"],
            "source_types": [],
            "new_source": false,
            "revision": 3,
            "notified_revision": 3,
            "deferred": true,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_other),
            "source": s_other,
            "fields": ["other_field"],
            "source_types": [],
            "new_source": true,
            "revision": 4,
            "notified_revision": 1,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        }
    ]))
    .unwrap();
    // Reconcile this historical state so we prove reconciliation stays Done across reads and acks.
    let reconciled_digest = state.evidence_digest().unwrap();
    state.reconciled_evidence_sha256 = Some(reconciled_digest.clone());
    save_state(&state_path, &state);
    let raw_before = fs::read(&state_path).unwrap();

    // Compute what a stale pre-resolution snapshot (that still counted s_exact) would have been.
    let stale_unfiltered_sha = {
        let mut stale_work = vec![
            (discovery::source_id(&s_repo), 2_u64),
            (discovery::source_id(&s_exact), 1_u64),
            (discovery::source_id(&s_other), 4_u64),
        ];
        stale_work.sort_unstable();
        cqlmatic::sha256_hex(
            &serde_json::to_vec(&(
                "cqlmatic.inventory-notice",
                1_u32,
                environment(),
                &stale_work,
            ))
            .unwrap(),
        )
    };

    // 1. Read-only status --brief and --summary resolve covered fields consistently without rewriting state.json.
    let (code, brief_report) = dir.run_json(&[
        "status",
        "--state",
        state_path.to_str().unwrap(),
        "--json",
        "--brief",
    ]);
    assert_eq!(code, 0, "{brief_report}");
    assert_eq!(
        fs::read(&state_path).unwrap(),
        raw_before,
        "read-only status must not rewrite state.json"
    );
    assert_eq!(brief_report["readiness"]["reconciliation"], "done");
    assert_eq!(brief_report["counts"]["pending_inventory"], 3);
    assert_eq!(brief_report["counts"]["inventory_notifications"], 2);
    assert_eq!(brief_report["counts"]["unverified_leads"], 3);
    let displayed_snapshot = brief_report["notification_snapshot"].clone();
    assert_eq!(displayed_snapshot["count"], 2, "{brief_report}");
    let displayed_sha = displayed_snapshot["snapshot_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(displayed_sha, stale_unfiltered_sha);

    let (code, summary_report) = dir.run_json(&[
        "status",
        "--state",
        state_path.to_str().unwrap(),
        "--json",
        "--summary",
    ]);
    assert_eq!(code, 0, "{summary_report}");
    assert_eq!(summary_report["counts"]["pending_inventory"], 3);
    assert_eq!(summary_report["counts"]["inventory_notifications"], 2);
    assert_eq!(summary_report["counts"]["unverified_leads"], 3);
    let pending = summary_report["pending_inventory"].as_array().unwrap();
    let find_pending = |s: &Scope| {
        let id = discovery::source_id(s);
        pending.iter().find(|w| w["id"] == id)
    };
    assert!(
        find_pending(&s_exact).is_none(),
        "fully covered historical entry must be retired: {pending:?}"
    );
    assert_eq!(
        find_pending(&s_repo).unwrap()["fields"],
        json!(["typo_field"])
    );
    assert_eq!(find_pending(&s_repo).unwrap()["revision"], 2);
    assert_eq!(
        find_pending(&s_multi).unwrap()["fields"],
        json!(["first_only"])
    );
    assert_eq!(find_pending(&s_multi).unwrap()["deferred"], true);
    assert_eq!(find_pending(&s_multi).unwrap()["revision"], 3);
    assert_eq!(
        find_pending(&s_other).unwrap()["fields"],
        json!(["other_field"])
    );
    assert_eq!(find_pending(&s_other).unwrap()["revision"], 4);
    assert_eq!(find_pending(&s_other).unwrap()["notified_revision"], 1);

    // 2. Reject stale unfiltered snapshot cleanly without mutating state.
    let (code, _, err) = dir.run_inventory(
        json!({
            "kind": "acknowledge-inventory-notice",
            "snapshot_sha256": stale_unfiltered_sha,
            "defer": true
        }),
        &["--brief"],
    );
    assert_eq!(code, 2, "{err}");
    assert_eq!(fs::read(&state_path).unwrap(), raw_before);

    // 3. Acknowledge the displayed snapshot -> succeeds, preserves reconciliation and deferrals.
    let (code, acked, err) = dir.run_inventory(
        json!({
            "kind": "acknowledge-inventory-notice",
            "snapshot_sha256": displayed_sha,
            "defer": true
        }),
        &["--brief"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(acked["action"]["acknowledged_snapshot"], displayed_snapshot);
    assert_eq!(acked["status"]["notification_snapshot"], Value::Null);
    assert_eq!(acked["status"]["counts"]["inventory_notifications"], 0);
    assert_eq!(acked["status"]["settings_attention"], true);
    assert_eq!(acked["status"]["readiness"]["reconciliation"], "done");

    // Re-acknowledging the same snapshot is rejected.
    let (code, _, _) = dir.run_inventory(
        json!({
            "kind": "acknowledge-inventory-notice",
            "snapshot_sha256": displayed_sha,
            "defer": true
        }),
        &["--brief"],
    );
    assert_eq!(code, 2);

    // 4. Re-sending an already-covered field is a no-op; introducing a new field bumps revision
    // cleanly, clears stale covered fields, preserves unaffected entries, and updates the snapshot.
    let before_noop = fs::read(&state_path).unwrap();
    let (code, noop, err) = dir.run_inventory(
        json!({
            "kind": "record-inventory-hints",
            "environment": environment(),
            "hints": [{"source": s_repo, "fields": ["known_field"]}]
        }),
        &["--brief"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(noop["action"]["new_work_revisions"], 0);
    assert_eq!(noop["status"]["notification_snapshot"], Value::Null);
    assert_eq!(fs::read(&state_path).unwrap(), before_noop);

    let (code, introduced, err) = dir.run_inventory(
        json!({
            "kind": "record-inventory-hints",
            "environment": environment(),
            "hints": [{"source": s_repo, "fields": ["brand_new_field"]}]
        }),
        &["--brief"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(introduced["action"]["new_work_revisions"], 1);
    let new_snapshot = introduced["status"]["notification_snapshot"].clone();
    assert_eq!(new_snapshot["count"], 1, "{introduced}");
    let new_sha = new_snapshot["snapshot_sha256"].as_str().unwrap().to_owned();
    assert_ne!(new_sha, displayed_sha);

    // Reload and verify unaffected entries preserved revisions & deferrals while s_repo bumped to 3.
    let reloaded = read_state(&state_path);
    let reloaded_status = assess(&reloaded, std::slice::from_ref(&pack)).unwrap();
    let reloaded_repo = reloaded_status
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_repo))
        .unwrap();
    assert_eq!(reloaded_repo.revision, 3);
    assert_eq!(reloaded_repo.notified_revision, 2);
    assert!(!reloaded_repo.deferred);
    assert_eq!(reloaded_repo.fields, vec!["brand_new_field", "typo_field"]);
    let reloaded_multi = reloaded_status
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_multi))
        .unwrap();
    assert_eq!(reloaded_multi.revision, 3);
    assert_eq!(reloaded_multi.notified_revision, 3);
    assert!(reloaded_multi.deferred);
    let reloaded_other = reloaded_status
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_other))
        .unwrap();
    assert_eq!(reloaded_other.revision, 4);
    assert_eq!(reloaded_other.notified_revision, 4);
    assert!(reloaded_other.deferred);
    assert_eq!(
        brief(&reloaded_status, None)["notification_snapshot"],
        new_snapshot
    );

    // Old snapshot is rejected; new snapshot succeeds.
    let (code, _, _) = dir.run_inventory(
        json!({
            "kind": "acknowledge-inventory-notice",
            "snapshot_sha256": displayed_sha,
            "defer": true
        }),
        &["--brief"],
    );
    assert_eq!(code, 2);
    let (code, ack_new, err) = dir.run_inventory(
        json!({
            "kind": "acknowledge-inventory-notice",
            "snapshot_sha256": new_sha,
            "defer": true
        }),
        &["--brief"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(ack_new["status"]["notification_snapshot"], Value::Null);
    assert_eq!(ack_new["status"]["counts"]["inventory_notifications"], 0);
}

#[test]
fn pack_activation_and_qualifying_capture_reevaluate_stored_mixed_leads() {
    let dir = Temp::new();
    let state_path = dir.state_path();

    let s_repo = scope(Some("synth_repo"), None);
    let s_alpha = scope(Some("synth_repo"), Some("alpha_type"));
    let s_multi = scope(Some("multi_repo"), None);
    let s_first = scope(Some("multi_repo"), Some("first_type"));
    let s_second = scope(Some("multi_repo"), Some("second_type"));
    let s_other = scope(Some("other_repo"), Some("other_type"));

    let mut state = InventoryState::new(T0).unwrap();
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            "Synthetic target before activation".into(),
            vec![s_alpha.clone(), s_first.clone(), s_second.clone()],
            T0,
        )
        .unwrap();
    state.unverified_leads = vec![
        UnverifiedFieldLead {
            source: s_repo.clone(),
            field: "known_field".into(),
        },
        UnverifiedFieldLead {
            source: s_repo.clone(),
            field: "#env.tag".into(),
        },
        UnverifiedFieldLead {
            source: s_repo.clone(),
            field: "captured_later".into(),
        },
        UnverifiedFieldLead {
            source: s_repo.clone(),
            field: "typo_field".into(),
        },
        UnverifiedFieldLead {
            source: s_multi.clone(),
            field: "first_only".into(),
        },
    ];
    state.pending_inventory = serde_json::from_value(json!([
        {
            "id": discovery::source_id(&s_repo),
            "source": s_repo,
            "fields": ["#env.tag", "captured_later", "known_field", "typo_field"],
            "source_types": [],
            "new_source": false,
            "revision": 2,
            "notified_revision": 2,
            "deferred": true,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_alpha),
            "source": s_alpha,
            "fields": ["known_field"],
            "source_types": [],
            "new_source": false,
            "revision": 1,
            "notified_revision": 0,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        },
        {
            "id": discovery::source_id(&s_other),
            "source": s_other,
            "fields": ["other_field"],
            "source_types": [],
            "new_source": true,
            "revision": 5,
            "notified_revision": 2,
            "deferred": false,
            "after_run": 0,
            "resolution": null
        }
    ]))
    .unwrap();
    save_state(&state_path, &state);

    // 1. Activate a pack via import-pack covering known_field and #env.tag (plus first_only on
    // first_type only). Stored unverified_leads and mixed pending fields are re-evaluated.
    let pack = build_pack(&[
        (
            Some("synth_repo"),
            Some("alpha_type"),
            &[
                FieldSpec::observed("known_field"),
                FieldSpec::observed_tag("#env.tag"),
            ],
        ),
        (
            Some("multi_repo"),
            Some("first_type"),
            &[FieldSpec::observed("first_only")],
        ),
        (
            Some("multi_repo"),
            Some("second_type"),
            &[FieldSpec::observed("shared_only")],
        ),
    ]);
    let import_file = dir.0.join("incoming-pack.json");
    save_pack(&import_file, &pack);

    let (code, imported, err) = dir.run_inventory(
        json!({
            "kind": "import-pack",
            "pack_file": import_file.to_str().unwrap()
        }),
        &[],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(imported["action"]["pack_updated"], true);
    assert_eq!(imported["status"]["inventory_notification_count"], 1);

    let after_activation = read_state(&state_path);
    let remaining_leads: Vec<&str> = after_activation
        .unverified_leads
        .iter()
        .map(|l| l.field.as_str())
        .collect();
    assert_eq!(
        remaining_leads,
        vec!["captured_later", "typo_field", "first_only"],
        "activation must prune covered known_field and #env.tag while keeping unresolved and ambiguous leads"
    );
    let stored_repo_work = after_activation
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_repo))
        .unwrap();
    assert_eq!(
        stored_repo_work.fields,
        vec!["#env.tag", "captured_later", "known_field", "typo_field"]
    );
    let open = after_activation
        .open_pending_work_with_pack(stored_repo_work, Some(&pack))
        .unwrap();
    assert_eq!(open.fields, vec!["captured_later", "typo_field"]);
    assert_eq!(stored_repo_work.revision, 2);
    assert_eq!(stored_repo_work.notified_revision, 2);
    assert!(stored_repo_work.deferred);
    let stored_other = after_activation
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_other))
        .unwrap();
    assert_eq!(stored_other.revision, 5);
    assert_eq!(stored_other.notified_revision, 2);
    assert_eq!(stored_other.fields, vec!["other_field"]);

    // Fully covered s_alpha is retired from notifications, leaving only s_other notifying.
    let (code, brief_after_import) = dir.run_json(&[
        "status",
        "--state",
        state_path.to_str().unwrap(),
        "--json",
        "--brief",
    ]);
    assert_eq!(code, 0, "{brief_after_import}");
    assert_eq!(brief_after_import["counts"]["inventory_notifications"], 1);

    // Reconcile after activation so we verify qualifying hook capture keeps reconciliation Done.
    let (code, reconciled, err) = dir.run_inventory(
        json!({"kind": "reconcile", "reviewed_at": T2}),
        &["--brief"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reconciled["status"]["readiness"]["reconciliation"], "done");

    // 2. Qualifying hook capture on alpha_type confirms captured_later -> resolves it from both
    // unverified_leads and projected pending work while preserving reconciliation Done.
    dir.capture(
        "#repo=synth_repo #type=alpha_type | select(captured_later)",
        json!([{"captured_later": "ok"}]),
    );
    let after_cap = read_state(&state_path);
    assert!(
        !after_cap
            .unverified_leads
            .iter()
            .any(|l| l.field == "captured_later"),
        "qualifying capture must prune covered partial lead when sole type confirms it: {:?}",
        after_cap.unverified_leads
    );
    assert!(
        after_cap
            .unverified_leads
            .iter()
            .any(|l| l.field == "first_only"),
        "ambiguous multi-type lead must remain until second_type also covers it"
    );
    let status_after_cap = assess(&after_cap, std::slice::from_ref(&pack)).unwrap();
    assert_eq!(status_after_cap.reconciliation, Progress::Done);
    let repo_status_work = status_after_cap
        .pending_inventory
        .iter()
        .find(|w| w.id == discovery::source_id(&s_repo))
        .unwrap();
    assert_eq!(repo_status_work.fields, vec!["typo_field"]);
    assert_eq!(summary(&status_after_cap)["counts"]["unverified_leads"], 2);

    // 3. Qualifying hook capture on second_type confirms first_only -> now ALL compatible types
    // in multi_repo cover first_only, so the ambiguous repo-only lead resolves too!
    dir.capture(
        "#repo=multi_repo #type=second_type | select(first_only)",
        json!([{"first_only": "ok"}]),
    );
    let after_second_cap = read_state(&state_path);
    let remaining_after_second: Vec<(Scope, String)> = after_second_cap
        .unverified_leads
        .iter()
        .map(|l| (l.source.clone(), l.field.clone()))
        .collect();
    assert_eq!(remaining_after_second, vec![(s_repo, "typo_field".into())]);
    let final_status = assess(&after_second_cap, &[pack]).unwrap();
    assert_eq!(final_status.reconciliation, Progress::Done);

    // Repo-only capture never promotes to an exact typed lead.
    let mut promo_state = after_second_cap;
    promo_state
        .add_unverified_leads(vec![UnverifiedFieldLead {
            source: s_alpha.clone(),
            field: "repo_only_obs".into(),
        }])
        .unwrap();
    save_state(&state_path, &promo_state);
    dir.capture(
        "#repo=synth_repo | select(repo_only_obs)",
        json!([{"repo_only_obs": "v"}]),
    );
    let after_repo_obs = read_state(&state_path);
    assert!(
        after_repo_obs
            .unverified_leads
            .iter()
            .any(|l| l.source == s_alpha && l.field == "repo_only_obs"),
        "repo-only capture must never promote onto a specific typed lead"
    );
}
