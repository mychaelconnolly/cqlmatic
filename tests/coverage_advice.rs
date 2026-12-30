#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    app::{self, GroundingEvidence},
    contracts::*,
    discovery::{self, FieldSelection},
    environment::{self, Pack, PackData},
    inventory::{
        DiscoveryMode, DiscoveryRun, InventoryState, PackReference, ParserBinding,
        ParserDeclarations, ParserPage, ParserSnapshot, PendingInventoryWork, QueryObservation,
        QueryResultAssertion, QuickDepth, RawSnapshot, TargetScope, WorkResolution, parse_parser,
    },
    storage::Writer,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

const ALPHA_LABEL: &str = "#repo=alpha_repo #type=alpha-json";
const BETA_LABEL: &str = "#repo=beta_repo #type=beta-syslog";
const W1_SOURCE: &str = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
const W1_FIELD: &str = "2026-01-01T23:45:00Z/2026-01-02T00:00:00Z";
const W2_SOURCE: &str = "2026-01-05T00:00:00Z/2026-01-06T00:00:00Z";
const W2_FIELD: &str = "2026-01-05T23:45:00Z/2026-01-06T00:00:00Z";
const W3_SOURCE: &str = "2026-01-07T00:00:00Z/2026-01-08T00:00:00Z";
const W3_FIELD: &str = "2026-01-07T23:45:00Z/2026-01-08T00:00:00Z";
const SERVER: &str = "synth";

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-coverage-advice-{}-{}",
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

    fn state_path(&self) -> PathBuf {
        self.0.join("inventory.json")
    }

    fn pack_path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn env_id() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "synthetic-view".into(),
    }
}

fn scope(repo: Option<&str>, type_: Option<&str>) -> Scope {
    Scope {
        repo: repo.map(str::to_owned),
        type_: type_.map(str::to_owned),
        event: None,
    }
}

fn alpha_scope() -> Scope {
    scope(Some("alpha_repo"), Some("alpha-json"))
}

fn beta_scope() -> Scope {
    scope(Some("beta_repo"), Some("beta-syslog"))
}

fn alpha_id() -> String {
    discovery::source_id(&alpha_scope())
}

fn beta_id() -> String {
    discovery::source_id(&beta_scope())
}

fn prov(
    id: &str,
    source_type: &str,
    coverage: &str,
    retrieved_at: &str,
    window: Option<&str>,
) -> Value {
    let mut record = json!({
        "id": id,
        "source_type": source_type,
        "canonical_source": "Falcon NG-SIEM search API",
        "retrieved_at": retrieved_at,
        "redaction_status": "none",
        "coverage_status": coverage,
    });
    if let Some(window) = window {
        record["observation_window"] = json!(window);
    }
    record
}

fn source_record(
    id: &str,
    repo: Option<&str>,
    type_: Option<&str>,
    provenance_ids: &[&str],
    window: Option<&str>,
    measured_fields: Option<&[&str]>,
) -> Value {
    let mut selectors = serde_json::Map::new();
    if let Some(repo) = repo {
        selectors.insert("repo".into(), json!(repo));
    }
    if let Some(type_) = type_ {
        selectors.insert("type".into(), json!(type_));
    }
    let mut evidence = json!({ "observed": true });
    if let Some(window) = window {
        evidence["observation_window"] = json!(window);
    }
    if let Some(fields) = measured_fields {
        evidence["measured_fields"] = json!(fields);
    }
    json!({
        "id": id,
        "kind": if repo.is_some() { "repo" } else { "source" },
        "name": type_.or(repo).unwrap_or("unnamed"),
        "inventory_status": "observed-only",
        "selectors": Value::Object(selectors),
        "evidence": evidence,
        "provenance_ids": provenance_ids,
    })
}

fn observed_field(
    source_id: &str,
    path: &str,
    observed: bool,
    window: Option<&str>,
    provenance_ids: &[&str],
) -> Value {
    let is_tag = path.starts_with('#');
    let clean = path.trim_start_matches('#');
    let mut record = json!({
        "id": discovery::field_id(source_id, clean, is_tag),
        "source_id": source_id,
        "path": clean,
        "data_type": if observed { "string" } else { "unknown" },
        "is_tag": is_tag,
        "evidence_kind": "observed",
        "coverage": {
            "declared": false,
            "observed": observed,
            "rate": if observed { 1.0 } else { 0.0 },
        },
        "provenance_ids": provenance_ids,
    });
    if let Some(window) = window {
        record["observation_window"] = json!(window);
    }
    record
}

fn documented_field(source_id: &str, path: &str, provenance_ids: &[&str]) -> Value {
    let is_tag = path.starts_with('#');
    let clean = path.trim_start_matches('#');
    json!({
        "id": discovery::field_id(source_id, clean, is_tag),
        "source_id": source_id,
        "path": clean,
        "data_type": "unknown",
        "is_tag": is_tag,
        "evidence_kind": "documented",
        "coverage": { "observed": Value::Null },
        "provenance_ids": provenance_ids,
    })
}

fn declared_field(source_id: &str, path: &str, provenance_ids: &[&str]) -> Value {
    let is_tag = path.starts_with('#');
    let clean = path.trim_start_matches('#');
    json!({
        "id": discovery::field_id(source_id, clean, is_tag),
        "source_id": source_id,
        "path": clean,
        "data_type": "unknown",
        "is_tag": is_tag,
        "evidence_kind": "declared",
        "coverage": { "declared": true },
        "provenance_ids": provenance_ids,
    })
}

fn make_pack(created_at: &str, data: PackData) -> Pack {
    Pack::new(env_id(), created_at.into(), data).unwrap()
}

fn check_query(
    query: &str,
    pack: Option<&Pack>,
    evidence: Option<GroundingEvidence<'_>>,
    require_observed: bool,
) -> Analysis {
    app::check_with_evidence(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed,
                ..Context::default()
            },
        },
        pack,
        evidence,
    )
}

fn warnings<'a>(result: &'a Analysis, code: &str) -> Vec<&'a str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == code && d.severity == Severity::Warning)
        .map(|d| d.message.as_str())
        .collect()
}

fn parse_population_fields(message: &str) -> Vec<FieldSelection> {
    let (_, rest) = message
        .split_once("population_fields: ")
        .unwrap_or_else(|| panic!("expected population_fields JSON in: {message}"));
    let json_text = rest.trim_end_matches('.');
    serde_json::from_str(json_text)
        .unwrap_or_else(|err| panic!("invalid population_fields JSON `{json_text}`: {err}"))
}

fn assert_selections(actual: &[FieldSelection], expected: &[(Scope, Vec<&str>)]) {
    let actual_pairs: Vec<(Scope, Vec<&str>)> = actual
        .iter()
        .map(|s| {
            (
                s.source.clone(),
                s.fields.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(actual_pairs, expected);
}

fn evidence_for<'a>(
    pack: &'a Pack,
    inventory: Option<&'a InventoryState>,
) -> GroundingEvidence<'a> {
    GroundingEvidence {
        environment: &pack.environment,
        active_pack: Some(pack),
        query_observations: inventory.map_or(&[][..], |inv| inv.query_observations.as_slice()),
        captured_observations: inventory
            .map_or(&[][..], |inv| inv.captured_observations.as_slice()),
        capabilities: None,
        inventory,
    }
}

fn base_inventory(expected: Vec<Scope>, pack: &Pack, pack_path: &Path) -> InventoryState {
    let mut state = InventoryState::new("2026-01-01T00:00:00Z").unwrap();
    state
        .confirm(
            env_id(),
            if expected.is_empty() {
                TargetScope::FullEnvironment
            } else {
                TargetScope::SelectedSources
            },
            "Synthetic coverage advice inventory".into(),
            expected,
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    state.register_pack_sources(pack).unwrap();
    let reference = PackReference {
        path: pack_path.to_string_lossy().into_owned(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-02T00:05:00Z".into(),
        discovery_run: None,
        pruned_at: None,
        cleanup_pending: false,
    };
    state.packs.push(reference.clone());
    state.active_pack = Some(reference);
    state.validate().unwrap();
    state
}

fn write_inventory(temp: &Temp, state: &InventoryState, pack: &Pack, pack_path: &Path) {
    Writer::acquire(pack_path).unwrap().commit(pack).unwrap();
    Writer::acquire(&temp.state_path())
        .unwrap()
        .commit_bytes(
            &serde_json::to_vec(state).unwrap(),
            cqlmatic::inventory::MAX_STATE_BYTES,
        )
        .unwrap();
}

fn run_cli(temp: &Temp, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut cmd = cli_support::command_in(&temp.0);
    cmd.env("LOCALAPPDATA", temp.0.join("xdg-data"))
        .env("XDG_CONFIG_HOME", temp.0.join("xdg-config"))
        .env("XDG_DATA_HOME", temp.0.join("xdg-data"))
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn run_guard(temp: &Temp, repository: &str, query: &str) -> Option<Value> {
    let payload = json!({
        "session_id": "00000000-0000-0000-0000-000000000000",
        "transcript_path": null,
        "cwd": "/",
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"),
        "tool_input": {
            "repository": repository,
            "query_string": query,
            "start": "2026-01-05T00:00:00Z",
            "end": "2026-01-06T00:00:00Z",
        },
        "tool_use_id": "synthetic-call",
        "mcp_server": {"name": SERVER, "source": "dynamic"},
    });
    let output = run_cli(
        temp,
        &[
            "env",
            "capture",
            "--client",
            "claude-code",
            "--server",
            SERVER,
            "--state",
            temp.state_path().to_str().unwrap(),
        ],
        Some(payload.to_string().as_bytes()),
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    (!output.stdout.is_empty()).then(|| serde_json::from_slice(&output.stdout).unwrap())
}

fn tag_form_pack(partial: bool, other_fields: Vec<Value>) -> Pack {
    let aid = alpha_id();
    let mut data = PackData {
        sources: vec![source_record(
            &aid,
            Some("alpha_repo"),
            Some("alpha-json"),
            if partial {
                &["prov:observed", "prov:fieldset"]
            } else {
                &["prov:observed"]
            },
            Some(W1_SOURCE),
            None,
        )],
        fields: vec![
            observed_field(
                &aid,
                "#event.outcome",
                true,
                Some(W1_FIELD),
                &["prov:observed"],
            ),
            observed_field(&aid, "user.name", true, Some(W1_FIELD), &["prov:observed"]),
        ],
        provenance: vec![prov(
            "prov:observed",
            "ngsiem-api",
            "complete",
            "2026-01-02T00:05:00Z",
            Some(W1_FIELD),
        )],
        ..PackData::default()
    };
    if partial {
        data.provenance.push(prov(
            "prov:fieldset",
            "ngsiem-api",
            "partial",
            "2026-01-02T00:06:00Z",
            Some(W1_FIELD),
        ));
    }
    data.fields.extend(other_fields);
    make_pack("2026-01-02T00:06:00Z", data)
}

#[test]
fn tag_form_advice_replaces_unmapped_and_incomplete_advice() {
    for partial in [false, true] {
        let pack = tag_form_pack(partial, Vec::new());
        for (filter, replacement) in [
            ("event.outcome=failure", "#event.outcome"),
            ("#user.name=example", "user.name"),
        ] {
            let query = format!("{ALPHA_LABEL} {filter}");
            let checked = check_query(&query, Some(&pack), None, false);
            assert_eq!(
                checked.outcome,
                Outcome::NeedsFix,
                "{:?}",
                checked.diagnostics
            );
            let advice = warnings(&checked, "CQL_UNMAPPED_FIELD");
            assert_eq!(advice.len(), 1, "{checked:?}");
            assert!(
                advice[0].contains(&format!("`{replacement}`")),
                "{advice:?}"
            );
            assert!(advice[0].contains("observed"), "{advice:?}");
            assert!(advice[0].contains(ALPHA_LABEL), "{advice:?}");
            assert!(
                advice[0].ends_with(&format!("Use `{replacement}` for {ALPHA_LABEL}.")),
                "{advice:?}"
            );
            assert!(
                checked
                    .diagnostics
                    .iter()
                    .all(|d| !d.message.contains("population_fields"))
            );
        }
        for strict in [false, true] {
            let matching = check_query(
                &format!("{ALPHA_LABEL} #event.outcome=failure user.name=example"),
                Some(&pack),
                None,
                strict,
            );
            assert_eq!(matching.outcome, Outcome::Ready, "{matching:?}");
        }

        let missing = check_query(
            &format!("{ALPHA_LABEL} missing.field=*"),
            Some(&pack),
            None,
            false,
        );
        if partial {
            assert_eq!(missing.outcome, Outcome::Ready);
            assert_eq!(
                warnings(&missing, "CQL_INCOMPLETE_MAP"),
                [format!(
                    "missing.field is not listed in the map for {ALPHA_LABEL}; the map is incomplete (partial field listing). Measure it directly with population_fields: [{{\"source\":{{\"repo\":\"alpha_repo\",\"type\":\"alpha-json\"}},\"fields\":[\"missing.field\"]}}]."
                )],
            );
        } else {
            assert_eq!(missing.outcome, Outcome::NeedsFix);
            assert_eq!(
                warnings(&missing, "CQL_UNMAPPED_FIELD"),
                [format!(
                    "missing.field is not observed, documented or declared in the map for {ALPHA_LABEL}. Look up field names with `cqlmatic env inspect PACK_FILE --source {}`.",
                    alpha_id()
                )],
            );
        }
    }
}

#[test]
fn a_field_that_an_earlier_step_writes_under_another_name_is_named() {
    for partial in [false, true] {
        let pack = tag_form_pack(partial, Vec::new());
        let advice = |query: &str| {
            let checked = check_query(&format!("{ALPHA_LABEL} {query}"), Some(&pack), None, false);
            let code = ["CQL_UNMAPPED_FIELD", "CQL_INCOMPLETE_MAP"][usize::from(partial)];
            warnings(&checked, code).concat()
        };
        for (step, read, written) in [
            (
                "parseUrl(field=user.name)",
                "url.host",
                "An earlier step can write `user.name.host`",
            ),
            (
                "ipLocation(field=user.name)",
                "ip.country",
                "An earlier step can write `user.name.country`",
            ),
            (
                "asn(user.name)",
                "as.org",
                "An earlier step can write `user.name.org`",
            ),
            (
                r#"regex("(?<Domain>.+)", field=user.name)"#,
                "url.domain",
                "An earlier step can write `Domain`",
            ),
        ] {
            let said = advice(&format!("| {step} | groupBy([{read}], limit=max)"));
            assert!(
                said.ends_with(&format!(". {written}: read that name.")),
                "{said}"
            );
            // The step comes too late, or writes nothing of this name.
            for query in [
                format!("| {read}=* | {step} | count()"),
                format!("| {step} | groupBy([{read}s], limit=max)"),
            ] {
                let said = advice(&query);
                assert!(
                    !said.is_empty() && !said.contains("read that name"),
                    "{query}: {said}"
                );
            }
        }
        // The other fields keep their advice.
        let said =
            advice("| parseUrl(field=user.name) | groupBy([url.host, missing.field], limit=max)");
        assert!(
            said.starts_with("missing.field, url.host are not "),
            "{said}"
        );
        assert!(
            said.contains(" An earlier step can write `user.name.host`: read that name. "),
            "{said}"
        );
        let next = if partial {
            r#""fields":["missing.field"]}]."#.to_owned()
        } else {
            format!("--source {}`.", alpha_id())
        };
        assert!(said.ends_with(&next), "{said}");
        assert!(!partial || said.contains(" Measure it directly "), "{said}");
    }
}

#[test]
fn written_name_advice_uses_only_fields_available_at_every_read() {
    for partial in [false, true] {
        let pack = tag_form_pack(partial, Vec::new());
        let advice = |query: &str| {
            let checked = check_query(&format!("{ALPHA_LABEL} {query}"), Some(&pack), None, false);
            let code = ["CQL_UNMAPPED_FIELD", "CQL_INCOMPLETE_MAP"][usize::from(partial)];
            warnings(&checked, code).concat()
        };
        for query in [
            "url.host=* | parseUrl(field=user.name) | groupBy(url.host, limit=max)",
            "| parseUrl(field=user.name) | drop([user.name.host]) | groupBy(url.host, limit=max)",
            "| parseUrl(field=user.name) | rename(user.name.host, as=machine) | groupBy(url.host, limit=max)",
            "| parseUrl(field=user.name) | url.host=* | select([user.name]) | url.host=*",
            "| parseUrl(field=user.name) | parseUrl(field=user.name, as=link) | url.host=*",
            "| parseUrl(field=user.name) | join({#repo=alpha_repo #type=alpha-json | url.host=*}, field=user.name)",
        ] {
            let said = advice(query);
            assert!(
                said.contains("url.host") && !said.contains("read that name"),
                "{query}: {said}"
            );
        }
        for query in [
            "| join({#repo=alpha_repo #type=alpha-json | parseUrl(field=user.name) | url.host=*}, field=user.name)",
            // Later steps read the group, not the event.
            "| parseUrl(field=user.name) | groupBy(url.host, function=count(as=n), limit=max) | table([url.host, n], limit=max)",
            "| parseUrl(field=user.name) | groupBy([url.host], limit=max) | sort(_count, limit=max) | url.host=*",
        ] {
            let said = advice(query);
            assert!(
                said.contains("`user.name.host`: read that name"),
                "{query}: {said}"
            );
        }
    }
}

#[test]
fn tag_form_advice_applies_to_reads_and_preserves_strict_grounding() {
    let pack = tag_form_pack(true, Vec::new());
    for read in [
        "event.outcome=failure",
        "| groupBy([event.outcome], limit=max)",
        "| select([event.outcome])",
        "| table([event.outcome], limit=10)",
        "| count(event.outcome)",
        r#"| regex("^failure", field=event.outcome)"#,
        r#"| test(getField("event.outcome") == "failure")"#,
        "(event.outcome=failure or user.name=example)",
    ] {
        for strict in [false, true] {
            let checked = check_query(&format!("{ALPHA_LABEL} {read}"), Some(&pack), None, strict);
            assert_eq!(
                checked.outcome,
                if strict {
                    Outcome::NeedsContext
                } else {
                    Outcome::NeedsFix
                },
                "{read}, strict={strict}: {checked:?}",
            );
            let advice = warnings(&checked, "CQL_UNMAPPED_FIELD");
            assert_eq!(advice.len(), 1, "{read}, strict={strict}: {checked:?}");
            assert!(advice[0].contains("`#event.outcome`"), "{advice:?}");
            assert!(warnings(&checked, "CQL_INCOMPLETE_MAP").is_empty());
        }
    }
    let repeated_source = check_query(
        &format!("(({ALPHA_LABEL} event.outcome=failure) or ({ALPHA_LABEL} user.name=example))"),
        Some(&pack),
        None,
        false,
    );
    assert!(
        warnings(&repeated_source, "CQL_UNMAPPED_FIELD")
            .iter()
            .any(|advice| advice.contains("`#event.outcome`")),
        "{repeated_source:?}",
    );
    let mixed = check_query(
        &format!("{ALPHA_LABEL} event.outcome=* missing.field=*"),
        Some(&pack),
        None,
        false,
    );
    let measurements = warnings(&mixed, "CQL_INCOMPLETE_MAP");
    assert_eq!(measurements.len(), 1);
    assert_selections(
        &parse_population_fields(measurements[0]),
        &[(alpha_scope(), vec!["missing.field"])],
    );
}

#[test]
fn tag_form_advice_respects_query_produced_fields_and_source_selection() {
    let aid = alpha_id();
    let bid = beta_id();
    let pack = tag_form_pack(
        true,
        vec![observed_field(
            &aid,
            "#counted",
            true,
            Some(W1_FIELD),
            &["prov:observed"],
        )],
    );
    for write in [
        r#"| event.outcome := "derived" | event.outcome=derived"#,
        "| count(as=counted) | counted>0",
    ] {
        for strict in [false, true] {
            let checked = check_query(&format!("{ALPHA_LABEL} {write}"), Some(&pack), None, strict);
            assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
            assert!(warnings(&checked, "CQL_UNMAPPED_FIELD").is_empty());
        }
    }

    let mut data = pack.data;
    data.sources.push(source_record(
        &bid,
        Some("beta_repo"),
        Some("beta-syslog"),
        &["prov:observed"],
        Some(W1_SOURCE),
        None,
    ));
    data.fields.push(observed_field(
        &bid,
        "event.outcome",
        true,
        Some(W1_FIELD),
        &["prov:observed"],
    ));
    let pack = make_pack("2026-01-02T00:06:00Z", data);
    for query in [
        format!("{BETA_LABEL} event.outcome=failure"),
        "event.outcome=failure".to_owned(),
    ] {
        let checked = check_query(&query, Some(&pack), None, false);
        assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
    }
    let checked = check_query(
        &format!("{ALPHA_LABEL} event.outcome=failure"),
        Some(&pack),
        None,
        false,
    );
    assert_eq!(checked.outcome, Outcome::NeedsFix, "{checked:?}");
    assert!(
        warnings(&checked, "CQL_UNMAPPED_FIELD")
            .iter()
            .any(|advice| advice.contains(ALPHA_LABEL) && advice.contains("`#event.outcome`"))
    );
    let checked = check_query(
        &format!("{BETA_LABEL} #user.name=example"),
        Some(&pack),
        None,
        false,
    );
    assert_eq!(
        warnings(&checked, "CQL_UNMAPPED_FIELD"),
        [format!(
            "#user.name is not observed, documented or declared in the map for {BETA_LABEL}. Look up field names with `cqlmatic env inspect PACK_FILE --source {bid}`."
        )],
    );
}

#[test]
fn tag_form_advice_reports_weaker_evidence() {
    let aid = alpha_id();
    let proof = &["prov:observed"];
    let pack = tag_form_pack(
        true,
        vec![
            declared_field(&aid, "#declared.field", proof),
            documented_field(&aid, "#documented.field", proof),
        ],
    );
    for (field, detail) in [
        ("declared.field", "declared for"),
        ("documented.field", "documented for"),
    ] {
        let checked = check_query(
            &format!("{ALPHA_LABEL} {field}=*"),
            Some(&pack),
            None,
            false,
        );
        let advice = warnings(&checked, "CQL_UNMAPPED_FIELD");
        assert_eq!(advice.len(), 1, "{checked:?}");
        assert!(advice[0].contains(&format!("`#{field}`")), "{advice:?}");
        assert!(advice[0].contains(detail), "{advice:?}");
        assert!(
            advice[0].ends_with(&format!(
                "Check whether the query should use `#{field}` there."
            )),
            "{advice:?}",
        );
        assert!(warnings(&checked, "CQL_INCOMPLETE_MAP").is_empty());
    }
}

/// The newest run did not observe the tag again, so an incomplete listing leaves both forms open.
#[test]
fn a_historical_tag_form_settles_only_a_complete_listing() {
    let mut historical = observed_field(
        &alpha_id(),
        "#old.field",
        true,
        Some(W1_FIELD),
        &["prov:observed"],
    );
    historical["refresh_status"] = json!("not-reobserved");
    for partial in [false, true] {
        let pack = tag_form_pack(partial, vec![historical.clone()]);
        let query = format!("{ALPHA_LABEL} old.field=*");
        let checked = check_query(&query, Some(&pack), None, false);
        let (outcome, code, other_code) = if partial {
            (Outcome::Ready, "CQL_INCOMPLETE_MAP", "CQL_UNMAPPED_FIELD")
        } else {
            (
                Outcome::NeedsFix,
                "CQL_UNMAPPED_FIELD",
                "CQL_INCOMPLETE_MAP",
            )
        };
        assert_eq!(checked.outcome, outcome, "{checked:?}");
        assert!(warnings(&checked, other_code).is_empty(), "{checked:?}");
        let advice = warnings(&checked, code);
        assert_eq!(advice.len(), 1, "{checked:?}");
        assert!(
            advice[0].contains(&format!(
                "`#old.field`: historically recorded for {ALPHA_LABEL}."
            )),
            "{advice:?}"
        );
        if partial {
            assert_selections(
                &parse_population_fields(advice[0]),
                &[(alpha_scope(), vec!["old.field"])],
            );
        } else {
            assert!(!advice[0].contains("population_fields"), "{advice:?}");
        }
    }
}

const SECOND_TYPE: &str = "alpha-other";
const BOTH_TYPES_QUERY: &str = "#repo=alpha_repo event.outcome=failure";

fn tag_form_pack_with_second_source(
    first_partial: bool,
    second_partial: bool,
    fields: &[&str],
) -> Pack {
    let mut data = tag_form_pack(first_partial || second_partial, Vec::new()).data;
    if !first_partial {
        data.sources[0]["provenance_ids"] = json!(["prov:observed"]);
    }
    let second = discovery::source_id(&scope(Some("alpha_repo"), Some(SECOND_TYPE)));
    data.sources.push(source_record(
        &second,
        Some("alpha_repo"),
        Some(SECOND_TYPE),
        if second_partial {
            &["prov:observed", "prov:fieldset"]
        } else {
            &["prov:observed"]
        },
        Some(W1_SOURCE),
        None,
    ));
    data.fields.extend(
        fields
            .iter()
            .map(|path| observed_field(&second, path, true, Some(W1_FIELD), &["prov:observed"])),
    );
    make_pack("2026-01-02T00:06:00Z", data)
}

#[test]
fn tag_form_advice_is_nonblocking_when_another_source_has_no_fields() {
    for partial in [false, true] {
        let pack = tag_form_pack_with_second_source(partial, partial, &[]);
        let checked = check_query(BOTH_TYPES_QUERY, Some(&pack), None, false);
        assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
        let advice = warnings(&checked, "CQL_INCOMPLETE_MAP");
        assert_eq!(advice.len(), 1, "{checked:?}");
        for text in ["`#event.outcome`", "alpha-json", SECOND_TYPE] {
            assert!(advice[0].contains(text), "{advice:?}");
        }
        assert!(
            advice[0].contains(&format!(
                "Use `#event.outcome` for {ALPHA_LABEL}. The map cannot tell whether"
            )),
            "{advice:?}",
        );
        assert!(!advice[0].contains("population_fields"), "{advice:?}");
        assert!(warnings(&checked, "CQL_UNMAPPED_FIELD").is_empty());

        let temp = Temp::new();
        let path = temp.pack_path("pack.json");
        let state = base_inventory(
            vec![alpha_scope(), scope(Some("alpha_repo"), Some(SECOND_TYPE))],
            &pack,
            &path,
        );
        write_inventory(&temp, &state, &pack, &path);
        let guard = run_guard(&temp, "synthetic-view", BOTH_TYPES_QUERY).expect("advisory");
        let output = &guard["hookSpecificOutput"];
        assert!(output.get("permissionDecision").is_none(), "{output}");
        let reason = output["additionalContext"].as_str().unwrap();
        assert!(reason.contains("CQL_INCOMPLETE_MAP"), "{reason}");
        assert!(reason.contains("`#event.outcome`"), "{reason}");
    }
}

#[test]
fn tag_form_advice_measures_only_open_partial_sources() {
    for partial in [false, true] {
        let mut data = tag_form_pack_with_second_source(partial, true, &["other.field"]).data;
        data.fields.push(observed_field(
            &alpha_id(),
            "#event.reason",
            true,
            Some(W1_FIELD),
            &["prov:observed"],
        ));
        let pack = make_pack("2026-01-02T00:06:00Z", data);
        let query = format!("{BOTH_TYPES_QUERY} event.reason=*");
        let checked = check_query(&query, Some(&pack), None, false);
        assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
        let advice = warnings(&checked, "CQL_INCOMPLETE_MAP");
        assert_eq!(advice.len(), 1, "{checked:?}");
        for text in [
            "`#event.outcome`",
            "`#event.reason`",
            "alpha-json",
            SECOND_TYPE,
        ] {
            assert!(advice[0].contains(text), "{advice:?}");
        }
        assert_selections(
            &parse_population_fields(advice[0]),
            &[(
                scope(Some("alpha_repo"), Some(SECOND_TYPE)),
                vec!["event.outcome", "event.reason"],
            )],
        );
        assert!(warnings(&checked, "CQL_UNMAPPED_FIELD").is_empty());
    }
}

#[test]
fn tag_form_advice_does_not_measure_legacy_sources_with_discovery_pending() {
    let temp = Temp::new();
    let pack = tag_form_pack_with_second_source(false, false, &["other.field"]);
    let other = scope(Some("alpha_repo"), Some(SECOND_TYPE));
    let inventory = base_inventory(vec![other], &pack, &temp.pack_path("pack.json"));
    let evidence = Some(evidence_for(&pack, Some(&inventory)));
    let legacy = check_query(
        &format!("#type={SECOND_TYPE} event.outcome=failure"),
        Some(&pack),
        evidence,
        false,
    );
    assert!(warnings(&legacy, "CQL_INCOMPLETE_MAP")[0].contains("legacy import"));
    let checked = check_query(BOTH_TYPES_QUERY, Some(&pack), evidence, false);
    assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
    let advice = warnings(&checked, "CQL_INCOMPLETE_MAP");
    assert_eq!(advice.len(), 1, "{checked:?}");
    assert!(
        advice[0].contains(SECOND_TYPE) && advice[0].contains("`#event.outcome`"),
        "{advice:?}"
    );
    assert!(!advice[0].contains("population_fields"), "{advice:?}");
}

#[test]
fn tag_form_advice_groups_fields_so_the_guard_can_show_all_of_them() {
    let temp = Temp::new();
    let fields = [
        "event.action",
        "event.code",
        "event.kind",
        "event.outcome",
        "event.reason",
        "event.result",
    ];
    let mut data = PackData {
        provenance: tag_form_pack(false, Vec::new()).data.provenance,
        ..PackData::default()
    };
    for index in 0..60 {
        let repo = format!("example_repo_{index:02}");
        let id = discovery::source_id(&scope(Some(&repo), Some("example-json")));
        data.sources.push(source_record(
            &id,
            Some(&repo),
            Some("example-json"),
            &["prov:observed"],
            Some(W1_SOURCE),
            None,
        ));
        for (index, name) in fields.iter().enumerate() {
            let path = if index % 2 == 0 {
                format!("#{name}")
            } else {
                name.to_string()
            };
            data.fields.push(observed_field(
                &id,
                &path,
                true,
                Some(W1_FIELD),
                &["prov:observed"],
            ));
        }
    }
    let pack = make_pack("2026-01-02T00:06:00Z", data);
    let query_fields = fields
        .iter()
        .enumerate()
        .map(|(index, name)| {
            if index % 2 == 0 {
                name.to_string()
            } else {
                format!("#{name}")
            }
        })
        .collect::<Vec<_>>();
    let query = format!("groupBy([{}], limit=max)", query_fields.join(", "));
    let checked = check_query(&query, Some(&pack), None, false);
    let advice = warnings(&checked, "CQL_UNMAPPED_FIELD");
    assert_eq!(advice.len(), 1, "{:?}", checked.diagnostics);
    let mut sorted_fields = query_fields;
    sorted_fields.sort();
    assert!(
        advice[0].starts_with(&format!("{} are ", sorted_fields.join(", "))),
        "{advice:?}"
    );

    let path = temp.pack_path("pack.json");
    let state = base_inventory(Vec::new(), &pack, &path);
    write_inventory(&temp, &state, &pack, &path);
    let guard = run_guard(&temp, "synthetic-view", &query).expect("denial");
    assert_eq!(guard["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = guard["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    for (index, name) in fields.iter().enumerate() {
        let alternate = if index % 2 == 0 {
            format!("#{name}")
        } else {
            name.to_string()
        };
        assert!(reason.contains(&format!("`{alternate}`")), "{reason}");
    }
    assert!(!reason.contains("and 2 more"), "{reason}");
}

#[test]
fn tag_form_advice_names_every_source_with_the_other_form() {
    for partial in [false, true] {
        let pack = tag_form_pack_with_second_source(partial, partial, &["#event.outcome"]);
        let checked = check_query(BOTH_TYPES_QUERY, Some(&pack), None, false);
        assert_eq!(checked.outcome, Outcome::NeedsFix, "{checked:?}");
        let advice = warnings(&checked, "CQL_UNMAPPED_FIELD");
        assert_eq!(advice.len(), 1, "{checked:?}");
        for text in ["`#event.outcome`", "alpha-json", SECOND_TYPE] {
            assert!(advice[0].contains(text), "{advice:?}");
        }
        assert!(warnings(&checked, "CQL_INCOMPLETE_MAP").is_empty());

        let second = discovery::source_id(&scope(Some("alpha_repo"), Some(SECOND_TYPE)));
        let mut data = pack.data;
        data.fields.retain(|record| record["source_id"] != second);
        data.fields.push(documented_field(
            &second,
            "#event.outcome",
            &["prov:observed"],
        ));
        let mixed = make_pack("2026-01-02T00:06:00Z", data);
        let checked = check_query(BOTH_TYPES_QUERY, Some(&mixed), None, false);
        let advice = warnings(&checked, "CQL_UNMAPPED_FIELD");
        assert_eq!(advice.len(), 1, "{checked:?}");
        assert!(
            advice[0].contains("observed for #repo=alpha_repo #type=alpha-json")
                && advice[0].contains("documented for #repo=alpha_repo #type=alpha-other")
                && advice[0].ends_with(&format!("Use `#event.outcome` for {ALPHA_LABEL}.")),
            "{advice:?}",
        );
    }
}

#[test]
fn tag_form_advice_can_block_with_another_settled_source() {
    for partial in [false, true] {
        let pack = tag_form_pack_with_second_source(partial, false, &["other.field"]);
        let checked = check_query(BOTH_TYPES_QUERY, Some(&pack), None, false);
        assert_eq!(checked.outcome, Outcome::NeedsFix, "{checked:?}");
        let advice = warnings(&checked, "CQL_UNMAPPED_FIELD");
        assert_eq!(advice.len(), 1, "{checked:?}");
        assert!(
            advice[0].contains("`#event.outcome`") && advice[0].contains("alpha-json"),
            "{advice:?}"
        );
        assert!(!advice[0].contains(SECOND_TYPE), "{advice:?}");
        assert!(warnings(&checked, "CQL_INCOMPLETE_MAP").is_empty());

        let second = scope(Some("alpha_repo"), Some(SECOND_TYPE));
        let mut data = tag_form_pack_with_second_source(partial, true, &[]).data;
        data.fields.push(observed_field(
            &discovery::source_id(&second),
            "event.outcome",
            false,
            None,
            &["prov:observed"],
        ));
        let pack = make_pack("2026-01-02T00:06:00Z", data);
        let zero = check_query(BOTH_TYPES_QUERY, Some(&pack), None, false);
        let advice = warnings(&zero, "CQL_UNMAPPED_FIELD");
        assert_eq!(advice.len(), 1, "{zero:?}");
        assert!(advice[0].contains("`#event.outcome`"), "{advice:?}");
        assert!(warnings(&zero, "CQL_INCOMPLETE_MAP").is_empty());
    }
}

#[test]
fn tag_form_advice_keeps_the_old_answer_when_the_requested_form_is_listed() {
    for partial in [false, true] {
        let pack = tag_form_pack_with_second_source(partial, partial, &["event.outcome"]);
        let checked = check_query(BOTH_TYPES_QUERY, Some(&pack), None, false);
        assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
        assert!(warnings(&checked, "CQL_UNMAPPED_FIELD").is_empty());
        assert!(warnings(&checked, "CQL_INCOMPLETE_MAP").is_empty());

        let mut parent = documented_field(&alpha_id(), "event", &["prov:observed"]);
        parent["data_type"] = json!("object");
        let pack = tag_form_pack(partial, vec![parent]);
        for strict in [false, true] {
            let checked = check_query(
                &format!("{ALPHA_LABEL} event.outcome=failure"),
                Some(&pack),
                None,
                strict,
            );
            assert_eq!(
                checked.outcome,
                if strict {
                    Outcome::NeedsContext
                } else {
                    Outcome::Ready
                },
                "{checked:?}"
            );
            assert!(warnings(&checked, "CQL_UNMAPPED_FIELD").is_empty());
            assert!(warnings(&checked, "CQL_INCOMPLETE_MAP").is_empty());
            if strict {
                assert!(
                    !checked.grounding.basis["alpha_repo:alpha-json:event.outcome"]
                        .contains("skipped")
                );
            }
        }

        let second = discovery::source_id(&scope(Some("alpha_repo"), Some(SECOND_TYPE)));
        let mut parent = documented_field(&second, "event", &["prov:observed"]);
        parent["data_type"] = json!("object");
        let mut data = tag_form_pack_with_second_source(partial, partial, &[]).data;
        data.fields.push(parent);
        let pack = make_pack("2026-01-02T00:06:00Z", data);
        let checked = check_query(BOTH_TYPES_QUERY, Some(&pack), None, false);
        assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
        assert!(warnings(&checked, "CQL_UNMAPPED_FIELD").is_empty());
        assert!(warnings(&checked, "CQL_INCOMPLETE_MAP").is_empty());
    }
}

#[test]
fn strict_tag_form_advice_skips_conditional_query_writes() {
    let pack = tag_form_pack(false, Vec::new());
    let checked = check_query(
        &format!("{ALPHA_LABEL} | case {{ event.outcome := 1; * }} | event.outcome=1"),
        Some(&pack),
        None,
        true,
    );
    assert_eq!(checked.outcome, Outcome::NeedsContext, "{checked:?}");
    assert!(
        checked
            .grounding
            .missing
            .iter()
            .any(|key| key.ends_with(":event.outcome")),
        "{checked:?}"
    );
    assert!(
        warnings(&checked, "CQL_UNMAPPED_FIELD").is_empty(),
        "{checked:?}"
    );
}

#[test]
fn tag_form_advice_uses_an_observed_tag_when_the_plain_form_was_measured_zero() {
    for partial in [false, true] {
        for window in [None, Some(W1_FIELD)] {
            let measured_zero = observed_field(
                &alpha_id(),
                "event.outcome",
                false,
                window,
                &["prov:observed"],
            );
            let pack = tag_form_pack(partial, vec![measured_zero]);
            for strict in [false, true] {
                let checked = check_query(
                    &format!("{ALPHA_LABEL} event.outcome=failure"),
                    Some(&pack),
                    Some(evidence_for(&pack, None)),
                    strict,
                );
                assert_eq!(
                    checked.outcome,
                    if strict {
                        Outcome::NeedsContext
                    } else {
                        Outcome::NeedsFix
                    },
                    "{checked:?}"
                );
                let advice = warnings(&checked, "CQL_UNMAPPED_FIELD");
                assert_eq!(advice.len(), 1, "{checked:?}");
                assert!(advice[0].contains("`#event.outcome`"), "{advice:?}");
                assert!(
                    checked
                        .diagnostics
                        .iter()
                        .all(|d| !d.message.contains("population_fields"))
                );
            }
        }
    }
}

#[test]
fn tag_form_advice_does_not_treat_zero_measurement_as_a_known_form() {
    for partial in [false, true] {
        let pack = tag_form_pack(
            partial,
            vec![observed_field(
                &alpha_id(),
                "#absent.field",
                false,
                Some(W1_FIELD),
                &["prov:observed"],
            )],
        );
        let control = tag_form_pack(partial, Vec::new());
        let query = format!("{ALPHA_LABEL} absent.field=*");
        let measured = check_query(&query, Some(&pack), None, false);
        let unmeasured = check_query(&query, Some(&control), None, false);
        assert_eq!(measured.outcome, unmeasured.outcome, "{measured:?}");
        for code in ["CQL_UNMAPPED_FIELD", "CQL_INCOMPLETE_MAP"] {
            assert_eq!(
                warnings(&measured, code),
                warnings(&unmeasured, code),
                "{measured:?}"
            );
        }
    }
}

/// An inventory whose one source is bound to a parser with this script and these tags.
fn inventory_with_parser(temp: &Temp, pack: &Pack, script: &str, tags: &[&str]) -> InventoryState {
    let saved = |response: Value| {
        RawSnapshot::new(response.to_string().as_bytes(), "2026-01-02T00:00:00Z").unwrap()
    };
    let page = ParserPage {
        offset: 0,
        limit: 100,
        snapshot: saved(json!({"resources":["example-parser"],
            "meta":{"pagination":{"offset":0,"total":1}}})),
    };
    let detail = saved(
        json!({"resources":[{"id":"example-parser","name":"example-parser",
        "script":script,"fields_to_tag":tags}]}),
    );
    let parser_sha256 = detail.sha256.clone();
    let parser = parse_parser("example-parser", detail).unwrap();
    let mut state = base_inventory(vec![alpha_scope()], pack, &temp.pack_path("pack.json"));
    state
        .import_parser_inventory(vec![page], vec![parser])
        .unwrap();
    state
        .sources
        .iter_mut()
        .find(|s| s.id == alpha_id())
        .unwrap()
        .binding = Some(ParserBinding::Parser {
        parser_id: "example-parser".into(),
        parser_sha256,
        reviewed_at: "2026-01-02T00:05:00Z".into(),
        evidence: "Example parser inspected".into(),
        semantics: vec![],
    });
    state
}

/// The source's parser writes the requested form, and the map has no current observation of the other.
#[test]
fn a_bound_parser_outweighs_a_form_without_a_current_observation() {
    let temp = Temp::new();
    let aid = alpha_id();
    let proof = &["prov:observed"];
    let mut old = observed_field(&aid, "#old.name", true, Some(W1_FIELD), proof);
    old["refresh_status"] = json!("not-reobserved");
    let script = "documented.name := 1 | declared.name := 1 | old.name := 1 \
                  | tagged.name := 1 | tagged.only := 1";
    for (partial, script, code) in [
        (false, script.to_owned(), "CQL_PARSER_DECLARATION"),
        (true, script.to_owned(), "CQL_PARSER_DECLARATION"),
        (
            true,
            format!("parseJson() | {script}"),
            "CQL_PARSER_UNREVIEWED",
        ),
    ] {
        let pack = tag_form_pack(
            partial,
            vec![
                documented_field(&aid, "#documented.name", proof),
                declared_field(&aid, "#declared.name", proof),
                old.clone(),
                documented_field(&aid, "tagged.name", proof),
                documented_field(&aid, "#tagged.only", proof),
            ],
        );
        let state = inventory_with_parser(&temp, &pack, &script, &["tagged.name", "tagged.only"]);
        let evidence = Some(evidence_for(&pack, Some(&state)));
        for (field, other, basis) in [
            ("documented.name", "#documented.name", "documented"),
            ("declared.name", "#declared.name", "declared"),
            ("old.name", "#old.name", "historically recorded"),
            ("#tagged.name", "tagged.name", "documented"),
        ] {
            let query = format!("{ALPHA_LABEL} | {field}=*");
            let checked = check_query(&query, Some(&pack), evidence, false);
            assert_eq!(checked.outcome, Outcome::Ready, "{checked:?}");
            let notice = warnings(&checked, code);
            assert_eq!(notice.len(), 1, "{checked:?}");
            assert!(
                notice[0].contains(&format!("declares {field}, but"))
                    && notice[0].contains(&format!("`{other}` as {basis}")),
                "{notice:?}"
            );
            for blocked in ["CQL_UNMAPPED_FIELD", "CQL_INCOMPLETE_MAP"] {
                assert!(warnings(&checked, blocked).is_empty(), "{checked:?}");
            }
            // Strict checks need an observation, whatever the parser declares.
            let strict = check_query(&query, Some(&pack), evidence, true);
            assert_ne!(strict.outcome, Outcome::Ready, "{strict:?}");
            assert!(warnings(&strict, code).is_empty(), "{strict:?}");
        }
        // Fields with the same evidence share one notice.
        let together = check_query(
            &format!("{ALPHA_LABEL} | documented.name=* | #tagged.name=* | declared.name=*"),
            Some(&pack),
            evidence,
            false,
        );
        let notices = warnings(&together, code);
        assert_eq!(notices.len(), 2, "{together:?}");
        assert!(
            notices.iter().any(|notice| {
                notice.contains("declares #tagged.name, documented.name, but")
                    && notice.contains("`tagged.name`, `#documented.name` as documented")
            }),
            "{notices:?}"
        );
        // This parser writes only the tag, so nothing speaks for the plain form.
        let plain = check_query(
            &format!("{ALPHA_LABEL} | tagged.only=*"),
            Some(&pack),
            evidence,
            false,
        );
        assert_eq!(plain.outcome, Outcome::NeedsFix, "{plain:?}");
        assert!(warnings(&plain, code).is_empty(), "{plain:?}");
        let advice = warnings(&plain, "CQL_UNMAPPED_FIELD");
        assert!(
            advice.len() == 1 && advice[0].contains("`#tagged.only`"),
            "{plain:?}"
        );

        // With the inventory, the command and the search hook let the query through.
        write_inventory(&temp, &state, &pack, &temp.pack_path("pack.json"));
        let query = format!("{ALPHA_LABEL} documented.name=failure");
        let state_path = temp.state_path();
        let args = [
            "check",
            "--inventory-state",
            state_path.to_str().unwrap(),
            &query,
        ];
        let output = run_cli(&temp, &args, None);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let guard = run_guard(&temp, "synthetic-view", &query).expect("context");
        let hook = &guard["hookSpecificOutput"];
        assert!(hook["permissionDecision"].is_null(), "{guard:?}");
        for text in [
            std::str::from_utf8(&output.stderr).unwrap(),
            hook["additionalContext"].as_str().unwrap(),
        ] {
            assert!(
                text.contains(code) && text.contains("`#documented.name` as documented"),
                "{text}"
            );
        }

        // A typed plan cannot accept a warning, so a blocking one would withhold the query.
        let plan = json!({"schema_version":1,"input":{"mode":"plan","plan":{
            "source":{"repo":"alpha_repo","type":"alpha-json"},
            "filters":[{"op":"exists","field":"documented.name"}],
            "steps":[{"op":"count","as":"_count"}]}}});
        let generated = app::generate_with_evidence(
            serde_json::from_value(plan).unwrap(),
            Some(&pack),
            evidence,
        );
        assert!(generated.query.is_some(), "{generated:?}");
    }
}

#[test]
fn a_bound_parser_names_the_other_form_as_a_query_takes_it() {
    let temp = Temp::new();
    let proof = &["prov:observed"];
    let field = documented_field(&alpha_id(), "#user\u{a0}id", proof);
    let pack = tag_form_pack(false, vec![field]);
    let state = inventory_with_parser(&temp, &pack, r#""user\u00A0id" := 1"#, &[]);
    let checked = check_query(
        &format!(r#"{ALPHA_LABEL} | "user\u00A0id"=*"#),
        Some(&pack),
        Some(evidence_for(&pack, Some(&state))),
        false,
    );
    let notice = warnings(&checked, "CQL_PARSER_UNREVIEWED");
    assert_eq!(notice.len(), 1, "{checked:?}");
    assert!(
        notice[0].contains(r##"declares "user\u00A0id", but the map lists `"#user\u00A0id"` as"##),
        "{notice:?}"
    );
}

#[test]
fn tag_form_advice_prefers_observed_tag_to_a_bound_parser_declaration() {
    let temp = Temp::new();
    for partial in [false, true] {
        let pack = tag_form_pack(partial, vec![]);
        let state =
            inventory_with_parser(&temp, &pack, "event.outcome := 1 | parser.extra := 1", &[]);
        let evidence = Some(evidence_for(&pack, Some(&state)));
        let declared = check_query(
            &format!("{ALPHA_LABEL} parser.extra=*"),
            Some(&pack),
            evidence,
            false,
        );
        assert_eq!(
            warnings(&declared, "CQL_PARSER_DECLARATION").len(),
            1,
            "{declared:?}"
        );
        let strict_declared = check_query(
            &format!("{ALPHA_LABEL} parser.extra=*"),
            Some(&pack),
            evidence,
            true,
        );
        assert_eq!(strict_declared.outcome, Outcome::NeedsContext);
        assert!(
            warnings(&strict_declared, "CQL_PARSER_DECLARATION").is_empty(),
            "{strict_declared:?}"
        );
        let checked = check_query(
            &format!("{ALPHA_LABEL} event.outcome=failure"),
            Some(&pack),
            evidence,
            false,
        );
        assert_eq!(checked.outcome, Outcome::NeedsFix, "{checked:?}");
        assert!(warnings(&checked, "CQL_UNMAPPED_FIELD")[0].contains("`#event.outcome`"));
        assert!(
            checked
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("population"))
        );
    }
}

#[test]
fn tag_form_advice_reaches_cli_and_guard() {
    let temp = Temp::new();
    let pack = tag_form_pack(true, Vec::new());
    let path = temp.pack_path("pack.json");
    let state = base_inventory(vec![alpha_scope()], &pack, &path);
    write_inventory(&temp, &state, &pack, &path);

    let query = format!("{ALPHA_LABEL} event.outcome=failure");
    let path = path.to_str().unwrap();
    for flags in [vec![], vec!["--json", "--brief"]] {
        let mut args = vec!["check", "--pack", path, &query];
        let structured = !flags.is_empty();
        args.extend(flags);
        let output = run_cli(&temp, &args, None);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let text = String::from_utf8(if structured {
            output.stdout
        } else {
            output.stderr
        })
        .unwrap();
        assert!(text.contains("CQL_UNMAPPED_FIELD"), "{text}");
        assert!(text.contains("`#event.outcome`"), "{text}");
        assert!(!text.contains("population_fields"), "{text}");
    }
    let guard = run_guard(&temp, "synthetic-view", &query).expect("denial");
    let output = &guard["hookSpecificOutput"];
    assert_eq!(output["permissionDecision"], "deny");
    let reason = output["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("CQL_UNMAPPED_FIELD"), "{reason}");
    assert!(reason.contains("`#event.outcome`"), "{reason}");
    assert!(!reason.contains("population_fields"), "{reason}");

    let accepted = check_query(
        &format!(
            "// cqlmatic accept CQL_UNMAPPED_FIELD: the field appears after the parser change\n{query}"
        ),
        Some(&pack),
        None,
        false,
    );
    assert_eq!(accepted.outcome, Outcome::Ready, "{accepted:?}");
    assert!(accepted.diagnostics.iter().any(app::is_accepted_blocking));
}

#[test]
fn partial_fieldset_advises_before_measurement_then_distinguishes_real_from_typo() {
    let aid = alpha_id();
    let src_key = aid.strip_prefix("env:repo:").unwrap();
    let vol_pid = format!("prov:api:20260102T000500Z:{src_key}:volume:0");
    let fs_pid = format!("prov:api:20260102T000500Z:{src_key}:fieldset:1");
    let pop_pid = format!("prov:api:20260102T000500Z:{src_key}:population:2");

    // Verify all three attachment shapes for partial fieldset provenance:
    // 1. linked on documented field, 2. linked on source, 3. unlinked discovery provenance in pack.
    for shape in ["documented-field", "source-linked", "unlinked-discovery"] {
        let source_pids: Vec<&str> = if shape == "source-linked" {
            vec![vol_pid.as_str(), fs_pid.as_str()]
        } else {
            vec![vol_pid.as_str()]
        };
        let mut fields = vec![observed_field(
            &aid,
            "src.ip",
            true,
            Some(W1_FIELD),
            &[pop_pid.as_str()],
        )];
        if shape == "documented-field" {
            fields.push(documented_field(&aid, "listed.only", &[fs_pid.as_str()]));
        }
        let partial_pack = make_pack(
            "2026-01-02T00:06:00Z",
            PackData {
                sources: vec![source_record(
                    &aid,
                    Some("alpha_repo"),
                    Some("alpha-json"),
                    &source_pids,
                    Some(W1_SOURCE),
                    Some(&["src.ip"]),
                )],
                fields,
                provenance: vec![
                    prov(
                        &vol_pid,
                        "ngsiem-api",
                        "complete",
                        "2026-01-02T00:05:00Z",
                        Some(W1_SOURCE),
                    ),
                    prov(
                        &fs_pid,
                        "ngsiem-api",
                        "partial",
                        "2026-01-02T00:05:01Z",
                        Some(W1_FIELD),
                    ),
                    prov(
                        &pop_pid,
                        "ngsiem-api",
                        "complete",
                        "2026-01-02T00:05:02Z",
                        Some(W1_FIELD),
                    ),
                ],
                ..PackData::default()
            },
        );

        // Before measurement: both real field and one-letter typo carry explicit uncertainty (advisory, not blocked).
        for field in ["user.real", "user.rea"] {
            let query = format!("#repo=alpha_repo #type=alpha-json | {field}=* | count()");
            let ordinary = check_query(&query, Some(&partial_pack), None, false);
            assert_eq!(
                ordinary.outcome,
                Outcome::Ready,
                "{shape} {field}: {:?}",
                ordinary.diagnostics
            );
            assert!(
                warnings(&ordinary, "CQL_UNMAPPED_FIELD").is_empty(),
                "{shape} {field}: {:?}",
                ordinary.diagnostics
            );
            let advice = warnings(&ordinary, "CQL_INCOMPLETE_MAP");
            assert_eq!(
                advice.len(),
                1,
                "{shape} {field}: {:?}",
                ordinary.diagnostics
            );
            assert!(advice[0].contains(field), "{}", advice[0]);
            assert!(advice[0].contains(ALPHA_LABEL), "{}", advice[0]);
            assert!(advice[0].contains("incomplete"), "{}", advice[0]);
            let selections = parse_population_fields(advice[0]);
            assert_selections(&selections, &[(alpha_scope(), vec![field])]);
            assert!(
                ordinary.grounding.basis[&format!("alpha_repo:alpha-json:{field}")]
                    .contains("CQL_UNMAPPED_FIELD skipped: partial field listing"),
                "{:?}",
                ordinary.grounding.basis
            );

            // Strict mode keeps strict evidence requirements intact.
            let strict = check_query(&query, Some(&partial_pack), None, true);
            assert_eq!(strict.outcome, Outcome::NeedsContext);
            assert_eq!(
                strict.grounding.missing,
                vec![format!("alpha_repo:alpha-json:{field}")]
            );
            assert!(warnings(&strict, "CQL_INCOMPLETE_MAP").is_empty());
        }
    }

    // After targeted population measurement of both user.real (observed) and user.rea (measured absent),
    // while alpha's fieldset remains partial: real passes, typo blocks, another unmeasured field advises.
    let measured_pack = make_pack(
        "2026-01-03T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[vol_pid.as_str(), fs_pid.as_str()],
                Some(W1_SOURCE),
                Some(&["src.ip", "user.real", "user.rea"]),
            )],
            fields: vec![
                observed_field(&aid, "src.ip", true, Some(W1_FIELD), &[pop_pid.as_str()]),
                observed_field(&aid, "user.real", true, Some(W1_FIELD), &[pop_pid.as_str()]),
                observed_field(&aid, "user.rea", false, Some(W1_FIELD), &[pop_pid.as_str()]),
            ],
            provenance: vec![
                prov(
                    &vol_pid,
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:00Z",
                    Some(W1_SOURCE),
                ),
                prov(
                    &fs_pid,
                    "ngsiem-api",
                    "partial",
                    "2026-01-02T00:05:01Z",
                    Some(W1_FIELD),
                ),
                prov(
                    &pop_pid,
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:02Z",
                    Some(W1_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );

    let real_ok = check_query(
        "#repo=alpha_repo #type=alpha-json | user.real=* | count()",
        Some(&measured_pack),
        None,
        false,
    );
    assert_eq!(real_ok.outcome, Outcome::Ready, "{:?}", real_ok.diagnostics);
    assert!(warnings(&real_ok, "CQL_UNMAPPED_FIELD").is_empty());
    assert!(warnings(&real_ok, "CQL_INCOMPLETE_MAP").is_empty());

    let typo_blocked = check_query(
        "#repo=alpha_repo #type=alpha-json | user.rea=* | count()",
        Some(&measured_pack),
        None,
        false,
    );
    assert_eq!(
        typo_blocked.outcome,
        Outcome::NeedsFix,
        "{:?}",
        typo_blocked.diagnostics
    );
    assert_eq!(warnings(&typo_blocked, "CQL_UNMAPPED_FIELD").len(), 1);
    assert!(warnings(&typo_blocked, "CQL_INCOMPLETE_MAP").is_empty());

    let still_unmeasured = check_query(
        "#repo=alpha_repo #type=alpha-json | user.other=* | count()",
        Some(&measured_pack),
        None,
        false,
    );
    assert_eq!(still_unmeasured.outcome, Outcome::Ready);
    assert_eq!(warnings(&still_unmeasured, "CQL_INCOMPLETE_MAP").len(), 1);

    // Once a strictly newer fieldset of the whole window supersedes the earlier partial one,
    // unlisted fields block again.
    let newer_fs_pid = format!("prov:api:20260106T000501Z:{src_key}:fieldset:1");
    let complete_pack = make_pack(
        "2026-01-06T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[vol_pid.as_str(), fs_pid.as_str(), newer_fs_pid.as_str()],
                Some(W2_SOURCE),
                Some(&["src.ip"]),
            )],
            fields: vec![
                observed_field(&aid, "src.ip", true, Some(W1_FIELD), &[pop_pid.as_str()]),
                documented_field(&aid, "listed.old", &[fs_pid.as_str()]),
                documented_field(&aid, "listed.new", &[newer_fs_pid.as_str()]),
            ],
            provenance: vec![
                prov(
                    &vol_pid,
                    "ngsiem-api",
                    "complete",
                    "2026-01-06T00:05:00Z",
                    Some(W2_SOURCE),
                ),
                prov(
                    &fs_pid,
                    "ngsiem-api",
                    "partial",
                    "2026-01-02T00:05:01Z",
                    Some(W1_FIELD),
                ),
                prov(
                    &newer_fs_pid,
                    "ngsiem-api",
                    "complete",
                    "2026-01-06T00:05:01Z",
                    Some(W2_SOURCE),
                ),
                prov(
                    &pop_pid,
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:02Z",
                    Some(W1_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );
    let now_blocked = check_query(
        "#repo=alpha_repo #type=alpha-json | user.other=* | count()",
        Some(&complete_pack),
        None,
        false,
    );
    assert_eq!(now_blocked.outcome, Outcome::NeedsFix);
    assert_eq!(warnings(&now_blocked, "CQL_UNMAPPED_FIELD").len(), 1);
    assert!(warnings(&now_blocked, "CQL_INCOMPLETE_MAP").is_empty());
}

#[test]
fn legacy_pending_inventory_vs_complete_listing_with_unrelated_work_or_open_parser_review() {
    let temp = Temp::new();
    let aid = alpha_id();
    let bid = beta_id();
    let legacy_pack = make_pack(
        "2026-01-02T00:00:00Z",
        PackData {
            sources: vec![
                source_record(
                    &aid,
                    Some("alpha_repo"),
                    Some("alpha-json"),
                    &["prov:legacy"],
                    None,
                    None,
                ),
                source_record(
                    &bid,
                    Some("beta_repo"),
                    Some("beta-syslog"),
                    &["prov:legacy"],
                    None,
                    None,
                ),
            ],
            fields: vec![
                observed_field(&aid, "src.ip", true, None, &["prov:legacy"]),
                observed_field(
                    &aid,
                    "known.absent",
                    false,
                    Some(W1_FIELD),
                    &["prov:legacy"],
                ),
                observed_field(&bid, "host.name", true, None, &["prov:legacy"]),
            ],
            provenance: vec![prov(
                "prov:legacy",
                "console-export",
                "observed-only",
                "2026-01-01T00:00:00Z",
                None,
            )],
            ..PackData::default()
        },
    );
    let pack_path = temp.pack_path("legacy.json");

    // 1. Standalone pack (no inventory): unknown coverage alone must stay blocking.
    let standalone = check_query(
        "#repo=alpha_repo #type=alpha-json | unseen.field=* | count()",
        Some(&legacy_pack),
        None,
        false,
    );
    assert_eq!(standalone.outcome, Outcome::NeedsFix);
    assert_eq!(warnings(&standalone, "CQL_UNMAPPED_FIELD").len(), 1);
    assert!(warnings(&standalone, "CQL_INCOMPLETE_MAP").is_empty());

    // 2. Legacy import in inventory with alpha expected (discovery pending) and beta queued via new_source.
    let mut state = base_inventory(vec![alpha_scope()], &legacy_pack, &pack_path);
    for (repo, type_, label, expected_scope) in [
        ("alpha_repo", "alpha-json", ALPHA_LABEL, alpha_scope()),
        ("beta_repo", "beta-syslog", BETA_LABEL, beta_scope()),
    ] {
        let query = format!("#repo={repo} #type={type_} | unseen.field=* | count()");
        let ordinary = check_query(
            &query,
            Some(&legacy_pack),
            Some(evidence_for(&legacy_pack, Some(&state))),
            false,
        );
        assert_eq!(
            ordinary.outcome,
            Outcome::Ready,
            "{label}: {:?}",
            ordinary.diagnostics
        );
        assert!(warnings(&ordinary, "CQL_UNMAPPED_FIELD").is_empty());
        let advice = warnings(&ordinary, "CQL_INCOMPLETE_MAP");
        assert_eq!(advice.len(), 1, "{label}: {:?}", ordinary.diagnostics);
        assert!(advice[0].contains(label), "{}", advice[0]);
        assert!(
            advice[0].contains("discovery still pending"),
            "{}",
            advice[0]
        );
        assert_selections(
            &parse_population_fields(advice[0]),
            &[(expected_scope, vec!["unseen.field"])],
        );

        // Strict mode still demands observed evidence.
        let strict = check_query(
            &query,
            Some(&legacy_pack),
            Some(evidence_for(&legacy_pack, Some(&state))),
            true,
        );
        assert_eq!(strict.outcome, Outcome::NeedsContext);
        assert!(warnings(&strict, "CQL_INCOMPLETE_MAP").is_empty());
    }

    // Actual measured negative on legacy-pending alpha stays blocking.
    let negative = check_query(
        "#repo=alpha_repo #type=alpha-json | known.absent=* | count()",
        Some(&legacy_pack),
        Some(evidence_for(&legacy_pack, Some(&state))),
        false,
    );
    assert_eq!(negative.outcome, Outcome::NeedsFix);
    assert_eq!(warnings(&negative, "CQL_UNMAPPED_FIELD").len(), 1);
    assert!(warnings(&negative, "CQL_INCOMPLETE_MAP").is_empty());

    // Explicitly excluding beta (expected=false, Excluded resolution) while alpha stays pending:
    // unrelated pending work on alpha must NOT suppress CQL_UNMAPPED_FIELD on beta.
    for work in &mut state.pending_inventory {
        if work.id == bid {
            work.notified_revision = work.revision;
            work.resolution = Some(WorkResolution::Excluded {
                reason: "out of scope".into(),
                reviewed_at: "2026-01-02T01:00:00Z".into(),
            });
        }
    }
    let excluded_beta = check_query(
        "#repo=beta_repo #type=beta-syslog | unseen.field=* | count()",
        Some(&legacy_pack),
        Some(evidence_for(&legacy_pack, Some(&state))),
        false,
    );
    assert_eq!(excluded_beta.outcome, Outcome::NeedsFix);
    assert_eq!(warnings(&excluded_beta, "CQL_UNMAPPED_FIELD").len(), 1);
    assert!(warnings(&excluded_beta, "CQL_INCOMPLETE_MAP").is_empty());

    // 3. Complete listing on alpha with open parser review + unrelated pending work on beta +
    // field hint on alpha + pending scout: alpha MUST stay blocking!
    let run_path = temp.0.join("run-alpha.json").to_string_lossy().into_owned();
    let parser_raw = br#"{"id":"parser-alpha","name":"alpha-parser","script":"tmp := 1"}"#;
    let parser_snap = RawSnapshot::new(parser_raw, "2026-01-02T00:00:00Z").unwrap();
    let parser_sha = parser_snap.sha256.clone();
    state.parsers.push(ParserSnapshot {
        id: "parser-alpha".into(),
        name: "alpha-parser".into(),
        snapshot: parser_snap,
        declarations: ParserDeclarations {
            fields: vec!["declared_only".into()],
            fields_to_tag: vec![],
            array_fields: vec![],
            review_lines: vec![1],
        },
    });
    state
        .sources
        .iter_mut()
        .find(|s| s.id == aid)
        .unwrap()
        .binding = Some(ParserBinding::Parser {
        parser_id: "parser-alpha".into(),
        parser_sha256: parser_sha,
        reviewed_at: "2026-01-02T02:00:00Z".into(),
        evidence: "Open review with flagged line 1 still pending".into(),
        semantics: vec![],
    });
    state.discovery_runs.push(DiscoveryRun {
        state_path: run_path.clone(),
        pack_path: pack_path.to_string_lossy().into_owned(),
        receipt_path: temp.0.join("receipt.json").to_string_lossy().into_owned(),
        start: "2026-01-01T00:00:00Z".into(),
        end: "2026-01-02T00:00:00Z".into(),
        source_ids: vec![aid.clone()],
        value_fields: vec![],
        max_queries: 20,
        max_seconds: 600,
        answered: 4,
        elapsed_seconds: 1.0,
        status: "complete".into(),
        mode: DiscoveryMode::Full,
        quick_depth: QuickDepth::SourcesAndFields,
        measured_fields: Default::default(),
        measured_at: Default::default(),
        quiet_source_ids: vec![],
        events_source_ids: vec![],
        pruned_at: None,
        cleanup_pending: false,
    });
    state.packs.push(PackReference {
        path: pack_path.to_string_lossy().into_owned(),
        content_digest: legacy_pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-02T00:05:00Z".into(),
        discovery_run: Some(run_path),
        pruned_at: None,
        cleanup_pending: false,
    });
    state.pending_inventory.push(PendingInventoryWork {
        id: aid.clone(),
        source: alpha_scope(),
        fields: vec!["unseen.field".into()],
        source_types: vec![],
        new_source: false,
        existence_confirmed_at: None,
        revision: 1,
        notified_revision: 0,
        deferred: false,
        after_run: 1,
        capture_boundary: None,
        resolution: None,
    });
    state.scout_plan_pending = true;

    let complete_alpha = check_query(
        "#repo=alpha_repo #type=alpha-json | unseen.field=* | count()",
        Some(&legacy_pack),
        Some(evidence_for(&legacy_pack, Some(&state))),
        false,
    );
    assert_eq!(
        complete_alpha.outcome,
        Outcome::NeedsFix,
        "{:?}",
        complete_alpha.diagnostics
    );
    assert_eq!(warnings(&complete_alpha, "CQL_UNMAPPED_FIELD").len(), 1);
    assert!(warnings(&complete_alpha, "CQL_INCOMPLETE_MAP").is_empty());
}

#[test]
fn mixed_scopes_fieldless_and_unidentifiable_sources_preserve_safe_behavior() {
    let aid = alpha_id();
    let bid = beta_id();
    let gamma_scope = scope(Some("gamma_repo"), Some("gamma-raw"));
    let gid = discovery::source_id(&gamma_scope);
    let beta_key = bid.strip_prefix("env:repo:").unwrap();
    let beta_fs = format!("prov:api:20260102T000501Z:{beta_key}:fieldset:1");

    // alpha = complete, beta = partial, gamma = fieldless.
    let mixed_pack = make_pack(
        "2026-01-02T00:06:00Z",
        PackData {
            sources: vec![
                source_record(
                    &aid,
                    Some("alpha_repo"),
                    Some("alpha-json"),
                    &["prov:complete"],
                    Some(W1_SOURCE),
                    Some(&["src.ip"]),
                ),
                source_record(
                    &bid,
                    Some("beta_repo"),
                    Some("beta-syslog"),
                    &["prov:complete", beta_fs.as_str()],
                    Some(W1_SOURCE),
                    Some(&["host.name"]),
                ),
            ],
            fields: vec![
                observed_field(&aid, "src.ip", true, Some(W1_FIELD), &["prov:complete"]),
                observed_field(&bid, "host.name", true, Some(W1_FIELD), &["prov:complete"]),
            ],
            provenance: vec![
                prov(
                    "prov:complete",
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:00Z",
                    Some(W1_SOURCE),
                ),
                prov(
                    &beta_fs,
                    "ngsiem-api",
                    "partial",
                    "2026-01-02T00:05:01Z",
                    Some(W1_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );

    // Unscoped read across complete alpha + partial beta advises on beta without blocking on alpha.
    let unscoped = check_query("missing.field=* | count()", Some(&mixed_pack), None, false);
    assert_eq!(
        unscoped.outcome,
        Outcome::Ready,
        "{:?}",
        unscoped.diagnostics
    );
    assert!(warnings(&unscoped, "CQL_UNMAPPED_FIELD").is_empty());
    let advice = warnings(&unscoped, "CQL_INCOMPLETE_MAP");
    assert_eq!(advice.len(), 1);
    assert!(advice[0].contains(BETA_LABEL), "{}", advice[0]);
    assert!(!advice[0].contains(ALPHA_LABEL), "{}", advice[0]);

    // Join combining complete alpha missing + partial beta missing: blocks on alpha, advises on beta.
    let joined = check_query(
        "#repo=alpha_repo | alpha.typo=* | join({#repo=beta_repo | beta.maybe=*}, field=src.ip, max=10)",
        Some(&mixed_pack),
        None,
        false,
    );
    assert_eq!(
        joined.outcome,
        Outcome::NeedsFix,
        "{:?}",
        joined.diagnostics
    );
    let blocked = warnings(&joined, "CQL_UNMAPPED_FIELD");
    assert_eq!(blocked.len(), 1);
    assert!(blocked[0].contains("alpha.typo") && blocked[0].contains(ALPHA_LABEL));
    let advised = warnings(&joined, "CQL_INCOMPLETE_MAP");
    assert_eq!(advised.len(), 1);
    assert!(advised[0].contains("beta.maybe") && advised[0].contains(BETA_LABEL));

    // Adding a fieldless source preserves fieldless veto on unscoped reads.
    let mut with_fieldless = mixed_pack.data.clone();
    with_fieldless.sources.push(source_record(
        &gid,
        Some("gamma_repo"),
        Some("gamma-raw"),
        &["prov:complete"],
        Some(W1_SOURCE),
        None,
    ));
    let fieldless_pack = make_pack("2026-01-02T00:06:00Z", with_fieldless);
    let vetoed = check_query(
        "missing.field=* | count()",
        Some(&fieldless_pack),
        None,
        false,
    );
    assert_eq!(vetoed.outcome, Outcome::Ready, "{:?}", vetoed.diagnostics);
    assert!(warnings(&vetoed, "CQL_UNMAPPED_FIELD").is_empty());
    assert!(warnings(&vetoed, "CQL_INCOMPLETE_MAP").is_empty());
    assert!(
        vetoed.grounding.basis["*:*:missing.field"]
            .contains("CQL_UNMAPPED_FIELD skipped: selected source has no field records")
    );

    // Unidentifiable selectorless source with partial fieldset: advises by name, does not invent a selector.
    let selectorless_pack = make_pack(
        "2026-01-02T00:06:00Z",
        PackData {
            sources: vec![json!({
                "id": "env:source:unscoped",
                "kind": "source",
                "name": "unscoped-feed",
                "inventory_status": "observed-only",
                "evidence": { "observed": true },
                "provenance_ids": ["prov:unscoped:fieldset:1"]
            })],
            fields: vec![documented_field(
                "env:source:unscoped",
                "known.field",
                &["prov:unscoped:fieldset:1"],
            )],
            provenance: vec![prov(
                "prov:unscoped:fieldset:1",
                "ngsiem-api",
                "partial",
                "2026-01-02T00:05:01Z",
                Some(W1_FIELD),
            )],
            ..PackData::default()
        },
    );
    let unnamed = check_query("mystery=* | count()", Some(&selectorless_pack), None, false);
    assert_eq!(unnamed.outcome, Outcome::Ready);
    let advice = warnings(&unnamed, "CQL_INCOMPLETE_MAP");
    assert_eq!(advice.len(), 1);
    assert!(advice[0].contains("unscoped-feed"), "{}", advice[0]);
    assert!(!advice[0].contains("population_fields: ["), "{}", advice[0]);
}

#[test]
fn omitted_negative_offers_refresh_while_positive_clears_fresh_zero_updates_and_bad_refreshes_keep_it()
 {
    let aid = alpha_id();
    let src_key = aid.strip_prefix("env:repo:").unwrap();
    let v1 = format!("prov:api:20260102T000500Z:{src_key}:volume:0");
    let p1 = format!("prov:api:20260102T000502Z:{src_key}:population:2");
    let old_pack = make_pack(
        "2026-01-02T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[v1.as_str()],
                Some(W1_SOURCE),
                Some(&["src.ip", "old.neg"]),
            )],
            fields: vec![
                observed_field(&aid, "src.ip", true, Some(W1_FIELD), &[p1.as_str()]),
                observed_field(&aid, "old.neg", false, Some(W1_FIELD), &[p1.as_str()]),
            ],
            provenance: vec![
                prov(
                    &v1,
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:00Z",
                    Some(W1_SOURCE),
                ),
                prov(
                    &p1,
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:02Z",
                    Some(W1_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );

    // Before any newer run: old.neg was measured in the latest run, so no skipped-in-newer-run claim.
    let initial = check_query(
        "#repo=alpha_repo #type=alpha-json | old.neg=* | count()",
        Some(&old_pack),
        None,
        false,
    );
    assert_eq!(initial.outcome, Outcome::NeedsFix);
    let initial_msg = warnings(&initial, "CQL_UNMAPPED_FIELD")[0];
    assert!(initial_msg.contains(W1_FIELD), "{initial_msg}");
    assert!(
        !initial_msg.contains("skipped in the newer run"),
        "{initial_msg}"
    );

    // Capped rediscovery in W2 measures only src.ip and omits old.neg.
    let v2 = format!("prov:api:20260106T000500Z:{src_key}:volume:0");
    let fs2 = format!("prov:api:20260106T000501Z:{src_key}:fieldset:1");
    let p2 = format!("prov:api:20260106T000502Z:{src_key}:population:2");
    let capped_candidate = make_pack(
        "2026-01-06T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[v2.as_str(), fs2.as_str()],
                Some(W2_SOURCE),
                Some(&["src.ip"]),
            )],
            fields: vec![
                observed_field(&aid, "src.ip", true, Some(W2_FIELD), &[p2.as_str()]),
                documented_field(&aid, "old.neg", &[fs2.as_str()]),
            ],
            provenance: vec![
                prov(
                    &v2,
                    "ngsiem-api",
                    "complete",
                    "2026-01-06T00:05:00Z",
                    Some(W2_SOURCE),
                ),
                prov(
                    &fs2,
                    "ngsiem-api",
                    "partial",
                    "2026-01-06T00:05:01Z",
                    Some(W2_FIELD),
                ),
                prov(
                    &p2,
                    "ngsiem-api",
                    "complete",
                    "2026-01-06T00:05:02Z",
                    Some(W2_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );

    let merged = environment::merge(&old_pack, &capped_candidate).unwrap();
    let updated = environment::import_update(&old_pack, &capped_candidate, &Default::default())
        .unwrap()
        .pack;
    for (label, combined) in [("merge", &merged), ("import_update", &updated)] {
        let res = check_query(
            "#repo=alpha_repo #type=alpha-json | old.neg=* | count()",
            Some(combined),
            None,
            false,
        );
        assert_eq!(
            res.outcome,
            Outcome::NeedsFix,
            "{label}: {:?}",
            res.diagnostics
        );
        let msg = warnings(&res, "CQL_UNMAPPED_FIELD");
        assert_eq!(msg.len(), 1, "{label}: {:?}", res.diagnostics);
        assert!(msg[0].contains(W1_FIELD), "{label}: {}", msg[0]);
        assert!(
            msg[0].contains("skipped in the newer run"),
            "{label}: {}",
            msg[0]
        );
        assert!(msg[0].contains(W2_SOURCE), "{label}: {}", msg[0]);
        assert_selections(
            &parse_population_fields(msg[0]),
            &[(alpha_scope(), vec!["old.neg"])],
        );
        // Another unlisted field on this partial source still gets an incomplete-map advisory.
        let unlisted = check_query(
            "#repo=alpha_repo #type=alpha-json | other.unlisted=* | count()",
            Some(combined),
            None,
            false,
        );
        assert_eq!(unlisted.outcome, Outcome::Ready, "{label}");
        assert_eq!(
            warnings(&unlisted, "CQL_INCOMPLETE_MAP").len(),
            1,
            "{label}"
        );
    }

    // Newer aligned positive clears the negative.
    let v3 = format!("prov:api:20260108T000500Z:{src_key}:volume:0");
    let p3 = format!("prov:api:20260108T000502Z:{src_key}:population:2");
    let positive_refresh = make_pack(
        "2026-01-08T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[v3.as_str()],
                Some(W3_SOURCE),
                Some(&["old.neg"]),
            )],
            fields: vec![observed_field(
                &aid,
                "old.neg",
                true,
                Some(W3_FIELD),
                &[p3.as_str()],
            )],
            provenance: vec![
                prov(
                    &v3,
                    "ngsiem-api",
                    "complete",
                    "2026-01-08T00:05:00Z",
                    Some(W3_SOURCE),
                ),
                prov(
                    &p3,
                    "ngsiem-api",
                    "complete",
                    "2026-01-08T00:05:02Z",
                    Some(W3_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );
    let cleared = environment::merge(&merged, &positive_refresh).unwrap();
    let cleared_check = check_query(
        "#repo=alpha_repo #type=alpha-json | old.neg=* | count()",
        Some(&cleared),
        None,
        false,
    );
    assert_eq!(cleared_check.outcome, Outcome::Ready);
    assert!(warnings(&cleared_check, "CQL_UNMAPPED_FIELD").is_empty());

    // Fresh zero with valid denominator updates the window and stops saying skipped.
    let zero_refresh = make_pack(
        "2026-01-08T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[v3.as_str()],
                Some(W3_SOURCE),
                Some(&["old.neg"]),
            )],
            fields: vec![observed_field(
                &aid,
                "old.neg",
                false,
                Some(W3_FIELD),
                &[p3.as_str()],
            )],
            provenance: vec![
                prov(
                    &v3,
                    "ngsiem-api",
                    "complete",
                    "2026-01-08T00:05:00Z",
                    Some(W3_SOURCE),
                ),
                prov(
                    &p3,
                    "ngsiem-api",
                    "complete",
                    "2026-01-08T00:05:02Z",
                    Some(W3_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );
    let refreshed_zero = environment::merge(&merged, &zero_refresh).unwrap();
    let zero_check = check_query(
        "#repo=alpha_repo #type=alpha-json | old.neg=* | count()",
        Some(&refreshed_zero),
        None,
        false,
    );
    assert_eq!(zero_check.outcome, Outcome::NeedsFix);
    let zero_msg = warnings(&zero_check, "CQL_UNMAPPED_FIELD")[0];
    assert!(zero_msg.contains(W3_FIELD), "{zero_msg}");
    assert!(!zero_msg.contains("skipped in the newer run"), "{zero_msg}");

    // Empty (unobserved source), stale, and mismatched refreshes cannot erase the negative.
    let stale_refresh = make_pack(
        "2026-01-08T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[v3.as_str()],
                Some(W3_SOURCE),
                None,
            )],
            fields: vec![observed_field(
                &aid,
                "old.neg",
                true,
                Some(W3_FIELD),
                &[p3.as_str()],
            )],
            provenance: vec![
                prov(
                    &v3,
                    "ngsiem-api",
                    "stale",
                    "2026-01-08T00:05:00Z",
                    Some(W3_SOURCE),
                ),
                prov(
                    &p3,
                    "ngsiem-api",
                    "stale",
                    "2026-01-08T00:05:02Z",
                    Some(W3_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );
    let after_stale = environment::import_update(&merged, &stale_refresh, &Default::default())
        .unwrap()
        .pack;
    let stale_check = check_query(
        "#repo=alpha_repo #type=alpha-json | old.neg=* | count()",
        Some(&after_stale),
        None,
        false,
    );
    assert_eq!(stale_check.outcome, Outcome::NeedsFix);
    assert!(warnings(&stale_check, "CQL_UNMAPPED_FIELD")[0].contains(W1_FIELD));

    let mut wrong_env = positive_refresh.clone();
    wrong_env.environment.view = "other-view".into();
    wrong_env.content_digest = wrong_env.digest().unwrap();
    assert!(environment::merge(&merged, &wrong_env).is_err());
    assert!(environment::import_update(&merged, &wrong_env, &Default::default()).is_err());
}

#[test]
fn cli_generate_check_and_guard_share_evidence_across_incomplete_declared_captured_negative_and_real_defects()
 {
    let temp = Temp::new();
    let aid = alpha_id();
    let src_key = aid.strip_prefix("env:repo:").unwrap();
    let v1 = format!("prov:api:20260102T000500Z:{src_key}:volume:0");
    let p1 = format!("prov:api:20260102T000502Z:{src_key}:population:2");
    let v2 = format!("prov:api:20260106T000500Z:{src_key}:volume:0");
    let fs2 = format!("prov:api:20260106T000501Z:{src_key}:fieldset:1");
    let p2 = format!("prov:api:20260106T000502Z:{src_key}:population:2");
    let decl_pid = "prov:contract:20260102:abc123";

    let old_pack = make_pack(
        "2026-01-02T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[v1.as_str()],
                Some(W1_SOURCE),
                Some(&["src.ip", "old.neg"]),
            )],
            fields: vec![
                observed_field(&aid, "src.ip", true, Some(W1_FIELD), &[p1.as_str()]),
                observed_field(&aid, "old.neg", false, Some(W1_FIELD), &[p1.as_str()]),
            ],
            provenance: vec![
                prov(
                    &v1,
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:00Z",
                    Some(W1_SOURCE),
                ),
                prov(
                    &p1,
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:02Z",
                    Some(W1_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );
    let newer_partial = make_pack(
        "2026-01-06T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[v2.as_str(), fs2.as_str(), decl_pid],
                Some(W2_SOURCE),
                Some(&["src.ip"]),
            )],
            fields: vec![
                observed_field(&aid, "src.ip", true, Some(W2_FIELD), &[p2.as_str()]),
                declared_field(&aid, "decl.field", &[decl_pid]),
            ],
            provenance: vec![
                prov(
                    &v2,
                    "ngsiem-api",
                    "complete",
                    "2026-01-06T00:05:00Z",
                    Some(W2_SOURCE),
                ),
                prov(
                    &fs2,
                    "ngsiem-api",
                    "partial",
                    "2026-01-06T00:05:01Z",
                    Some(W2_FIELD),
                ),
                prov(
                    &p2,
                    "ngsiem-api",
                    "complete",
                    "2026-01-06T00:05:02Z",
                    Some(W2_FIELD),
                ),
                json!({
                    "id": decl_pid,
                    "source_type": "manual-curation",
                    "canonical_source": "Reviewed parser contract",
                    "retrieved_at": "2026-01-02T00:00:00Z",
                    "redaction_status": "none",
                    "coverage_status": "declared-only",
                }),
            ],
            ..PackData::default()
        },
    );
    let active_pack = environment::merge(&old_pack, &newer_partial).unwrap();
    let pack_path = temp.pack_path("active.json");
    let mut state = base_inventory(vec![alpha_scope()], &active_pack, &pack_path);
    let captured = QueryObservation::from_result(
        br#"#repo=alpha_repo #type=alpha-json | select([captured.field]) | head(5)"#,
        br#"{"result":[{"captured.field":"ok"}]}"#,
        env_id(),
        alpha_scope(),
        "2026-01-06T01:00:00Z".into(),
        "2026-01-06T02:00:00Z".into(),
        "2026-01-06T02:05:00Z".into(),
        QueryResultAssertion::ClientHookCapture,
        temp.0
            .join("capture-audit.json")
            .to_string_lossy()
            .into_owned(),
    )
    .unwrap();
    state.captured_observations.push(captured);
    state.validate().unwrap();
    write_inventory(&temp, &state, &active_pack, &pack_path);

    let run_generate = |plan: Value, strict: bool| -> Analysis {
        let req = json!({
            "schema_version": 1,
            "context": { "require_observed": strict },
            "input": { "mode": "plan", "plan": plan }
        });
        let out = run_cli(
            &temp,
            &[
                "generate",
                "--json",
                "--inventory-state",
                temp.state_path().to_str().unwrap(),
                "--request",
                "-",
            ],
            Some(req.to_string().as_bytes()),
        );
        serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|err| panic!("generate stdout invalid ({err}): {:?}", out))
    };
    let run_check = |query: &str, strict: bool| -> Analysis {
        let state_path = temp.state_path();
        let mut args = vec![
            "check",
            "--json",
            "--inventory-state",
            state_path.to_str().unwrap(),
        ];
        if strict {
            args.push("--require-observed");
        }
        args.push(query);
        let out = run_cli(&temp, &args, None);
        serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|err| panic!("check stdout invalid ({err}): {:?}", out))
    };

    // 1. Incomplete listing (unlisted field): generate, check, and guard all advise without blocking.
    let plan_incomplete = json!({
        "source": { "repo": "alpha_repo", "type": "alpha-json" },
        "filters": [{ "op": "exists", "field": "unlisted.maybe" }],
        "steps": [{ "op": "count", "as": "_count" }]
    });
    let gen_incomplete = run_generate(plan_incomplete.clone(), false);
    assert_eq!(
        gen_incomplete.outcome,
        Outcome::Ready,
        "{:?}",
        gen_incomplete.diagnostics
    );
    let generated_query = gen_incomplete.query.clone().expect("emits query");
    let chk_generated = run_check(&generated_query, false);
    let chk_authored = run_check(
        "#repo=alpha_repo #type=alpha-json | unlisted.maybe=* | count(as=_count)",
        false,
    );
    assert_eq!(chk_generated.outcome, Outcome::Ready);
    assert_eq!(chk_authored.outcome, Outcome::Ready);
    assert_eq!(
        warnings(&gen_incomplete, "CQL_INCOMPLETE_MAP"),
        warnings(&chk_generated, "CQL_INCOMPLETE_MAP")
    );
    assert_eq!(
        warnings(&chk_generated, "CQL_INCOMPLETE_MAP"),
        warnings(&chk_authored, "CQL_INCOMPLETE_MAP")
    );
    assert_eq!(
        gen_incomplete.grounding.basis,
        chk_generated.grounding.basis
    );
    let guard_incomplete = run_guard(&temp, "synthetic-view", &generated_query).expect("advisory");
    assert_eq!(
        guard_incomplete["hookSpecificOutput"].get("permissionDecision"),
        None
    );
    let ctx = guard_incomplete["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx.contains("CQL_INCOMPLETE_MAP"), "{ctx}");
    assert!(ctx.contains("population_fields:"), "{ctx}");

    // Strict mode on incomplete listing: both generate and check require observed evidence.
    let gen_strict = run_generate(plan_incomplete, true);
    let chk_strict = run_check(&generated_query, true);
    assert_eq!(gen_strict.outcome, Outcome::NeedsContext);
    assert_eq!(chk_strict.outcome, Outcome::NeedsContext);
    assert_eq!(gen_strict.grounding.missing, chk_strict.grounding.missing);

    // 2. Reviewed declaration: ordinary Ready (guard silent), strict NeedsContext.
    let plan_decl = json!({
        "source": { "repo": "alpha_repo", "type": "alpha-json" },
        "filters": [{ "op": "exists", "field": "decl.field" }],
        "steps": [{ "op": "count", "as": "_count" }]
    });
    let gen_decl = run_generate(plan_decl.clone(), false);
    assert_eq!(gen_decl.outcome, Outcome::Ready);
    let decl_query = gen_decl.query.clone().unwrap();
    assert_eq!(run_check(&decl_query, false).outcome, Outcome::Ready);
    assert_eq!(run_guard(&temp, "synthetic-view", &decl_query), None);
    assert_eq!(run_generate(plan_decl, true).outcome, Outcome::NeedsContext);
    assert_eq!(run_check(&decl_query, true).outcome, Outcome::NeedsContext);

    // 3. Captured positive observation: ordinary and strict Ready across generate and check, guard allows.
    let plan_cap = json!({
        "source": { "repo": "alpha_repo", "type": "alpha-json" },
        "filters": [{ "op": "exists", "field": "captured.field" }],
        "steps": [{ "op": "count", "as": "_count" }]
    });
    for strict in [false, true] {
        let g = run_generate(plan_cap.clone(), strict);
        assert_eq!(
            g.outcome,
            Outcome::Ready,
            "strict={strict}: {:?}",
            g.diagnostics
        );
        let q = g.query.clone().unwrap();
        let c = run_check(&q, strict);
        assert_eq!(
            c.outcome,
            Outcome::Ready,
            "strict={strict}: {:?}",
            c.diagnostics
        );
        let expected_severity = if strict {
            Severity::Warning
        } else {
            Severity::Info
        };
        assert!(
            g.diagnostics
                .iter()
                .any(|d| d.code == "CQL_CAPTURED_OBSERVATION" && d.severity == expected_severity),
            "strict={strict}: {:?}",
            g.diagnostics
        );
        assert!(
            c.diagnostics
                .iter()
                .any(|d| d.code == "CQL_CAPTURED_OBSERVATION" && d.severity == expected_severity),
            "strict={strict}: {:?}",
            c.diagnostics
        );
        assert!(warnings(&g, "CQL_UNMAPPED_FIELD").is_empty());
        assert!(warnings(&g, "CQL_INCOMPLETE_MAP").is_empty());
        assert!(warnings(&c, "CQL_UNMAPPED_FIELD").is_empty());
        assert!(warnings(&c, "CQL_INCOMPLETE_MAP").is_empty());
    }
    assert_eq!(
        run_guard(
            &temp,
            "synthetic-view",
            "#repo=alpha_repo #type=alpha-json | captured.field=* | count(as=_count)",
        ),
        None
    );

    // 4. Measured negative skipped in newer run: generate, check, and guard all block with refresh action.
    let plan_neg = json!({
        "source": { "repo": "alpha_repo", "type": "alpha-json" },
        "filters": [{ "op": "exists", "field": "old.neg" }],
        "steps": [{ "op": "count", "as": "_count" }]
    });
    let gen_neg = run_generate(plan_neg, false);
    let chk_neg = run_check(
        "#repo=alpha_repo #type=alpha-json | old.neg=* | count(as=_count)",
        false,
    );
    assert_eq!(gen_neg.outcome, Outcome::NeedsFix);
    assert!(gen_neg.query.is_none());
    assert_eq!(chk_neg.outcome, Outcome::NeedsFix);
    assert_eq!(
        warnings(&gen_neg, "CQL_UNMAPPED_FIELD"),
        warnings(&chk_neg, "CQL_UNMAPPED_FIELD")
    );
    let guard_neg = run_guard(
        &temp,
        "synthetic-view",
        "#repo=alpha_repo #type=alpha-json | old.neg=* | count(as=_count)",
    )
    .expect("denial");
    assert_eq!(
        guard_neg["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let deny_reason = guard_neg["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(deny_reason.contains("CQL_UNMAPPED_FIELD"), "{deny_reason}");
    assert!(deny_reason.contains(W1_FIELD), "{deny_reason}");
    assert!(
        deny_reason.contains("skipped in the newer run"),
        "{deny_reason}"
    );
    assert!(deny_reason.contains("population_fields:"), "{deny_reason}");

    // 5. Real defects stay blocking on an incomplete source (bucket series overflow & alias collision).
    for (query, code) in [
        (
            "#repo=alpha_repo #type=alpha-json | unlisted.maybe=* | bucket(span=1h, field=src.ip, function=count()) | _count > 4",
            "CQL_TIME_BUCKET_SERIES_LIMIT",
        ),
        (
            "#repo=alpha_repo #type=alpha-json | unlisted.maybe=* | groupBy([src.ip], function=[count(as=total), sum(src.ip, as=total)], limit=max)",
            "CQL_ALIAS_COLLISION",
        ),
    ] {
        let checked = run_check(query, false);
        assert_eq!(
            checked.outcome,
            Outcome::NeedsFix,
            "{code}: {:?}",
            checked.diagnostics
        );
        assert_eq!(warnings(&checked, code).len(), 1);
        let guard_ans = run_guard(&temp, "synthetic-view", query).expect("denial");
        assert_eq!(
            guard_ans["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
        assert!(
            guard_ans["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains(code)
        );
    }

    // Legacy-pending source through CLI generate + check + guard verifies check_evidence wires inventory.
    let legacy_pack = make_pack(
        "2026-01-02T00:00:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &["prov:legacy"],
                None,
                None,
            )],
            fields: vec![observed_field(&aid, "src.ip", true, None, &["prov:legacy"])],
            provenance: vec![prov(
                "prov:legacy",
                "console-export",
                "observed-only",
                "2026-01-01T00:00:00Z",
                None,
            )],
            ..PackData::default()
        },
    );
    let temp_legacy = Temp::new();
    let legacy_path = temp_legacy.pack_path("legacy.json");
    let legacy_state = base_inventory(vec![alpha_scope()], &legacy_pack, &legacy_path);
    write_inventory(&temp_legacy, &legacy_state, &legacy_pack, &legacy_path);

    let legacy_plan = json!({
        "schema_version": 1,
        "input": {
            "mode": "plan",
            "plan": {
                "source": { "repo": "alpha_repo", "type": "alpha-json" },
                "filters": [{ "op": "exists", "field": "unlisted.legacy" }],
                "steps": [{ "op": "count", "as": "_count" }]
            }
        }
    });
    let out = run_cli(
        &temp_legacy,
        &[
            "generate",
            "--json",
            "--inventory-state",
            temp_legacy.state_path().to_str().unwrap(),
            "--request",
            "-",
        ],
        Some(legacy_plan.to_string().as_bytes()),
    );
    let gen_legacy: Analysis = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        gen_legacy.outcome,
        Outcome::Ready,
        "{:?}",
        gen_legacy.diagnostics
    );
    let q = gen_legacy.query.clone().unwrap();
    let out_chk = run_cli(
        &temp_legacy,
        &[
            "check",
            "--json",
            "--inventory-state",
            temp_legacy.state_path().to_str().unwrap(),
            &q,
        ],
        None,
    );
    let chk_legacy: Analysis = serde_json::from_slice(&out_chk.stdout).unwrap();
    assert_eq!(
        chk_legacy.outcome,
        Outcome::Ready,
        "{:?}",
        chk_legacy.diagnostics
    );
    assert_eq!(
        warnings(&gen_legacy, "CQL_INCOMPLETE_MAP"),
        warnings(&chk_legacy, "CQL_INCOMPLETE_MAP")
    );
    let guard_legacy = run_guard(&temp_legacy, "synthetic-view", &q).expect("advisory");
    assert_eq!(
        guard_legacy["hookSpecificOutput"].get("permissionDecision"),
        None
    );
    assert!(
        guard_legacy["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("CQL_INCOMPLETE_MAP")
    );
}

#[test]
fn coverage_advice_edge_cases_non_fieldset_partial_env_mismatch_explicit_pack_and_tags() {
    let temp = Temp::new();
    let aid = alpha_id();
    let src_key = aid.strip_prefix("env:repo:").unwrap();

    // 1. Non-fieldset partial provenance (e.g. generic or population) must NOT suppress CQL_UNMAPPED_FIELD.
    let pop_partial_pid = format!("prov:api:20260102T000502Z:{src_key}:population:2");
    let non_fieldset_partial = make_pack(
        "2026-01-02T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &["prov:vol"],
                Some(W1_SOURCE),
                Some(&["src.ip"]),
            )],
            fields: vec![observed_field(
                &aid,
                "src.ip",
                true,
                Some(W1_FIELD),
                &[pop_partial_pid.as_str()],
            )],
            provenance: vec![
                prov(
                    "prov:vol",
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:00Z",
                    Some(W1_SOURCE),
                ),
                prov(
                    &pop_partial_pid,
                    "ngsiem-api",
                    "partial",
                    "2026-01-02T00:05:02Z",
                    Some(W1_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );
    let non_fs = check_query(
        "#repo=alpha_repo #type=alpha-json | typo.field=* | count()",
        Some(&non_fieldset_partial),
        None,
        false,
    );
    assert_eq!(non_fs.outcome, Outcome::NeedsFix);
    assert_eq!(warnings(&non_fs, "CQL_UNMAPPED_FIELD").len(), 1);
    assert!(warnings(&non_fs, "CQL_INCOMPLETE_MAP").is_empty());

    // 2. Inventory environment mismatch produces a grounding conflict.
    let mut wrong_inv = InventoryState::new("2026-01-01T00:00:00Z").unwrap();
    let mut other_env = env_id();
    other_env.view = "other-view".into();
    wrong_inv
        .confirm(
            other_env,
            TargetScope::SelectedSources,
            "Wrong target".into(),
            vec![alpha_scope()],
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    let conflict = check_query(
        "#repo=alpha_repo #type=alpha-json | src.ip=* | count()",
        Some(&non_fieldset_partial),
        Some(GroundingEvidence {
            environment: &non_fieldset_partial.environment,
            active_pack: Some(&non_fieldset_partial),
            query_observations: &[],
            captured_observations: &[],
            capabilities: None,
            inventory: Some(&wrong_inv),
        }),
        false,
    );
    assert_eq!(conflict.outcome, Outcome::NeedsContext);
    assert!(!conflict.grounding.conflicting.is_empty());

    // 3. Explicit --pack differing from inventory active_pack does NOT inherit inventory legacy-pending status.
    let active_pack = make_pack(
        "2026-01-02T00:00:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &["prov:legacy"],
                None,
                None,
            )],
            fields: vec![observed_field(&aid, "src.ip", true, None, &["prov:legacy"])],
            provenance: vec![prov(
                "prov:legacy",
                "console-export",
                "observed-only",
                "2026-01-01T00:00:00Z",
                None,
            )],
            ..PackData::default()
        },
    );
    let other_pack = make_pack(
        "2026-01-03T00:00:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &["prov:other"],
                None,
                None,
            )],
            fields: vec![observed_field(&aid, "src.ip", true, None, &["prov:other"])],
            provenance: vec![prov(
                "prov:other",
                "console-export",
                "observed-only",
                "2026-01-03T00:00:00Z",
                None,
            )],
            ..PackData::default()
        },
    );
    let active_path = temp.pack_path("active-legacy.json");
    let state = base_inventory(vec![alpha_scope()], &active_pack, &active_path);
    let explicit_override = check_query(
        "#repo=alpha_repo #type=alpha-json | unseen.field=* | count()",
        Some(&other_pack),
        Some(GroundingEvidence {
            environment: &other_pack.environment,
            active_pack: Some(&active_pack),
            query_observations: &[],
            captured_observations: &[],
            capabilities: None,
            inventory: Some(&state),
        }),
        false,
    );
    assert_eq!(explicit_override.outcome, Outcome::NeedsFix);
    assert_eq!(warnings(&explicit_override, "CQL_UNMAPPED_FIELD").len(), 1);
    assert!(warnings(&explicit_override, "CQL_INCOMPLETE_MAP").is_empty());

    // 4. Bounded fieldset sampling.method ("bounded-fieldset-head") partial signal survives renamed provenance IDs.
    let mut renamed_proof = prov(
        "prov:api:import-0123456789abcdef",
        "ngsiem-api",
        "partial",
        "2026-01-02T00:05:01Z",
        Some(W1_FIELD),
    );
    renamed_proof["sampling"] = json!({
        "method": "bounded-fieldset-head",
        "budget": "4000-retained/4001-sentinel"
    });
    let renamed_pack = make_pack(
        "2026-01-02T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &["prov:vol", "prov:api:import-0123456789abcdef"],
                Some(W1_SOURCE),
                Some(&["src.ip"]),
            )],
            fields: vec![observed_field(
                &aid,
                "src.ip",
                true,
                Some(W1_FIELD),
                &["prov:vol"],
            )],
            provenance: vec![
                prov(
                    "prov:vol",
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:00Z",
                    Some(W1_SOURCE),
                ),
                renamed_proof,
            ],
            ..PackData::default()
        },
    );
    let renamed_res = check_query(
        "#repo=alpha_repo #type=alpha-json | maybe.field=* | count()",
        Some(&renamed_pack),
        None,
        false,
    );
    assert_eq!(renamed_res.outcome, Outcome::Ready);
    assert_eq!(warnings(&renamed_res, "CQL_INCOMPLETE_MAP").len(), 1);

    // 5. Multi-field & tag refresh JSON is valid for discovery::validate_request.
    let v2 = format!("prov:api:20260106T000500Z:{src_key}:volume:0");
    let p1 = format!("prov:api:20260102T000502Z:{src_key}:population:2");
    let p2 = format!("prov:api:20260106T000502Z:{src_key}:population:2");
    let tag_neg_pack = make_pack(
        "2026-01-06T00:06:00Z",
        PackData {
            sources: vec![source_record(
                &aid,
                Some("alpha_repo"),
                Some("alpha-json"),
                &[v2.as_str()],
                Some(W2_SOURCE),
                Some(&["src.ip"]),
            )],
            fields: vec![
                observed_field(&aid, "src.ip", true, Some(W2_FIELD), &[p2.as_str()]),
                observed_field(&aid, "#old_tag", false, Some(W1_FIELD), &[p1.as_str()]),
                observed_field(&aid, "old.data", false, Some(W1_FIELD), &[p1.as_str()]),
            ],
            provenance: vec![
                prov(
                    &v2,
                    "ngsiem-api",
                    "complete",
                    "2026-01-06T00:05:00Z",
                    Some(W2_SOURCE),
                ),
                prov(
                    &p1,
                    "ngsiem-api",
                    "complete",
                    "2026-01-02T00:05:02Z",
                    Some(W1_FIELD),
                ),
                prov(
                    &p2,
                    "ngsiem-api",
                    "complete",
                    "2026-01-06T00:05:02Z",
                    Some(W2_FIELD),
                ),
            ],
            ..PackData::default()
        },
    );
    let multi_neg = check_query(
        "#repo=alpha_repo #type=alpha-json | #old_tag=* | old.data=* | count()",
        Some(&tag_neg_pack),
        None,
        false,
    );
    assert_eq!(multi_neg.outcome, Outcome::NeedsFix);
    let msg = warnings(&multi_neg, "CQL_UNMAPPED_FIELD")[0];
    assert!(msg.contains("they were skipped in the newer run"), "{msg}");
    assert!(
        msg.contains("Refresh them with population_fields:"),
        "{msg}"
    );
    let selections = parse_population_fields(msg);
    assert_selections(
        &selections,
        &[(alpha_scope(), vec!["#old_tag", "old.data"])],
    );
    let discover_req: discovery::DiscoverRequest = serde_json::from_value(json!({
        "schema_version": 1,
        "environment": env_id(),
        "start": "2026-01-07T00:00:00Z",
        "end": "2026-01-08T00:00:00Z",
        "sources": [alpha_scope()],
        "population_fields": selections,
        "max_queries": 20,
        "max_seconds": 300
    }))
    .unwrap();
    discovery::validate_request(&discover_req).unwrap();
}
