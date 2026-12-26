#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Cloud, EnvironmentId, Scope},
    discovery::{
        self, DiscoveryDepth, PARTIAL_LISTING_BUDGET, PARTIAL_LISTING_METHOD,
        TARGETED_LISTING_OMITTED_BUDGET, TARGETED_LISTING_OMITTED_METHOD,
    },
    environment::{self, Pack, PackData},
    inventory::{
        CatalogPage, DiscoveryMode, FIELD_COVERAGE_OVERLAP_NOTE, FieldCoverageCounts,
        FieldListingStatus, FieldStatus, InventoryState, InventoryStatus, NativeCoverage,
        NativeRun, ParserBinding, ParserPage, ParserSnapshot, Progress, QuickDepth, RawSnapshot,
        TargetScope, assess, assess_at, brief, parse_parser, render_overall_field_coverage,
        render_source_field_coverage, summary,
    },
    sha256_hex,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

const START: &str = "2026-01-01T00:00:00Z";
const NOW: &str = "2026-01-02T00:00:00Z";
const DAY3: &str = "2026-01-03T00:00:00Z";

fn env_id() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "synthetic-view".into(),
    }
}

fn scope(repo: &str, type_: &str) -> Scope {
    Scope {
        repo: Some(repo.into()),
        type_: Some(type_.into()),
        event: None,
    }
}

fn default_source() -> Scope {
    scope("synthetic_repo", "synthetic_type")
}

fn window(start: &str, end: &str) -> String {
    format!("{start}/{end}")
}

fn prov(
    id: &str,
    source_type: &str,
    coverage_status: &str,
    retrieved_at: &str,
    win: Option<&str>,
) -> Value {
    let mut record = json!({
        "id": id,
        "source_type": source_type,
        "canonical_source": "Synthetic offline coverage fixture",
        "retrieved_at": retrieved_at,
        "redaction_status": "none",
        "coverage_status": coverage_status,
    });
    if let Some(window) = win {
        record["observation_window"] = json!(window);
    }
    record
}

#[allow(clippy::too_many_arguments)]
fn observed_field(
    source_id: &str,
    id: &str,
    path: &str,
    is_tag: Option<bool>,
    observed: bool,
    rate: Option<f64>,
    win: Option<&str>,
    prov_id: &str,
    declared: Option<bool>,
) -> Value {
    let mut record = json!({
        "id": id,
        "source_id": source_id,
        "path": path,
        "data_type": "string",
        "evidence_kind": "observed",
        "coverage": {
            "declared": declared,
            "observed": observed,
            "rate": rate,
        },
        "provenance_ids": [prov_id],
    });
    if let Some(tag) = is_tag {
        record["is_tag"] = json!(tag);
    }
    if let Some(window) = win {
        record["observation_window"] = json!(window);
    }
    record
}

fn documented_field(
    source_id: &str,
    id: &str,
    path: &str,
    is_tag: Option<bool>,
    win: Option<&str>,
    prov_id: &str,
    declared: Option<bool>,
) -> Value {
    let mut record = json!({
        "id": id,
        "source_id": source_id,
        "path": path,
        "data_type": "unknown",
        "evidence_kind": "documented",
        "coverage": {
            "declared": declared,
            "observed": null,
            "rate": null,
        },
        "provenance_ids": [prov_id],
    });
    if let Some(tag) = is_tag {
        record["is_tag"] = json!(tag);
    }
    if let Some(window) = win {
        record["observation_window"] = json!(window);
    }
    record
}

fn make_pack(
    created_at: &str,
    sources: Vec<Value>,
    fields: Vec<Value>,
    provenance: Vec<Value>,
) -> Pack {
    Pack::new(
        env_id(),
        created_at.into(),
        PackData {
            sources,
            fields,
            provenance,
            ..PackData::default()
        },
    )
    .unwrap()
}

fn prepared_state(sources: Vec<Scope>, target_scope: TargetScope) -> InventoryState {
    let mut state = InventoryState::new(NOW).unwrap();
    state
        .confirm(
            env_id(),
            target_scope,
            "Synthetic field coverage test".into(),
            sources,
            NOW,
        )
        .unwrap();
    state
}

fn attach_active_pack(state: &mut InventoryState, pack: &Pack, path: &str) {
    let reference = cqlmatic::inventory::PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: path.into(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: pack.created_at.clone(),
        discovery_run: None,
    };
    state.active_pack = Some(reference.clone());
    state.packs.push(reference);
}

fn make_parser(id: &str, script: &str, fields_to_tag: &[&str]) -> ParserSnapshot {
    let raw = serde_json::to_vec(&json!({
        "resources": [{
            "id": id,
            "name": id,
            "script": script,
            "fields_to_tag": fields_to_tag,
        }]
    }))
    .unwrap();
    parse_parser(id, RawSnapshot::new(&raw, NOW).unwrap()).unwrap()
}

fn make_catalog_page(ids: &[&str]) -> ParserPage {
    let raw = serde_json::to_vec(&json!({
        "resources": ids,
        "meta": {"pagination": {"offset": 0, "limit": 100, "total": ids.len()}}
    }))
    .unwrap();
    let page = ParserPage {
        offset: 0,
        limit: 100,
        snapshot: RawSnapshot::new(&raw, NOW).unwrap(),
    };
    let parsed: CatalogPage = cqlmatic::inventory::parse_catalog_page(&page).unwrap();
    assert_eq!(parsed.ids.len(), ids.len());
    page
}

fn assert_drilldown_matches_counts(fields: &[FieldStatus], counts: &FieldCoverageCounts) {
    assert_eq!(counts.total, fields.len());
    assert_eq!(
        counts.measured,
        fields.iter().filter(|f| f.measured).count()
    );
    assert_eq!(
        counts.observed,
        fields.iter().filter(|f| f.observed).count()
    );
    assert_eq!(
        counts.measured_zero,
        fields.iter().filter(|f| f.measured_zero).count()
    );
    assert_eq!(
        counts.listed_only,
        fields.iter().filter(|f| f.listed_only).count()
    );
    assert_eq!(
        counts.unmeasured,
        fields.iter().filter(|f| !f.measured).count()
    );
    assert_eq!(
        counts.declared,
        fields.iter().filter(|f| f.declared).count()
    );
    assert_eq!(
        counts.declared_only,
        fields
            .iter()
            .filter(|f| f.declared && !f.measured && !f.listed_only)
            .count()
    );
    assert_eq!(
        counts.declared_and_measured,
        fields.iter().filter(|f| f.declared && f.measured).count()
    );
    assert_eq!(
        counts.declared_and_observed,
        fields.iter().filter(|f| f.declared && f.observed).count()
    );
    assert_eq!(
        counts.declared_and_listed_only,
        fields
            .iter()
            .filter(|f| f.declared && f.listed_only)
            .count()
    );
    assert_eq!(
        counts.unobserved_declared,
        fields.iter().filter(|f| f.declared && !f.observed).count()
    );
    assert_eq!(
        counts.unmeasured_other,
        fields
            .iter()
            .filter(|f| !f.measured && !f.listed_only && !f.declared)
            .count()
    );
    // Exact disjoint partition and overlap identities.
    assert_eq!(
        counts.total,
        counts.measured + counts.listed_only + counts.declared_only + counts.unmeasured_other
    );
    assert_eq!(counts.unmeasured, counts.total - counts.measured);
    assert_eq!(
        counts.declared,
        counts.declared_only + counts.declared_and_measured + counts.declared_and_listed_only
    );
    assert!(counts.observed + counts.measured_zero <= counts.measured);
    assert!(counts.declared_and_observed <= counts.declared_and_measured);
    assert!(counts.declared_and_observed <= counts.observed);
    assert!(counts.declared_and_listed_only <= counts.listed_only);
    // A measured field is never listed-only or both observed and measured_zero.
    for field in fields {
        if field.measured {
            assert!(
                !field.listed_only,
                "measured field cannot be listed_only: {field:?}"
            );
        }
        assert!(
            !(field.observed && field.measured_zero),
            "field cannot be both observed and measured_zero: {field:?}"
        );
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-field-coverage-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn state_path(&self) -> PathBuf {
        self.0.join("workflow").join("inventory.json")
    }

    fn cmd(&self) -> Command {
        cli_support::command_in(&self.0)
    }

    fn write_state(&self, state: &InventoryState) {
        let path = self.state_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, serde_json::to_vec_pretty(state).unwrap()).unwrap();
    }

    fn write_pack(&self, name: &str, pack: &Pack) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, serde_json::to_vec_pretty(pack).unwrap()).unwrap();
        path
    }

    fn run_status(&self, args: &[&str]) -> Output {
        self.cmd()
            .arg("status")
            .args(args)
            .arg("--state")
            .arg(self.state_path())
            .output()
            .unwrap()
    }

    fn run_inventory(&self, action: Value, extra: &[&str]) -> Output {
        let req_path = self.0.join("request.json");
        fs::write(
            &req_path,
            serde_json::to_vec_pretty(&json!({"schema_version": 1, "action": action})).unwrap(),
        )
        .unwrap();
        self.cmd()
            .args(["env", "inventory", "--json"])
            .args(extra)
            .arg("--state")
            .arg(self.state_path())
            .arg("--request")
            .arg(&req_path)
            .output()
            .unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn json_stdout(output: Output) -> Value {
    assert!(
        output.status.success(),
        "status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn text_stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn attach_synthetic_native_run(
    state: &mut InventoryState,
    dir: &Path,
    source_id: &str,
    depth: DiscoveryDepth,
    listing: Option<bool>,
    measured_fields: BTreeSet<String>,
) {
    let proof_path = dir.join("native-proof.json");
    let proof_bytes = b"{\"synthetic\":\"native-proof\"}";
    fs::write(&proof_path, proof_bytes).unwrap();
    let proof_sha256 = sha256_hex(proof_bytes);
    let mut sources = BTreeMap::new();
    sources.insert(
        source_id.to_owned(),
        NativeCoverage {
            end: NOW.into(),
            start: Some(START.into()),
            retrieved_at: Some(NOW.into()),
            depth,
            listing,
            fields: measured_fields,
            value_fields: BTreeSet::new(),
            measured_at: BTreeSet::new(),
        },
    );
    let run_id =
        sha256_hex(format!("synthetic-native-run:{source_id}:{depth:?}:{listing:?}").as_bytes());
    let path_str = proof_path.to_string_lossy().into_owned();
    let binding_sha256 = sha256_hex(
        &serde_json::to_vec(&(&path_str, &proof_sha256, &run_id, 0_usize, &sources)).unwrap(),
    );
    state.native_runs.push(NativeRun {
        path: path_str,
        proof_sha256,
        run_id,
        after_relay: 0,
        sources,
        volumes: Default::default(),
        binding_sha256,
    });
}

#[test]
fn thousand_documented_hundred_measured_sixty_observed_exact_counts_and_drilldown_agree() {
    let dir = TempDir::new("1000-fields");
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);

    let mut fields = Vec::with_capacity(1000);
    let mut measured_names = Vec::with_capacity(100);
    let mut expected_unmeasured = Vec::with_capacity(900);

    for i in 0..60 {
        let name = format!("f_{i:04}");
        measured_names.push(name.clone());
        fields.push(observed_field(
            &sid,
            &format!("env:field:obs:{i:04}"),
            &name,
            Some(false),
            true,
            Some(0.5),
            Some(&win),
            "prov:pop",
            None,
        ));
    }
    for i in 60..100 {
        let name = format!("f_{i:04}");
        measured_names.push(name.clone());
        fields.push(observed_field(
            &sid,
            &format!("env:field:zero:{i:04}"),
            &name,
            Some(false),
            false,
            Some(0.0),
            Some(&win),
            "prov:pop",
            None,
        ));
    }
    for i in 100..1000 {
        let name = format!("f_{i:04}");
        expected_unmeasured.push(name.clone());
        fields.push(documented_field(
            &sid,
            &format!("env:field:doc:{i:04}"),
            &name,
            Some(false),
            Some(&win),
            "prov:fieldset",
            None,
        ));
    }
    expected_unmeasured.sort();

    let pack = make_pack(
        NOW,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win,
                "measured_fields": measured_names,
            },
            "provenance_ids": ["prov:vol"],
        })],
        fields,
        vec![
            prov(
                "prov:vol",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win),
            ),
            prov(
                "prov:pop",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win),
            ),
            prov(
                "prov:fieldset",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win),
            ),
        ],
    );

    let pack_path = dir.write_pack("pack.json", &pack);
    let mut state = prepared_state(vec![src], TargetScope::SelectedSources);
    attach_active_pack(&mut state, &pack, pack_path.to_str().unwrap());
    dir.write_state(&state);

    let status = assess_at(&state, std::slice::from_ref(&pack), NOW).unwrap();
    let source = &status.sources[0];
    let counts = &source.field_coverage.counts;
    assert_eq!(counts.total, 1000);
    assert_eq!(counts.listed_only, 900);
    assert_eq!(counts.measured, 100);
    assert_eq!(counts.observed, 60);
    assert_eq!(counts.measured_zero, 40);
    assert_eq!(counts.unmeasured, 900);
    assert_eq!(counts.declared, 0);
    assert_eq!(counts.declared_only, 0);
    assert_eq!(counts.declared_and_measured, 0);
    assert_eq!(counts.declared_and_observed, 0);
    assert_eq!(counts.declared_and_listed_only, 0);
    assert_eq!(counts.unobserved_declared, 0);
    assert_eq!(counts.unmeasured_other, 0);
    assert_eq!(source.field_coverage.listing, FieldListingStatus::Complete);
    assert_eq!(status.field_coverage.counts, *counts);
    assert_eq!(status.field_coverage.complete_listing_sources, 1);
    assert_eq!(status.field_coverage.partial_listing_sources, 0);
    assert_eq!(status.field_coverage.unknown_listing_sources, 0);
    assert_eq!(status.field_coverage.sources_with_unmeasured_fields, 1);
    assert_eq!(
        status.field_coverage.overlap_note,
        FIELD_COVERAGE_OVERLAP_NOTE
    );
    assert_drilldown_matches_counts(&source.fields, counts);

    // Residual unmeasured list and bounded follow-up requests cover only the 900 remaining names.
    assert_eq!(source.residual_unmeasured_fields(), expected_unmeasured);
    assert_eq!(source.residual_listed_only_fields(), expected_unmeasured);

    let next_req = state
        .next_residual_discovery_request(&status, START.into(), NOW.into(), &[], 400, 200, 900)
        .unwrap()
        .expect("900 unmeasured fields need a follow-up request");
    discovery::validate_request(&next_req).unwrap();
    assert_eq!(next_req.population_fields.len(), 1);
    assert_eq!(next_req.population_fields[0].fields.len(), 400);
    assert_eq!(
        next_req.population_fields[0].fields,
        expected_unmeasured[..400]
    );

    let all_reqs = state
        .residual_discovery_requests(&status, START.into(), NOW.into(), &[], 400, 200, 900)
        .unwrap();
    assert_eq!(all_reqs.len(), 3);
    let sizes: Vec<usize> = all_reqs
        .iter()
        .map(|r| r.population_fields[0].fields.len())
        .collect();
    assert_eq!(sizes, vec![400, 400, 100]);
    let combined: Vec<String> = all_reqs
        .iter()
        .flat_map(|r| r.population_fields[0].fields.clone())
        .collect();
    assert_eq!(combined, expected_unmeasured);
    for req in &all_reqs {
        discovery::validate_request(req).unwrap();
    }

    let before = fs::read(dir.state_path()).unwrap();
    let planned = json_stdout(dir.run_inventory(
        json!({
            "kind":"prepare-native-residual", "source_id":source.source_id,
            "start": START, "end":NOW, "max_fields":400,"max_queries":200,"max_seconds":900
        }),
        &[],
    ));
    let request = &planned["action"]["request"];
    assert_eq!(
        request["population_fields"],
        json!(next_req.population_fields)
    );
    assert_eq!(request["partial_listing"], true);
    assert_eq!(planned["action"]["executes_searches"], false);
    assert_eq!(fs::read(dir.state_path()).unwrap(), before);

    // Verify full JSON, summary JSON, plain text, reconcile, and bounded brief all agree.
    let cli_full = json_stdout(dir.run_status(&["--json"]));
    let cli_summary = json_stdout(dir.run_status(&["--json", "--summary"]));
    let cli_text = text_stdout(dir.run_status(&[]));
    let cli_brief_out = dir.run_status(&["--json", "--brief"]);
    assert!(
        cli_brief_out.stdout.len() < 4096,
        "brief exceeded 4096 bytes: {}",
        cli_brief_out.stdout.len()
    );
    let cli_brief = json_stdout(cli_brief_out);

    assert_eq!(cli_full["field_coverage"], cli_summary["field_coverage"]);
    assert_eq!(
        cli_full["sources"][0]["field_coverage"]["counts"],
        cli_summary["sources"][0]["fields"]
    );
    assert_eq!(
        cli_full["sources"][0]["field_coverage"]["listing"],
        cli_summary["sources"][0]["field_listing"]
    );
    let full_next = cli_full["completion_detail"]["next_action"]
        .as_str()
        .unwrap();
    assert!(
        full_next.contains("900 unmeasured fields (900 listed-only)"),
        "{full_next}"
    );
    assert_eq!(cli_summary["completion_detail"]["next_action"], full_next);
    assert_eq!(cli_brief["completion_detail"]["next_action"], full_next);
    assert!(
        cli_text.contains(
            "Fields overall: total 1000; listed-only 900; measured 100 (observed 60, measured zero 40); declared 0; unmeasured 900"
        ),
        "{cli_text}"
    );
    assert!(
        cli_text.contains(
            "fields total 1000, listed-only 900, measured 100 (observed 60, measured zero 40), declared 0, unmeasured 900; listing complete"
        ),
        "{cli_text}"
    );
    assert!(cli_text.contains(full_next), "{cli_text}");

    // Reconcile carries the exact same residual next_action.
    let reconciled =
        json_stdout(dir.run_inventory(json!({"kind": "reconcile", "reviewed_at": NOW}), &[]));
    assert_eq!(reconciled["action"]["next_action"], full_next);
    assert_eq!(
        reconciled["status"]["field_coverage"],
        cli_full["field_coverage"]
    );
}

#[test]
fn declared_only_declared_and_observed_declared_and_listed_and_measured_zero_overlaps() {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);

    let parser = make_parser(
        "p_overlap",
        "decl_only := \"a\"\ndecl_obs := \"b\"\ndecl_zero := \"c\"\ndecl_listed := \"d\"",
        &[],
    );
    let pack = make_pack(
        NOW,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "reconciled",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "declared": true,
                "observed": true,
                "observation_window": win,
                "measured_fields": ["decl_obs", "decl_zero", "plain_obs"],
            },
            "provenance_ids": ["prov:obs"],
        })],
        vec![
            observed_field(
                &sid,
                "env:field:1",
                "decl_obs",
                Some(false),
                true,
                Some(0.9),
                Some(&win),
                "prov:obs",
                Some(true),
            ),
            observed_field(
                &sid,
                "env:field:2",
                "decl_zero",
                Some(false),
                false,
                Some(0.0),
                Some(&win),
                "prov:obs",
                Some(true),
            ),
            documented_field(
                &sid,
                "env:field:3",
                "decl_listed",
                Some(false),
                Some(&win),
                "prov:obs",
                Some(true),
            ),
            observed_field(
                &sid,
                "env:field:4",
                "plain_obs",
                Some(false),
                true,
                Some(0.4),
                Some(&win),
                "prov:obs",
                Some(false),
            ),
            documented_field(
                &sid,
                "env:field:5",
                "plain_listed",
                Some(false),
                Some(&win),
                "prov:obs",
                Some(false),
            ),
        ],
        vec![prov(
            "prov:obs",
            "mcp-observation",
            "observed-only",
            NOW,
            Some(&win),
        )],
    );

    let mut state = prepared_state(vec![src], TargetScope::SelectedSources);
    state
        .import_parser_inventory(
            vec![make_catalog_page(&["p_overlap"])],
            vec![parser.clone()],
        )
        .unwrap();
    state.sources[0].binding = Some(ParserBinding::Parser {
        parser_id: parser.id,
        parser_sha256: parser.snapshot.sha256,
        reviewed_at: NOW.into(),
        evidence: "Synthetic reviewed parser binding".into(),
        semantics: vec![],
    });
    attach_active_pack(&mut state, &pack, "pack.json");

    let status = assess(&state, &[pack]).unwrap();
    let source = &status.sources[0];
    let counts = &source.field_coverage.counts;
    assert_eq!(counts.total, 6);
    assert_eq!(counts.measured, 3);
    assert_eq!(counts.observed, 2);
    assert_eq!(counts.measured_zero, 1);
    assert_eq!(counts.listed_only, 2);
    assert_eq!(counts.unmeasured, 3);
    assert_eq!(counts.declared, 4);
    assert_eq!(counts.declared_only, 1);
    assert_eq!(counts.declared_and_measured, 2);
    assert_eq!(counts.declared_and_observed, 1);
    assert_eq!(counts.declared_and_listed_only, 1);
    assert_eq!(counts.unobserved_declared, 3);
    assert_eq!(counts.unmeasured_other, 0);
    assert_drilldown_matches_counts(&source.fields, counts);

    assert_eq!(
        source.residual_unmeasured_fields(),
        vec!["decl_listed", "decl_only", "plain_listed"]
    );
    assert_eq!(
        source.residual_listed_only_fields(),
        vec!["decl_listed", "plain_listed"]
    );

    let compact = summary(&status);
    assert_eq!(
        compact["sources"][0]["fields"],
        serde_json::to_value(counts).unwrap()
    );
    assert_eq!(
        compact["field_coverage"]["overlap_note"],
        FIELD_COVERAGE_OVERLAP_NOTE
    );
    let rendered_overall = render_overall_field_coverage(&status.field_coverage).join("\n");
    assert!(
        rendered_overall.contains(
            "declared 4 (declared-only 1, declared+observed 1, declared+measured-zero 1, declared+listed-only 1)"
        ),
        "{rendered_overall}"
    );
    assert!(
        rendered_overall.contains(FIELD_COVERAGE_OVERLAP_NOTE),
        "{rendered_overall}"
    );
    let rendered_source = render_source_field_coverage(&source.field_coverage);
    assert!(
        rendered_source.contains(
            "declared 4 (declared-only 1, declared+observed 1, declared+measured-zero 1, declared+listed-only 1)"
        ),
        "{rendered_source}"
    );
}

#[test]
fn legacy_undated_and_nonqualifying_zero_counts_stay_unmeasured_not_measured_zero() {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);

    let pack = make_pack(
        NOW,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {"observed": true, "observation_window": win},
            "provenance_ids": ["prov:qual"],
        })],
        vec![
            // Legacy undated console-export positive (no window, non-API/MCP provenance).
            observed_field(
                &sid,
                "env:field:1",
                "legacy_console",
                Some(false),
                true,
                None,
                None,
                "prov:console",
                None,
            ),
            // Legacy undated negative (no window, no rate).
            observed_field(
                &sid,
                "env:field:2",
                "legacy_neg_no_rate",
                Some(false),
                false,
                None,
                None,
                "prov:qual",
                None,
            ),
            // Stale provenance zero cannot qualify as measured or measured_zero.
            observed_field(
                &sid,
                "env:field:3",
                "stale_zero",
                Some(false),
                false,
                Some(0.0),
                Some(&win),
                "prov:stale",
                None,
            ),
            // Contradictory observed=false with non-zero rate is not a valid measured_zero.
            observed_field(
                &sid,
                "env:field:4",
                "bad_zero_rate",
                Some(false),
                false,
                Some(0.25),
                Some(&win),
                "prov:qual",
                None,
            ),
            // Valid tag-batch measured zero (valid FieldMeasurement, observed=false, rate=None).
            observed_field(
                &sid,
                "env:field:5",
                "tag_zero",
                Some(true),
                false,
                None,
                Some(&win),
                "prov:qual",
                None,
            ),
            // Legacy undated documented field from official docs.
            documented_field(
                &sid,
                "env:field:6",
                "legacy_doc",
                None,
                None,
                "prov:docs",
                None,
            ),
        ],
        vec![
            prov(
                "prov:qual",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win),
            ),
            prov(
                "prov:console",
                "console-export",
                "observed-only",
                "2026-01-01",
                None,
            ),
            prov("prov:stale", "mcp-observation", "stale", NOW, Some(&win)),
            prov(
                "prov:docs",
                "official-docs",
                "declared-only",
                "2026-01-01",
                None,
            ),
        ],
    );

    let mut state = prepared_state(vec![src], TargetScope::SelectedSources);
    attach_active_pack(&mut state, &pack, "legacy.json");
    let status = assess(&state, &[pack]).unwrap();
    let source = &status.sources[0];
    let counts = &source.field_coverage.counts;

    let by_name = |name: &str| source.fields.iter().find(|f| f.field == name).unwrap();
    assert!(!by_name("legacy_console").measured);
    assert!(!by_name("legacy_console").observed);
    assert!(!by_name("legacy_console").listed_only);

    assert!(!by_name("legacy_neg_no_rate").measured);
    assert!(!by_name("legacy_neg_no_rate").measured_zero);

    assert!(!by_name("stale_zero").measured);
    assert!(!by_name("stale_zero").measured_zero);

    assert!(by_name("bad_zero_rate").measured);
    assert!(!by_name("bad_zero_rate").observed);
    assert!(!by_name("bad_zero_rate").measured_zero);

    assert!(by_name("#tag_zero").measured);
    assert!(!by_name("#tag_zero").observed);
    assert!(by_name("#tag_zero").measured_zero);

    assert!(!by_name("legacy_doc").measured);
    assert!(by_name("legacy_doc").listed_only);

    assert_eq!(counts.total, 6);
    assert_eq!(counts.measured, 2);
    assert_eq!(counts.observed, 0);
    assert_eq!(counts.measured_zero, 1);
    assert_eq!(counts.listed_only, 1);
    assert_eq!(counts.unmeasured, 4);
    assert_eq!(counts.unmeasured_other, 3);
    assert_drilldown_matches_counts(&source.fields, counts);

    let text = render_overall_field_coverage(&status.field_coverage).join("\n");
    assert!(text.contains("unmeasured 4 (legacy-other 3)"), "{text}");
}

#[test]
fn duplicate_tag_records_in_one_pack_count_once_independently_of_order() {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win2 = window(START, NOW);
    let win3 = window(NOW, DAY3);

    // (a) Documented + Observed duplicate tag spellings fold into one observed field in both orders.
    let doc_tag = documented_field(
        &sid,
        "env:field:a",
        "#event.dataset",
        Some(true),
        Some(&win2),
        "prov:d2",
        Some(true),
    );
    let obs_tag = observed_field(
        &sid,
        "env:field:b",
        "event.dataset",
        Some(true),
        true,
        Some(0.8),
        Some(&win2),
        "prov:d2",
        None,
    );
    let plain_same_stem = observed_field(
        &sid,
        "env:field:plain",
        "event.dataset",
        Some(false),
        true,
        Some(0.2),
        Some(&win2),
        "prov:d2",
        None,
    );

    for pair in [
        vec![doc_tag.clone(), obs_tag.clone(), plain_same_stem.clone()],
        vec![obs_tag.clone(), doc_tag.clone(), plain_same_stem.clone()],
    ] {
        let pack = make_pack(
            NOW,
            vec![json!({
                "id": sid, "kind": "repo", "name": "synthetic_type", "inventory_status": "observed-only",
                "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
                "evidence": {"observed": true, "observation_window": win2},
                "provenance_ids": ["prov:d2"],
            })],
            pair,
            vec![prov(
                "prov:d2",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win2),
            )],
        );
        let mut state = prepared_state(vec![src.clone()], TargetScope::SelectedSources);
        attach_active_pack(&mut state, &pack, "dup.json");
        let status = assess(&state, &[pack]).unwrap();
        let source = &status.sources[0];
        // Canonical tag `#event.dataset` + plain `event.dataset` = 2 distinct fields, not 3.
        assert_eq!(source.field_coverage.counts.total, 2);
        assert_eq!(source.field_coverage.counts.measured, 2);
        assert_eq!(source.field_coverage.counts.observed, 2);
        assert_eq!(source.field_coverage.counts.listed_only, 0);
        assert_eq!(source.field_coverage.counts.declared, 1);
        assert_eq!(source.field_coverage.counts.declared_and_observed, 1);
        assert_drilldown_matches_counts(&source.fields, &source.field_coverage.counts);
    }

    // (b) Older observed + newer zero duplicate tag spellings resolve to newer zero in both orders.
    let older_obs = observed_field(
        &sid,
        "env:field:old",
        "#event.dataset",
        Some(true),
        true,
        Some(0.5),
        Some(&win2),
        "prov:d2",
        None,
    );
    let newer_zero = observed_field(
        &sid,
        "env:field:new",
        "event.dataset",
        Some(true),
        false,
        Some(0.0),
        Some(&win3),
        "prov:d3",
        None,
    );
    for pair in [
        vec![older_obs.clone(), newer_zero.clone()],
        vec![newer_zero.clone(), older_obs.clone()],
    ] {
        let pack = make_pack(
            DAY3,
            vec![json!({
                "id": sid, "kind": "repo", "name": "synthetic_type", "inventory_status": "observed-only",
                "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
                "evidence": {"observed": true, "observation_window": win3},
                "provenance_ids": ["prov:d3"],
            })],
            pair,
            vec![
                prov(
                    "prov:d2",
                    "mcp-observation",
                    "observed-only",
                    NOW,
                    Some(&win2),
                ),
                prov(
                    "prov:d3",
                    "mcp-observation",
                    "observed-only",
                    DAY3,
                    Some(&win3),
                ),
            ],
        );
        let mut state = prepared_state(vec![src.clone()], TargetScope::SelectedSources);
        attach_active_pack(&mut state, &pack, "dup-zero.json");
        let status = assess(&state, &[pack]).unwrap();
        let counts = &status.sources[0].field_coverage.counts;
        assert_eq!(counts.total, 1);
        assert_eq!(counts.measured, 1);
        assert_eq!(counts.observed, 0);
        assert_eq!(counts.measured_zero, 1);
        assert_drilldown_matches_counts(&status.sources[0].fields, counts);
    }

    // (c) Duplicate documented tags count once as listed_only.
    let d1 = documented_field(
        &sid,
        "env:field:d1",
        "#event.dataset",
        Some(true),
        Some(&win2),
        "prov:d2",
        None,
    );
    let d2 = documented_field(
        &sid,
        "env:field:d2",
        "event.dataset",
        Some(true),
        Some(&win2),
        "prov:d2",
        None,
    );
    let pack = make_pack(
        NOW,
        vec![json!({
            "id": sid, "kind": "repo", "name": "synthetic_type", "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {"observed": true, "observation_window": win2},
            "provenance_ids": ["prov:d2"],
        })],
        vec![d1, d2],
        vec![prov(
            "prov:d2",
            "mcp-observation",
            "observed-only",
            NOW,
            Some(&win2),
        )],
    );
    let mut state = prepared_state(vec![src], TargetScope::SelectedSources);
    attach_active_pack(&mut state, &pack, "dup-doc.json");
    let status = assess(&state, &[pack]).unwrap();
    let counts = &status.sources[0].field_coverage.counts;
    assert_eq!(counts.total, 1);
    assert_eq!(counts.listed_only, 1);
    assert_eq!(counts.unmeasured, 1);
    assert_drilldown_matches_counts(&status.sources[0].fields, counts);
}

#[test]
fn residual_blockers_distinguish_dated_quiet_sources_and_bind_shadowed_aliases() {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);
    let at = "2026-01-02T00:05:00Z";
    let source = json!({"id":sid,"kind":"repo","name":"synthetic_type","inventory_status":"observed-only",
        "selectors":{"repo":"synthetic_repo","type":"synthetic_type"},
        "evidence":{"observed":false,"observation_window":win},"provenance_ids":["prov:p"]});
    let positive = observed_field(
        &sid,
        "env:field:positive",
        "items",
        Some(true),
        true,
        Some(0.5),
        Some(&win),
        "prov:p",
        None,
    );
    let negative = observed_field(
        &sid,
        "env:field:negative",
        "#items",
        Some(true),
        false,
        None,
        None,
        "prov:p",
        None,
    );
    let provenance = vec![prov(
        "prov:p",
        "ngsiem-api",
        "observed-only",
        at,
        Some(&win),
    )];
    let quiet = make_pack(
        at,
        vec![source.clone()],
        vec![positive.clone()],
        provenance.clone(),
    );
    let evidence = cqlmatic::inventory::ResidualEvidence::new(&quiet)
        .fields(&src, &["#items".into()], START, DAY3)
        .unwrap();
    assert!(
        evidence[0].blocker.is_none(),
        "a dated quiet source can advance without starting after pack creation"
    );
    let mut stale = source.clone();
    stale["inventory_status"] = json!("stale");
    let stale_pack = make_pack(at, vec![stale], vec![positive.clone()], provenance.clone());
    assert_eq!(
        cqlmatic::inventory::ResidualEvidence::new(&stale_pack)
            .fields(&src, &["#items".into()], START, DAY3)
            .unwrap()[0]
            .blocker
            .as_deref(),
        Some("source-boundary")
    );
    let mut bindings = Vec::new();
    for fields in [
        vec![positive.clone(), negative.clone()],
        vec![negative, positive],
    ] {
        let pack = make_pack(at, vec![source.clone()], fields, provenance.clone());
        let evidence = cqlmatic::inventory::ResidualEvidence::new(&pack)
            .fields(&src, &["#items".into()], START, DAY3)
            .unwrap();
        assert_eq!(evidence[0].blocker.as_deref(), Some("field-boundary"));
        bindings.push(evidence[0].retained_sha256.clone());
    }
    assert_eq!(bindings[0], bindings[1]);
    assert_ne!(bindings[0], evidence[0].retained_sha256);
}

#[test]
fn tied_contradictory_canonical_fields_stay_unmeasured_in_both_orders() {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);
    let positive = observed_field(
        &sid,
        "env:field:positive",
        "items",
        Some(true),
        true,
        Some(0.5),
        Some(&win),
        "prov:p",
        None,
    );
    let zero = observed_field(
        &sid,
        "env:field:zero",
        "#items",
        Some(true),
        false,
        Some(0.0),
        Some(&win),
        "prov:p",
        None,
    );
    for fields in [vec![positive.clone(), zero.clone()], vec![zero, positive]] {
        let pack = make_pack(
            NOW,
            vec![
                json!({"id":sid,"kind":"repo","name":"synthetic_type","inventory_status":"observed-only",
            "selectors":{"repo":"synthetic_repo","type":"synthetic_type"},"evidence":{"observed":true,"observation_window":win},
            "provenance_ids":["prov:p"]}),
            ],
            fields,
            vec![prov(
                "prov:p",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win),
            )],
        );
        let mut state = prepared_state(vec![src.clone()], TargetScope::SelectedSources);
        attach_active_pack(&mut state, &pack, "tied-fields.json");
        let status = assess(&state, &[pack]).unwrap();
        assert_eq!(status.sources[0].field_coverage.counts.measured, 0);
        assert_eq!(status.sources[0].field_coverage.counts.observed, 0);
        assert_eq!(status.sources[0].field_coverage.counts.measured_zero, 0);
        assert_drilldown_matches_counts(
            &status.sources[0].fields,
            &status.sources[0].field_coverage.counts,
        );
    }
}

fn legacy_alias_pack(reverse: bool, observed: bool, rate: f64) -> Pack {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let mut fields = vec![
        observed_field(
            &sid,
            "env:field:positive",
            "items",
            Some(true),
            true,
            Some(0.5),
            None,
            "prov:p",
            None,
        ),
        observed_field(
            &sid,
            "env:field:other",
            "#items",
            Some(true),
            observed,
            Some(rate),
            None,
            "prov:p",
            None,
        ),
    ];
    if reverse {
        fields.reverse();
    }
    make_pack(
        NOW,
        vec![json!({
            "id":sid,"kind":"repo","name":"synthetic_type","inventory_status":"observed-only",
            "selectors":{"repo":"synthetic_repo","type":"synthetic_type"},
            "evidence":{"observed":true},"provenance_ids":["prov:p"]
        })],
        fields,
        vec![prov("prov:p", "ngsiem-api", "observed-only", NOW, None)],
    )
}

fn assert_legacy_alias_ties_unmeasured(reverse: bool) {
    for (observed, rate) in [(false, 0.0), (true, 0.75)] {
        let pack = legacy_alias_pack(reverse, observed, rate);
        let mut state = prepared_state(vec![default_source()], TargetScope::SelectedSources);
        attach_active_pack(&mut state, &pack, "aliases.json");
        let status = assess(&state, &[pack]).unwrap();
        let source = &status.sources[0];
        assert_eq!(
            source.field_coverage.counts.measured, 0,
            "reverse={reverse}, observed={observed}, rate={rate}"
        );
        assert_eq!(source.field_coverage.counts.observed, 0);
        assert_eq!(source.field_coverage.counts.measured_zero, 0);
        assert_eq!(source.field_coverage.counts.unmeasured, 1);
        assert_eq!(source.residual_unmeasured_fields(), vec!["#items"]);
        assert_drilldown_matches_counts(&source.fields, &source.field_coverage.counts);
    }
}

#[test]
fn legacy_alias_ties_stay_unmeasured_forward() {
    assert_legacy_alias_ties_unmeasured(false);
}

#[test]
fn legacy_alias_ties_stay_unmeasured_reverse() {
    assert_legacy_alias_ties_unmeasured(true);
}

#[test]
fn newer_or_qualified_fields_supersede_legacy_alias_ties_in_every_order() {
    for qualified in [false, true] {
        for (observed, rate) in [(false, 0.0), (true, 0.75)] {
            let mut base = legacy_alias_pack(false, observed, rate);
            base.data.fields[1]
                .as_object_mut()
                .unwrap()
                .remove("is_tag");
            let sid = discovery::source_id(&default_source());
            let win = window(START, NOW);
            let winner = observed_field(
                &sid,
                "env:field:latest",
                "#items",
                Some(true),
                false,
                Some(0.0),
                qualified.then_some(win.as_str()),
                "prov:new",
                None,
            );
            for order in [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ] {
                let candidates = [&base.data.fields[0], &base.data.fields[1], &winner];
                let fields = order.into_iter().map(|i| candidates[i].clone()).collect();
                let mut provenance = base.data.provenance.clone();
                provenance.push(prov(
                    "prov:new",
                    "ngsiem-api",
                    "observed-only",
                    if qualified { NOW } else { DAY3 },
                    qualified.then_some(win.as_str()),
                ));
                let pack = make_pack(DAY3, base.data.sources.clone(), fields, provenance);
                let mut state =
                    prepared_state(vec![default_source()], TargetScope::SelectedSources);
                attach_active_pack(&mut state, &pack, "aliases.json");
                let status = assess(&state, &[pack]).unwrap();
                let source = &status.sources[0];
                assert_eq!(
                    source.field_coverage.counts.measured, 1,
                    "qualified={qualified}, order={order:?}"
                );
                assert_eq!(source.field_coverage.counts.observed, 0);
                assert_eq!(source.field_coverage.counts.measured_zero, 1);
                assert!(source.residual_unmeasured_fields().is_empty());
            }
        }
    }
}

#[test]
fn consistent_legacy_aliases_retain_measurement_credit() {
    for reverse in [false, true] {
        let pack = legacy_alias_pack(reverse, true, 0.5);
        let mut state = prepared_state(vec![default_source()], TargetScope::SelectedSources);
        attach_active_pack(&mut state, &pack, "aliases.json");
        let status = assess(&state, &[pack]).unwrap();
        assert_eq!(status.sources[0].field_coverage.counts.measured, 1);
        assert_eq!(status.sources[0].field_coverage.counts.observed, 1);
    }
}

#[test]
fn not_reobserved_historical_zero_is_unmeasured_after_reload() {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);
    let mut zero = observed_field(
        &sid,
        "env:field:zero",
        "items",
        Some(false),
        false,
        Some(0.0),
        Some(&win),
        "prov:pop",
        None,
    );
    zero["refresh_status"] = json!("not-reobserved");
    let pack = make_pack(
        NOW,
        vec![json!({
            "id":sid,"kind":"repo","name":"synthetic_type","inventory_status":"observed-only",
            "selectors":{"repo":"synthetic_repo","type":"synthetic_type"},
            "evidence":{"observed":true,"observation_window":win},"provenance_ids":["prov:pop"]
        })],
        vec![zero],
        vec![prov(
            "prov:pop",
            "ngsiem-api",
            "observed-only",
            NOW,
            Some(&win),
        )],
    );
    let pack: Pack = serde_json::from_slice(&serde_json::to_vec(&pack).unwrap()).unwrap();
    let mut state = prepared_state(vec![src], TargetScope::SelectedSources);
    attach_active_pack(&mut state, &pack, "historical-zero.json");
    let status = assess(&state, &[pack]).unwrap();
    assert_eq!(status.sources[0].field_coverage.counts.measured, 0);
    assert_eq!(status.sources[0].field_coverage.counts.measured_zero, 0);
    assert_eq!(status.sources[0].field_coverage.counts.unmeasured, 1);
}

#[test]
fn partial_listing_stays_separate_from_population_coverage_and_avoids_repeat_capped_run() {
    let dir = TempDir::new("partial-listing");
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);

    // (a) Partial listing with 20 measured and 80 listed-only remaining.
    let mut fields = Vec::new();
    let mut measured_set = BTreeSet::new();
    for i in 0..20 {
        let name = format!("k_{i:03}");
        measured_set.insert(name.clone());
        fields.push(observed_field(
            &sid,
            &format!("env:field:m:{i}"),
            &name,
            Some(false),
            true,
            Some(0.6),
            Some(&win),
            "prov:pop",
            None,
        ));
    }
    for i in 20..100 {
        let name = format!("k_{i:03}");
        fields.push(documented_field(
            &sid,
            &format!("env:field:l:{i}"),
            &name,
            Some(false),
            Some(&win),
            "prov:partial_fs",
            None,
        ));
    }
    let partial_pack = make_pack(
        NOW,
        vec![json!({
            "id": sid, "kind": "repo", "name": "synthetic_type", "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {"observed": true, "observation_window": win, "measured_fields": measured_set.iter().cloned().collect::<Vec<_>>()},
            "provenance_ids": ["prov:vol"],
        })],
        fields,
        vec![
            prov(
                "prov:vol",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win),
            ),
            prov(
                "prov:pop",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win),
            ),
            prov(
                "prov:partial_fs",
                "mcp-observation",
                "partial",
                NOW,
                Some(&win),
            ),
        ],
    );
    let mut state = prepared_state(vec![src.clone()], TargetScope::SelectedSources);
    attach_active_pack(&mut state, &partial_pack, "partial.json");
    attach_synthetic_native_run(
        &mut state,
        &dir.0,
        &sid,
        DiscoveryDepth::Full,
        Some(false),
        measured_set,
    );

    let status = assess_at(&state, &[partial_pack], NOW).unwrap();
    let source = &status.sources[0];
    assert_eq!(source.field_coverage.listing, FieldListingStatus::Partial);
    assert_eq!(source.field_coverage.counts.total, 100);
    assert_eq!(source.field_coverage.counts.measured, 20);
    assert_eq!(source.field_coverage.counts.observed, 20);
    assert_eq!(source.field_coverage.counts.listed_only, 80);
    assert_eq!(source.field_coverage.counts.unmeasured, 80);
    assert_eq!(status.field_coverage.partial_listing_sources, 1);
    let next = status
        .completion_detail
        .as_ref()
        .unwrap()
        .next_action
        .as_deref()
        .unwrap();
    assert!(
        next.contains("80 unmeasured fields (80 listed-only)"),
        "{next}"
    );
    assert!(next.contains("partial field listing"), "{next}");
    assert!(next.contains("Do not repeat the capped listing"), "{next}");
    let follow_up = state
        .next_residual_discovery_request(&status, START.into(), NOW.into(), &[], 100, 200, 900)
        .unwrap()
        .expect("80 residual names generate one targeted follow-up");
    assert_eq!(follow_up.population_fields[0].fields.len(), 80);

    // (b) Partial listing where ALL 100 retained known fields are measured: 0 unmeasured,
    // persistent partial-listing gap, and NO repeat capped request generated.
    let mut all_fields = Vec::new();
    let mut all_measured = BTreeSet::new();
    for i in 0..100 {
        let name = format!("k_{i:03}");
        all_measured.insert(name.clone());
        all_fields.push(observed_field(
            &sid,
            &format!("env:field:all:{i}"),
            &name,
            Some(false),
            i < 70,
            Some(if i < 70 { 0.5 } else { 0.0 }),
            Some(&win),
            "prov:pop",
            None,
        ));
    }
    let all_measured_pack = make_pack(
        NOW,
        vec![json!({
            "id": sid, "kind": "repo", "name": "synthetic_type", "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {"observed": true, "observation_window": win, "measured_fields": all_measured.iter().cloned().collect::<Vec<_>>()},
            "provenance_ids": ["prov:vol"],
        })],
        all_fields,
        vec![
            prov(
                "prov:vol",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win),
            ),
            prov(
                "prov:pop",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win),
            ),
        ],
    );
    let mut state2 = prepared_state(vec![src.clone()], TargetScope::SelectedSources);
    attach_active_pack(&mut state2, &all_measured_pack, "all-measured-partial.json");
    attach_synthetic_native_run(
        &mut state2,
        &dir.0,
        &sid,
        DiscoveryDepth::Full,
        Some(false),
        all_measured,
    );

    let status2 = assess_at(&state2, &[all_measured_pack], NOW).unwrap();
    let source2 = &status2.sources[0];
    assert_eq!(source2.field_coverage.listing, FieldListingStatus::Partial);
    assert_eq!(source2.field_coverage.counts.total, 100);
    assert_eq!(source2.field_coverage.counts.measured, 100);
    assert_eq!(source2.field_coverage.counts.observed, 70);
    assert_eq!(source2.field_coverage.counts.measured_zero, 30);
    assert_eq!(source2.field_coverage.counts.listed_only, 0);
    assert_eq!(source2.field_coverage.counts.unmeasured, 0);
    assert_eq!(source2.measurements, Progress::Pending);
    let next2 = status2
        .completion_detail
        .as_ref()
        .unwrap()
        .next_action
        .as_deref()
        .unwrap();
    assert!(
        next2.contains("Bounded measurements on known fields are complete"),
        "{next2}"
    );
    assert!(next2.contains("Do not repeat capped listings"), "{next2}");
    assert!(!next2.contains("prepare-discovery"), "{next2}");
    assert!(
        state2
            .next_residual_discovery_request(&status2, START.into(), NOW.into(), &[], 100, 200, 900)
            .unwrap()
            .is_none()
    );
    let rendered = render_overall_field_coverage(&status2.field_coverage).join("\n");
    assert!(
        rendered.contains("Field listings: complete 0, partial 1, unknown 0; partial listings are tracked separately"),
        "{rendered}"
    );
    let rendered_src = render_source_field_coverage(&source2.field_coverage);
    assert!(
        rendered_src.contains("listing partial (capped; omission does not prove absence)"),
        "{rendered_src}"
    );

    // (c) Sources-only depth yields Unknown listing coverage.
    let sources_only_pack = make_pack(
        NOW,
        vec![json!({
            "id": sid, "kind": "repo", "name": "synthetic_type", "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {"observed": true, "observation_window": win, "discovery_depth": "sources-only"},
            "provenance_ids": ["prov:vol"],
        })],
        vec![],
        vec![prov(
            "prov:vol",
            "mcp-observation",
            "observed-only",
            NOW,
            Some(&win),
        )],
    );
    let mut state3 = prepared_state(vec![src], TargetScope::SelectedSources);
    attach_active_pack(&mut state3, &sources_only_pack, "sources-only.json");
    let status3 = assess(&state3, &[sources_only_pack]).unwrap();
    assert_eq!(
        status3.sources[0].field_coverage.listing,
        FieldListingStatus::Unknown
    );
}

#[test]
fn multi_source_global_totals_and_residual_requests_skip_complete_and_unexpected_sources() {
    let src_a = scope("repo_a", "type_a");
    let src_b = scope("repo_b", "type_b");
    let src_c = scope("repo_c", "type_c");
    let sid_a = discovery::source_id(&src_a);
    let sid_b = discovery::source_id(&src_b);
    let sid_c = discovery::source_id(&src_c);
    let win = window(START, NOW);

    let mut fields = Vec::new();
    // Source A (expected): 20 observed + 10 measured zero + 20 listed-only = 50 fields.
    for i in 0..20 {
        let name = if i == 0 {
            "shared_user".into()
        } else {
            format!("a_obs_{i:02}")
        };
        fields.push(observed_field(
            &sid_a,
            &format!("env:field:a:o:{i}"),
            &name,
            Some(false),
            true,
            Some(0.5),
            Some(&win),
            "prov:all",
            None,
        ));
    }
    for i in 0..10 {
        fields.push(observed_field(
            &sid_a,
            &format!("env:field:a:z:{i}"),
            &format!("a_zero_{i:02}"),
            Some(false),
            false,
            Some(0.0),
            Some(&win),
            "prov:all",
            None,
        ));
    }
    for i in 0..20 {
        fields.push(documented_field(
            &sid_a,
            &format!("env:field:a:l:{i}"),
            &format!("a_list_{i:02}"),
            Some(false),
            Some(&win),
            "prov:all",
            None,
        ));
    }
    // Source B (expected): 10 observed (including `shared_user` to verify per-source distinct counting).
    for i in 0..10 {
        let name = if i == 0 {
            "shared_user".into()
        } else {
            format!("b_obs_{i:02}")
        };
        fields.push(observed_field(
            &sid_b,
            &format!("env:field:b:o:{i}"),
            &name,
            Some(false),
            true,
            Some(0.9),
            Some(&win),
            "prov:all",
            None,
        ));
    }
    // Source C (unexpected): 5 listed-only fields.
    for i in 0..5 {
        fields.push(documented_field(
            &sid_c,
            &format!("env:field:c:l:{i}"),
            &format!("c_list_{i:02}"),
            Some(false),
            Some(&win),
            "prov:all",
            None,
        ));
    }

    let pack = make_pack(
        NOW,
        vec![
            json!({"id": sid_a, "kind": "repo", "name": "type_a", "inventory_status": "observed-only",
                "selectors": {"repo": "repo_a", "type": "type_a"},
                "evidence": {"observed": true, "observation_window": win}, "provenance_ids": ["prov:all"]}),
            json!({"id": sid_b, "kind": "repo", "name": "type_b", "inventory_status": "observed-only",
                "selectors": {"repo": "repo_b", "type": "type_b"},
                "evidence": {"observed": true, "observation_window": win}, "provenance_ids": ["prov:all"]}),
            json!({"id": sid_c, "kind": "repo", "name": "type_c", "inventory_status": "observed-only",
                "selectors": {"repo": "repo_c", "type": "type_c"},
                "evidence": {"observed": true, "observation_window": win}, "provenance_ids": ["prov:all"]}),
        ],
        fields,
        vec![prov(
            "prov:all",
            "mcp-observation",
            "observed-only",
            NOW,
            Some(&win),
        )],
    );

    let mut state = prepared_state(vec![src_a.clone(), src_b], TargetScope::SelectedSources);
    state.register_pack_sources(&pack).unwrap();
    attach_active_pack(&mut state, &pack, "multi.json");

    let status = assess(&state, &[pack]).unwrap();
    assert_eq!(status.sources.len(), 3);
    assert_eq!(status.field_coverage.counts.total, 65);
    assert_eq!(status.field_coverage.counts.measured, 40);
    assert_eq!(status.field_coverage.counts.observed, 30);
    assert_eq!(status.field_coverage.counts.measured_zero, 10);
    assert_eq!(status.field_coverage.counts.listed_only, 25);
    assert_eq!(status.field_coverage.counts.unmeasured, 25);
    assert_eq!(status.field_coverage.sources_with_unmeasured_fields, 2);
    assert_eq!(status.field_coverage.complete_listing_sources, 3);

    // Expected-only residual sources skips complete Source B and unexpected Source C.
    let residual_expected = status.residual_unmeasured_sources(true);
    assert_eq!(residual_expected.len(), 1);
    assert_eq!(residual_expected[0].source_id, sid_a);
    assert_eq!(residual_expected[0].unmeasured_fields.len(), 20);

    let residual_all = status.residual_unmeasured_sources(false);
    assert_eq!(residual_all.len(), 2);

    let follow_up = state
        .next_residual_discovery_request(&status, START.into(), NOW.into(), &[], 100, 200, 900)
        .unwrap()
        .expect("Source A needs residual measurement");
    discovery::validate_request(&follow_up).unwrap();
    assert_eq!(follow_up.sources, vec![src_a]);
    assert_eq!(follow_up.population_fields.len(), 1);
    assert_eq!(follow_up.population_fields[0].fields.len(), 20);
}

#[test]
fn quick_mode_caps_residual_requests_and_keeps_brief_bounded() {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);

    let fields: Vec<Value> = (0..50)
        .map(|i| {
            documented_field(
                &sid,
                &format!("env:field:q:{i:02}"),
                &format!("q_{i:02}"),
                Some(false),
                Some(&win),
                "prov:q",
                None,
            )
        })
        .collect();
    let pack = make_pack(
        NOW,
        vec![json!({
            "id": sid, "kind": "repo", "name": "synthetic_type", "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {"observed": true, "observation_window": win},
            "provenance_ids": ["prov:q"],
        })],
        fields,
        vec![prov(
            "prov:q",
            "mcp-observation",
            "observed-only",
            NOW,
            Some(&win),
        )],
    );
    let mut state = prepared_state(vec![src], TargetScope::SelectedSources);
    state.discovery_mode = DiscoveryMode::Quick;
    state.quick_depth = QuickDepth::SourcesAndFields;
    attach_active_pack(&mut state, &pack, "quick.json");

    let status: InventoryStatus = assess_at(&state, std::slice::from_ref(&pack), NOW).unwrap();
    let reqs = state
        .residual_discovery_requests(&status, START.into(), NOW.into(), &[], 100, 200, 900)
        .unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].population_fields[0].fields.len(), 20);
    assert_eq!(reqs[1].population_fields[0].fields.len(), 20);
    assert_eq!(reqs[2].population_fields[0].fields.len(), 10);
    for req in &reqs {
        assert_eq!(req.max_population_fields_per_source, Some(20));
        discovery::validate_request(req).unwrap();
    }

    // Brief output stays strictly under 4,096 bytes and exposes no field names.
    let brief_value = brief(&status, Some("synthetic-session"));
    let brief_bytes = serde_json::to_vec(&brief_value).unwrap();
    assert!(brief_bytes.len() < 4096, "{} bytes", brief_bytes.len());
    let brief_text = String::from_utf8(brief_bytes).unwrap();
    assert!(!brief_text.contains("q_00"), "{brief_text}");

    // Sources-only quick depth refuses residual population requests.
    state.quick_depth = QuickDepth::SourcesOnly;
    let err = state
        .next_residual_discovery_request(&status, START.into(), NOW.into(), &[], 20, 200, 900)
        .unwrap_err();
    assert!(err.message.contains("Sources-only"), "{err:?}");

    // Zero or oversize batch sizes are rejected.
    state.quick_depth = QuickDepth::SourcesAndFields;
    assert!(
        state
            .next_residual_discovery_request(&status, START.into(), NOW.into(), &[], 0, 200, 900)
            .is_err()
    );
    assert!(
        state
            .next_residual_discovery_request(&status, START.into(), NOW.into(), &[], 4001, 200, 900)
            .is_err()
    );
}

#[test]
fn bound_parser_tagged_field_folds_with_pack_duplicate_tag_and_cli_renders_partial_consistently() {
    let dir = TempDir::new("parser-tag-and-partial-cli");
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);

    // Bound parser promotes `Vendor` via `fields_to_tag`, while the pack carries both
    // `#Vendor` (documented) and `Vendor` (observed, `is_tag: true`) plus one partial listed-only field.
    let parser = make_parser(
        "p_tags",
        "Vendor := \"synthetic\"\nonly_decl := \"d\"",
        &["Vendor"],
    );
    let pack = make_pack(
        NOW,
        vec![json!({
            "id": sid, "kind": "repo", "name": "synthetic_type", "inventory_status": "incomplete",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {"declared": true, "observed": true, "observation_window": win, "measured_fields": ["#Vendor"]},
            "provenance_ids": ["prov:obs"],
        })],
        vec![
            documented_field(
                &sid,
                "env:field:v1",
                "#Vendor",
                Some(true),
                Some(&win),
                "prov:part",
                None,
            ),
            observed_field(
                &sid,
                "env:field:v2",
                "Vendor",
                Some(true),
                true,
                Some(1.0),
                Some(&win),
                "prov:obs",
                Some(true),
            ),
            documented_field(
                &sid,
                "env:field:extra",
                "extra_listed",
                Some(false),
                Some(&win),
                "prov:part",
                None,
            ),
        ],
        vec![
            prov(
                "prov:obs",
                "mcp-observation",
                "observed-only",
                NOW,
                Some(&win),
            ),
            prov("prov:part", "mcp-observation", "partial", NOW, Some(&win)),
        ],
    );
    let pack_path = dir.write_pack("pack.json", &pack);
    let mut state = prepared_state(vec![src], TargetScope::SelectedSources);
    state
        .import_parser_inventory(vec![make_catalog_page(&["p_tags"])], vec![parser.clone()])
        .unwrap();
    state.sources[0].binding = Some(ParserBinding::Parser {
        parser_id: parser.id,
        parser_sha256: parser.snapshot.sha256,
        reviewed_at: NOW.into(),
        evidence: "Synthetic reviewed tag parser binding".into(),
        semantics: vec![],
    });
    attach_active_pack(&mut state, &pack, pack_path.to_str().unwrap());
    dir.write_state(&state);

    let full = json_stdout(dir.run_status(&["--json"]));
    let sum = json_stdout(dir.run_status(&["--json", "--summary"]));
    let text = text_stdout(dir.run_status(&[]));
    let brief_out = dir.run_status(&["--json", "--brief"]);
    assert!(brief_out.stdout.len() < 4096, "{}", brief_out.stdout.len());
    let reconciled =
        json_stdout(dir.run_inventory(json!({"kind": "reconcile", "reviewed_at": NOW}), &[]));

    // Distinct canonical fields: `#Vendor` (declared+observed), `only_decl` (declared-only), `extra_listed` (listed-only) = 3.
    let counts: FieldCoverageCounts =
        serde_json::from_value(full["sources"][0]["field_coverage"]["counts"].clone()).unwrap();
    let drilldown: Vec<FieldStatus> =
        serde_json::from_value(full["sources"][0]["fields"].clone()).unwrap();
    assert_eq!(counts.total, 3);
    assert_eq!(counts.measured, 1);
    assert_eq!(counts.observed, 1);
    assert_eq!(counts.measured_zero, 0);
    assert_eq!(counts.listed_only, 1);
    assert_eq!(counts.declared, 2);
    assert_eq!(counts.declared_only, 1);
    assert_eq!(counts.declared_and_observed, 1);
    assert_eq!(counts.unmeasured, 2);
    assert_drilldown_matches_counts(&drilldown, &counts);

    assert_eq!(full["sources"][0]["field_coverage"]["listing"], "partial");
    assert_eq!(sum["sources"][0]["field_listing"], "partial");
    assert_eq!(
        sum["sources"][0]["fields"],
        full["sources"][0]["field_coverage"]["counts"]
    );
    assert_eq!(sum["field_coverage"], full["field_coverage"]);
    let next = full["completion_detail"]["next_action"].as_str().unwrap();
    assert!(
        next.contains("2 unmeasured fields (1 listed-only, 1 declared-only)"),
        "{next}"
    );
    assert!(next.contains("1 partial field listing"), "{next}");
    assert_eq!(reconciled["action"]["next_action"], next);
    assert!(
        text.contains("listing partial (capped; omission does not prove absence)"),
        "{text}"
    );
    assert!(
        text.contains("declared 2 (declared-only 1, declared+observed 1)"),
        "{text}"
    );
}

fn partial_fieldset_prov(id: &str, retrieved_at: &str, win: &str) -> Value {
    let mut record = prov(id, "ngsiem-api", "partial", retrieved_at, Some(win));
    record["sampling"] = json!({
        "method": PARTIAL_LISTING_METHOD,
        "budget": PARTIAL_LISTING_BUDGET,
    });
    record
}

fn targeted_omitted_prov(id: &str, retrieved_at: &str, win: &str) -> Value {
    let mut record = prov(id, "ngsiem-api", "incomplete", retrieved_at, Some(win));
    record["sampling"] = json!({
        "method": TARGETED_LISTING_OMITTED_METHOD,
        "budget": TARGETED_LISTING_OMITTED_BUDGET,
    });
    record
}

fn assess_single_pack_listing(src: Scope, pack: Pack, path: &str) -> FieldListingStatus {
    let mut state = prepared_state(vec![src], TargetScope::SelectedSources);
    attach_active_pack(&mut state, &pack, path);
    let status = assess_at(&state, std::slice::from_ref(&pack), &pack.created_at).unwrap();
    status.sources[0].field_coverage.listing
}

#[test]
fn retained_partial_listing_survives_targeted_refresh_and_sources_only_without_conflating_plain_targeted()
 {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win1 = window(START, NOW);
    let win1_sample = window("2026-01-01T23:45:00Z", NOW);
    let win2 = window(NOW, DAY3);

    // Run 1: bounded partial field listing retaining measured + partial documented fields.
    let partial_pack = make_pack(
        NOW,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win1,
                "measured_fields": ["f_measured"],
            },
            "provenance_ids": ["prov:vol:1", "prov:fs:1"],
        })],
        vec![
            observed_field(
                &sid,
                "env:field:m",
                "f_measured",
                Some(false),
                true,
                Some(0.8),
                Some(&win1),
                "prov:pop:1",
                None,
            ),
            documented_field(
                &sid,
                "env:field:l1",
                "f_listed_1",
                Some(false),
                Some(&win1_sample),
                "prov:fs:1",
                None,
            ),
            documented_field(
                &sid,
                "env:field:l2",
                "f_listed_2",
                Some(false),
                Some(&win1_sample),
                "prov:fs:1",
                None,
            ),
        ],
        vec![
            prov(
                "prov:vol:1",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1),
            ),
            prov(
                "prov:pop:1",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1),
            ),
            partial_fieldset_prov("prov:fs:1", NOW, &win1_sample),
        ],
    );
    assert_eq!(
        assess_single_pack_listing(src.clone(), partial_pack.clone(), "partial.json"),
        FieldListingStatus::Partial
    );

    // Run 2a: targeted population refresh omitting the field listing on one listed field.
    let targeted_pack = make_pack(
        DAY3,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win2,
                "measured_fields": ["f_listed_1"],
            },
            "provenance_ids": ["prov:vol:2", "prov:omitted:2"],
        })],
        vec![observed_field(
            &sid,
            "env:field:l1",
            "f_listed_1",
            Some(false),
            true,
            Some(0.4),
            Some(&win2),
            "prov:pop:2",
            None,
        )],
        vec![
            prov(
                "prov:vol:2",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win2),
            ),
            prov(
                "prov:pop:2",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win2),
            ),
            targeted_omitted_prov("prov:omitted:2", DAY3, &win2),
        ],
    );

    // Plain targeted population pack (no prior partial listing) must stay Unknown, never Partial.
    assert_eq!(
        assess_single_pack_listing(src.clone(), targeted_pack.clone(), "plain-targeted.json"),
        FieldListingStatus::Unknown
    );

    // Merging the targeted refresh over the partial listing preserves Partial.
    let merged_targeted = environment::merge(&partial_pack, &targeted_pack).unwrap();
    assert_eq!(
        assess_single_pack_listing(src.clone(), merged_targeted, "partial-then-targeted.json"),
        FieldListingStatus::Partial
    );

    // Even when a retained pack omits partial provenance from `source.provenance_ids`
    // (leaving `source_listing_coverage == Unknown`), retained partial field provenance
    // must still resolve to `Partial`.
    let field_only_partial_after_targeted = make_pack(
        DAY3,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win2,
                "measured_fields": ["f_listed_1"],
            },
            "provenance_ids": ["prov:vol:2", "prov:omitted:2"],
        })],
        vec![
            observed_field(
                &sid,
                "env:field:l1",
                "f_listed_1",
                Some(false),
                true,
                Some(0.4),
                Some(&win2),
                "prov:pop:2",
                None,
            ),
            documented_field(
                &sid,
                "env:field:l2",
                "f_listed_2",
                Some(false),
                Some(&win1_sample),
                "prov:fs:1",
                None,
            ),
        ],
        vec![
            prov(
                "prov:vol:2",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win2),
            ),
            prov(
                "prov:pop:2",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win2),
            ),
            targeted_omitted_prov("prov:omitted:2", DAY3, &win2),
            partial_fieldset_prov("prov:fs:1", NOW, &win1_sample),
        ],
    );
    let field_only_source =
        environment::source(&field_only_partial_after_targeted.data.sources[0]).unwrap();
    assert_eq!(
        discovery::source_listing_coverage(
            &field_only_partial_after_targeted,
            &field_only_source.provenance_ids
        ),
        discovery::ListingCoverage::Unknown
    );
    assert_eq!(
        assess_single_pack_listing(
            src.clone(),
            field_only_partial_after_targeted,
            "field-only-partial-then-targeted.json"
        ),
        FieldListingStatus::Partial
    );

    // Run 2b: sources-only refresh over the partial listing keeps retained partial status
    // whether partial provenance survives on the source, on retained fields, or both.
    let sources_only_pack = make_pack(
        DAY3,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win2,
                "discovery_depth": "sources-only",
            },
            "provenance_ids": ["prov:vol:so"],
        })],
        vec![],
        vec![prov(
            "prov:vol:so",
            "ngsiem-api",
            "observed-only",
            DAY3,
            Some(&win2),
        )],
    );
    assert_eq!(
        assess_single_pack_listing(src.clone(), sources_only_pack.clone(), "plain-so.json"),
        FieldListingStatus::Unknown
    );
    let merged_sources_only = environment::merge(&partial_pack, &sources_only_pack).unwrap();
    assert_eq!(
        assess_single_pack_listing(src.clone(), merged_sources_only, "partial-then-so.json"),
        FieldListingStatus::Partial
    );
    let field_only_partial_after_so = make_pack(
        DAY3,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win2,
                "discovery_depth": "sources-only",
            },
            "provenance_ids": ["prov:vol:so"],
        })],
        vec![documented_field(
            &sid,
            "env:field:l2",
            "f_listed_2",
            Some(false),
            Some(&win1_sample),
            "prov:fs:1",
            None,
        )],
        vec![
            prov(
                "prov:vol:so",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win2),
            ),
            partial_fieldset_prov("prov:fs:1", NOW, &win1_sample),
        ],
    );
    assert_eq!(
        assess_single_pack_listing(
            src.clone(),
            field_only_partial_after_so,
            "field-only-partial-then-so.json"
        ),
        FieldListingStatus::Partial
    );

    // Negative controls: a prior COMPLETE listing followed by a targeted refresh or sources-only
    // run has no retained partial listing provenance and stays Unknown.
    let complete_pack = make_pack(
        NOW,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win1,
                "measured_fields": ["f_measured"],
            },
            "provenance_ids": ["prov:vol:c1"],
        })],
        vec![
            observed_field(
                &sid,
                "env:field:m",
                "f_measured",
                Some(false),
                true,
                Some(0.8),
                Some(&win1),
                "prov:pop:c1",
                None,
            ),
            documented_field(
                &sid,
                "env:field:l2",
                "f_listed_2",
                Some(false),
                Some(&win1_sample),
                "prov:fs:c1",
                None,
            ),
        ],
        vec![
            prov(
                "prov:vol:c1",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1),
            ),
            prov(
                "prov:pop:c1",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1),
            ),
            prov(
                "prov:fs:c1",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1_sample),
            ),
        ],
    );
    assert_eq!(
        assess_single_pack_listing(src.clone(), complete_pack.clone(), "complete.json"),
        FieldListingStatus::Complete
    );
    let complete_then_targeted = environment::merge(&complete_pack, &targeted_pack).unwrap();
    assert_eq!(
        assess_single_pack_listing(
            src.clone(),
            complete_then_targeted,
            "complete-then-targeted.json"
        ),
        FieldListingStatus::Unknown
    );
    let complete_then_so = environment::merge(&complete_pack, &sources_only_pack).unwrap();
    assert_eq!(
        assess_single_pack_listing(src.clone(), complete_then_so, "complete-then-so.json"),
        FieldListingStatus::Unknown
    );

    // Non-targeted legacy `incomplete` provenance on source still counts as Partial.
    let legacy_incomplete_pack = make_pack(
        NOW,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win1,
                "measured_fields": ["f_measured"],
            },
            "provenance_ids": ["prov:vol:li", "prov:inc:li"],
        })],
        vec![observed_field(
            &sid,
            "env:field:m",
            "f_measured",
            Some(false),
            true,
            Some(0.8),
            Some(&win1),
            "prov:vol:li",
            None,
        )],
        vec![
            prov(
                "prov:vol:li",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1),
            ),
            prov("prov:inc:li", "ngsiem-api", "incomplete", NOW, Some(&win1)),
        ],
    );
    assert_eq!(
        assess_single_pack_listing(src, legacy_incomplete_pack, "legacy-incomplete.json"),
        FieldListingStatus::Partial
    );
}

#[test]
fn carried_partial_fieldset_is_superseded_by_newer_complete_listing_only() {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win1 = window(START, NOW);
    let win1_sample = window("2026-01-01T23:45:00Z", NOW);
    let win2 = window(NOW, DAY3);

    // Run 1: partial listing leaving `f_old_only` documented with `prov:fs:1`.
    let partial_pack = make_pack(
        NOW,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win1,
                "measured_fields": ["f_shared"],
            },
            "provenance_ids": ["prov:vol:1", "prov:fs:1"],
        })],
        vec![
            observed_field(
                &sid,
                "env:field:shared",
                "f_shared",
                Some(false),
                true,
                Some(0.9),
                Some(&win1),
                "prov:pop:1",
                None,
            ),
            documented_field(
                &sid,
                "env:field:old",
                "f_old_only",
                Some(false),
                Some(&win1_sample),
                "prov:fs:1",
                None,
            ),
        ],
        vec![
            prov(
                "prov:vol:1",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1),
            ),
            prov(
                "prov:pop:1",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1),
            ),
            partial_fieldset_prov("prov:fs:1", NOW, &win1_sample),
        ],
    );

    // Run 2a: newer complete listing on a later window (`win2`) where only `f_shared` appeared.
    // Merge retains `f_old_only` (carrying `prov:fs:1`), but the source's newer complete listing
    // supersedes that carried partial listing provenance.
    let newer_complete_pack = make_pack(
        DAY3,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win2,
                "measured_fields": ["f_shared"],
            },
            "provenance_ids": ["prov:vol:2"],
        })],
        vec![observed_field(
            &sid,
            "env:field:shared",
            "f_shared",
            Some(false),
            true,
            Some(1.0),
            Some(&win2),
            "prov:pop:2",
            None,
        )],
        vec![
            prov(
                "prov:vol:2",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win2),
            ),
            prov(
                "prov:pop:2",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win2),
            ),
        ],
    );
    let cleared_newer_window = environment::merge(&partial_pack, &newer_complete_pack).unwrap();
    assert!(
        cleared_newer_window
            .data
            .fields
            .iter()
            .any(|f| f["path"] == "f_old_only"),
        "merge carries over unmeasured documented field from earlier partial listing"
    );
    assert_eq!(
        assess_single_pack_listing(
            src.clone(),
            cleared_newer_window,
            "partial-then-complete-win2.json"
        ),
        FieldListingStatus::Complete
    );

    // Run 2b: newer complete listing on the SAME window (`win1`) retrieved strictly later (`DAY3`)
    // also supersedes carried partial sample-window (`win1_sample` at `NOW`) provenance.
    let same_window_later_complete = make_pack(
        DAY3,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win1,
                "measured_fields": ["f_shared"],
            },
            "provenance_ids": ["prov:vol:same2"],
        })],
        vec![observed_field(
            &sid,
            "env:field:shared",
            "f_shared",
            Some(false),
            true,
            Some(1.0),
            Some(&win1),
            "prov:pop:same2",
            None,
        )],
        vec![
            prov(
                "prov:vol:same2",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win1),
            ),
            prov(
                "prov:pop:same2",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win1),
            ),
        ],
    );
    let cleared_same_window =
        environment::merge(&partial_pack, &same_window_later_complete).unwrap();
    assert_eq!(
        assess_single_pack_listing(
            src.clone(),
            cleared_same_window,
            "partial-then-complete-same-win.json"
        ),
        FieldListingStatus::Complete
    );

    // Control: same-run field-only partial listing provenance (not strictly older than the
    // source run) must remain Partial.
    let same_run_field_partial = make_pack(
        NOW,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win1,
                "measured_fields": ["f_shared"],
            },
            "provenance_ids": ["prov:vol:same"],
        })],
        vec![
            observed_field(
                &sid,
                "env:field:shared",
                "f_shared",
                Some(false),
                true,
                Some(0.9),
                Some(&win1),
                "prov:pop:same",
                None,
            ),
            documented_field(
                &sid,
                "env:field:old",
                "f_old_only",
                Some(false),
                Some(&win1_sample),
                "prov:fs:same",
                None,
            ),
        ],
        vec![
            prov(
                "prov:vol:same",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1),
            ),
            prov(
                "prov:pop:same",
                "ngsiem-api",
                "observed-only",
                NOW,
                Some(&win1),
            ),
            partial_fieldset_prov("prov:fs:same", NOW, &win1_sample),
        ],
    );
    assert_eq!(
        assess_single_pack_listing(
            src.clone(),
            same_run_field_partial,
            "same-run-field-partial.json"
        ),
        FieldListingStatus::Partial
    );

    // Control: undated legacy partial field provenance is NOT silently superseded.
    let undated_partial_pack = make_pack(
        DAY3,
        vec![json!({
            "id": sid,
            "kind": "repo",
            "name": "synthetic_type",
            "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {
                "observed": true,
                "observation_window": win2,
                "measured_fields": ["f_shared"],
            },
            "provenance_ids": ["prov:vol:u"],
        })],
        vec![
            observed_field(
                &sid,
                "env:field:shared",
                "f_shared",
                Some(false),
                true,
                Some(1.0),
                Some(&win2),
                "prov:vol:u",
                None,
            ),
            documented_field(
                &sid,
                "env:field:legacy_partial",
                "f_legacy_partial",
                Some(false),
                None,
                "prov:legacy_part",
                None,
            ),
        ],
        vec![
            prov(
                "prov:vol:u",
                "ngsiem-api",
                "observed-only",
                DAY3,
                Some(&win2),
            ),
            prov(
                "prov:legacy_part",
                "console-export",
                "partial",
                "2026-01-01",
                None,
            ),
        ],
    );
    assert_eq!(
        assess_single_pack_listing(src, undated_partial_pack, "undated-partial.json"),
        FieldListingStatus::Partial
    );
}

#[test]
fn unproven_measured_fields_keep_distinct_residual_guidance_across_surfaces() {
    let src = default_source();
    let sid = discovery::source_id(&src);
    let win = window(START, NOW);

    let run_case = |tag: &str, partial: bool, with_listed_only: bool| {
        let dir = TempDir::new(tag);
        let mut fields = vec![
            observed_field(
                &sid,
                "env:field:proven",
                "f_proven",
                Some(false),
                true,
                Some(1.0),
                Some(&win),
                "prov:pop",
                None,
            ),
            observed_field(
                &sid,
                "env:field:unproven",
                "z_unproven",
                Some(false),
                true,
                Some(0.5),
                Some(&win),
                "prov:pop",
                None,
            ),
        ];
        if with_listed_only {
            fields.push(documented_field(
                &sid,
                "env:field:listed",
                "w_listed_only",
                Some(false),
                Some(&win),
                "prov:fs",
                None,
            ));
        }
        let mut provs = vec![
            prov("prov:vol", "ngsiem-api", "observed-only", NOW, Some(&win)),
            prov("prov:pop", "ngsiem-api", "observed-only", NOW, Some(&win)),
            prov("prov:fs", "ngsiem-api", "observed-only", NOW, Some(&win)),
        ];
        let mut source_provs = vec!["prov:vol"];
        if partial {
            provs.push(partial_fieldset_prov("prov:part", NOW, &win));
            source_provs.push("prov:part");
        }
        let pack = make_pack(
            NOW,
            vec![json!({
                "id": sid,
                "kind": "repo",
                "name": "synthetic_type",
                "inventory_status": "observed-only",
                "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
                "evidence": {
                    "observed": true,
                    "observation_window": win,
                    "measured_fields": ["f_proven", "z_unproven"],
                },
                "provenance_ids": source_provs,
            })],
            fields,
            provs,
        );
        let pack_path = dir.write_pack("pack.json", &pack);
        let mut state = prepared_state(vec![src.clone()], TargetScope::SelectedSources);
        attach_active_pack(&mut state, &pack, pack_path.to_str().unwrap());
        attach_synthetic_native_run(
            &mut state,
            &dir.0,
            &sid,
            DiscoveryDepth::Full,
            Some(!partial),
            BTreeSet::from(["f_proven".into()]),
        );

        let status = assess_at(&state, std::slice::from_ref(&pack), NOW).unwrap();
        let full = serde_json::to_value(&status).unwrap();
        let sum = summary(&status);
        let brief_json = brief(&status, Some("synthetic-session"));
        let brief_bytes = serde_json::to_vec(&brief_json).unwrap();
        assert!(brief_bytes.len() < 4096, "{}", brief_bytes.len());
        let residual_req = state
            .next_residual_discovery_request(&status, START.into(), NOW.into(), &[], 20, 40, 600)
            .unwrap()
            .expect("unproven field must produce a residual request");
        (
            full,
            sum,
            brief_json,
            residual_req.population_fields[0].fields.clone(),
        )
    };

    // S2: 0 unmeasured, complete listing, 1 unproven measured field.
    let (s2_full, s2_sum, s2_brief, s2_req_fields) = run_case("unproven-complete", false, false);
    assert_eq!(s2_req_fields, vec!["z_unproven"]);
    let s2_src = &s2_full["sources"][0];
    assert_eq!(s2_src["field_coverage"]["counts"]["measured"], 2);
    assert_eq!(s2_src["field_coverage"]["counts"]["unmeasured"], 0);
    let s2_src_res = s2_src["field_coverage"]["residual_action"]
        .as_str()
        .expect("S2 source residual_action must be populated");
    assert!(
        s2_src_res.contains("1 measured field lacks matching run proof"),
        "{s2_src_res}"
    );
    assert!(
        s2_src_res.contains("prepare-native-residual"),
        "{s2_src_res}"
    );
    assert!(!s2_src_res.contains("unmeasured"), "{s2_src_res}");
    assert_eq!(s2_sum["sources"][0]["residual_action"], s2_src_res);
    assert!(
        s2_src["next_actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| step == s2_src_res),
        "{:?}",
        s2_src["next_actions"]
    );
    let s2_next = s2_full["completion_detail"]["next_action"]
        .as_str()
        .unwrap();
    assert!(
        s2_next.contains("1 measured field lacks matching run proof"),
        "{s2_next}"
    );
    assert!(s2_next.contains("prepare-native-residual"), "{s2_next}");
    assert!(!s2_next.contains('/'), "{s2_next}");
    assert_eq!(s2_full["field_coverage"]["residual_action"], s2_next);
    assert_eq!(s2_sum["field_coverage"]["residual_action"], s2_next);
    assert_eq!(s2_sum["completion_detail"]["next_action"], s2_next);
    assert_eq!(s2_brief["completion_detail"]["next_action"], s2_next);

    // S3: 0 unmeasured, partial listing, 1 unproven measured field — must NOT claim known fields complete.
    let (s3_full, s3_sum, s3_brief, s3_req_fields) = run_case("unproven-partial", true, false);
    assert_eq!(s3_req_fields, vec!["z_unproven"]);
    let s3_src = &s3_full["sources"][0];
    assert_eq!(s3_src["field_coverage"]["listing"], "partial");
    assert_eq!(s3_src["field_coverage"]["counts"]["unmeasured"], 0);
    let s3_src_res = s3_src["field_coverage"]["residual_action"]
        .as_str()
        .expect("S3 source residual_action must be populated");
    assert!(
        !s3_src_res.contains("Bounded measurements on known fields are complete"),
        "{s3_src_res}"
    );
    assert!(
        s3_src_res.contains("1 measured field lacks matching run proof"),
        "{s3_src_res}"
    );
    assert!(s3_src_res.contains("partial"), "{s3_src_res}");
    assert_eq!(s3_sum["sources"][0]["residual_action"], s3_src_res);
    let s3_next = s3_full["completion_detail"]["next_action"]
        .as_str()
        .unwrap();
    assert!(
        !s3_next.contains("Bounded measurements on known fields are complete"),
        "{s3_next}"
    );
    assert!(
        s3_next.contains("1 measured field lacks matching run proof"),
        "{s3_next}"
    );
    assert!(s3_next.contains("partial field listing"), "{s3_next}");
    assert!(s3_next.contains("prepare-native-residual"), "{s3_next}");
    assert!(!s3_next.contains('/'), "{s3_next}");
    assert_eq!(s3_full["field_coverage"]["residual_action"], s3_next);
    assert_eq!(s3_sum["field_coverage"]["residual_action"], s3_next);
    assert_eq!(s3_sum["completion_detail"]["next_action"], s3_next);
    assert_eq!(s3_brief["completion_detail"]["next_action"], s3_next);

    // S5: 1 unmeasured listed-only + 1 unproven measured field — both reported separately.
    let (s5_full, s5_sum, s5_brief, s5_req_fields) = run_case("unproven-mixed", false, true);
    assert_eq!(s5_req_fields, vec!["w_listed_only", "z_unproven"]);
    let s5_src = &s5_full["sources"][0];
    assert_eq!(s5_src["field_coverage"]["counts"]["measured"], 2);
    assert_eq!(s5_src["field_coverage"]["counts"]["listed_only"], 1);
    assert_eq!(s5_src["field_coverage"]["counts"]["unmeasured"], 1);
    let s5_src_res = s5_src["field_coverage"]["residual_action"]
        .as_str()
        .expect("S5 source residual_action must be populated");
    assert!(
        s5_src_res.contains("1 residual unmeasured field (1 listed-only)"),
        "{s5_src_res}"
    );
    assert!(
        s5_src_res.contains("1 measured field lacking run proof"),
        "{s5_src_res}"
    );
    assert_eq!(s5_sum["sources"][0]["residual_action"], s5_src_res);
    let s5_next = s5_full["completion_detail"]["next_action"]
        .as_str()
        .unwrap();
    assert!(
        s5_next.contains("1 unmeasured field (1 listed-only)"),
        "{s5_next}"
    );
    assert!(
        s5_next.contains("1 measured field lacking run proof"),
        "{s5_next}"
    );
    assert!(!s5_next.contains('/'), "{s5_next}");
    assert_eq!(s5_full["field_coverage"]["residual_action"], s5_next);
    assert_eq!(s5_sum["field_coverage"]["residual_action"], s5_next);
    assert_eq!(s5_sum["completion_detail"]["next_action"], s5_next);
    assert_eq!(s5_brief["completion_detail"]["next_action"], s5_next);
}

/// A map of the default source with measured names, names that were only listed, and the budget of
/// a listing that stopped early.
fn wide_pack(measured: &[&str], listed: &[&str], partial_budget: Option<&str>) -> Pack {
    let sid = discovery::source_id(&default_source());
    let win = window(START, NOW);
    let mut fields: Vec<_> = measured
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let id = format!("env:field:m:{i}");
            let rate = Some(0.5);
            observed_field(
                &sid,
                &id,
                name,
                Some(false),
                true,
                rate,
                Some(&win),
                "prov:pop",
                None,
            )
        })
        .collect();
    fields.extend(listed.iter().enumerate().map(|(i, name)| {
        let id = format!("env:field:l:{i}");
        documented_field(&sid, &id, name, Some(false), Some(&win), "prov:fs", None)
    }));
    let mut listing = prov("prov:fs", "ngsiem-api", "observed-only", NOW, Some(&win));
    if let Some(budget) = partial_budget {
        listing = partial_fieldset_prov("prov:fs", NOW, &win);
        listing["sampling"]["budget"] = json!(budget);
    }
    make_pack(
        NOW,
        vec![json!({
            "id": sid, "kind": "repo", "name": "synthetic_type", "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_repo", "type": "synthetic_type"},
            "evidence": {"observed": true, "observation_window": win, "measured_fields": measured},
            "provenance_ids": ["prov:vol", "prov:fs"],
        })],
        fields,
        vec![
            prov("prov:vol", "ngsiem-api", "observed-only", NOW, Some(&win)),
            prov("prov:pop", "ngsiem-api", "observed-only", NOW, Some(&win)),
            listing,
        ],
    )
}

#[test]
fn four_thousand_measured_fields_finish_a_source_with_a_complete_listing() {
    let names: Vec<_> = (0..4_050).map(|i| format!("Vendor.f_{i:04}")).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let sid = discovery::source_id(&default_source());
    let assess_wide = |measured: usize, proven: usize, declared: &str| {
        let dir = TempDir::new("wide-complete");
        let pack = wide_pack(&names[..measured], &names[measured..], None);
        let mut state = prepared_state(vec![default_source()], TargetScope::SelectedSources);
        let parser = make_parser("p_wide", &format!("{declared} := \"a\""), &[]);
        state
            .import_parser_inventory(vec![make_catalog_page(&["p_wide"])], vec![parser.clone()])
            .unwrap();
        state.sources[0].binding = Some(ParserBinding::Parser {
            parser_id: parser.id,
            parser_sha256: parser.snapshot.sha256,
            reviewed_at: NOW.into(),
            evidence: "Synthetic reviewed parser binding".into(),
            semantics: vec![],
        });
        attach_active_pack(&mut state, &pack, "wide.json");
        attach_synthetic_native_run(
            &mut state,
            &dir.0,
            &sid,
            DiscoveryDepth::Full,
            Some(true),
            names[..proven].iter().map(|&name| name.into()).collect(),
        );
        assess_at(&state, &[pack], NOW).unwrap()
    };

    // One measurement is missing, and any one of the 51 names completes the source.
    let status = assess_wide(3_999, 3_999, names[0]);
    let source = &status.sources[0];
    assert_eq!(source.measurements, Progress::Pending);
    assert_eq!(source.field_coverage.counts.listed_only, 51);
    let next = source.field_coverage.residual_action.as_deref().unwrap();
    assert!(
        next.contains("1 residual unmeasured field (1 listed-only)"),
        "{next}"
    );
    let next = status.field_coverage.residual_action.as_deref().unwrap();
    assert!(
        next.contains("1 unmeasured field (1 listed-only)"),
        "{next}"
    );

    let status = assess_wide(4_000, 4_000, names[0]);
    let source = &status.sources[0];
    assert_eq!(source.field_coverage.listing, FieldListingStatus::Complete);
    assert_eq!(source.measurements, Progress::Done);
    assert_eq!(source.field_coverage.counts.listed_only, 50);
    assert_eq!(source.field_coverage.residual_action, None);
    let next = status.field_coverage.residual_action.as_deref().unwrap();
    assert!(
        next.starts_with("50 listed names need no measurement"),
        "{next}"
    );
    assert_eq!(
        status
            .completion_detail
            .as_ref()
            .unwrap()
            .expected_sources_open
            .measurements,
        0
    );

    // A measured field that no run proves still counts as open.
    let status = assess_wide(4_000, 3_999, names[0]);
    assert_eq!(status.sources[0].measurements, Progress::Pending);

    // So does a field that the parser declares and the listing does not have.
    let status = assess_wide(4_000, 4_000, "Vendor.rare");
    let source = &status.sources[0];
    assert_eq!(source.field_coverage.counts.declared_only, 1);
    assert_eq!(source.measurements, Progress::Pending);
    let next = source.field_coverage.residual_action.as_deref().unwrap();
    assert!(
        next.contains("1 residual unmeasured field (1 declared-only)"),
        "{next}"
    );
}

#[test]
fn a_listing_with_the_limit_of_an_earlier_release_asks_for_another_run() {
    let short = "The field listing stopped at the 4,000-name limit of an earlier release";
    for mode in [DiscoveryMode::Full, DiscoveryMode::Quick] {
        for (budget, earlier) in [
            ("4000-retained/4001-sentinel", true),
            (PARTIAL_LISTING_BUDGET, false),
        ] {
            let pack = wide_pack(&["user.name"], &["Vendor.id"], Some(budget));
            let mut state = prepared_state(vec![default_source()], TargetScope::SelectedSources);
            state.discovery_mode = mode;
            attach_active_pack(&mut state, &pack, "wide.json");
            let status = assess_at(&state, std::slice::from_ref(&pack), NOW).unwrap();
            let source = &status.sources[0];
            assert_eq!(source.field_coverage.listing, FieldListingStatus::Partial);
            for (action, advice) in [
                (
                    &source.field_coverage.residual_action,
                    "Run discovery for this source again.",
                ),
                (
                    &status.field_coverage.residual_action,
                    "Run discovery again for 1 expected source",
                ),
                (
                    &status.completion_detail.as_ref().unwrap().next_action,
                    "Run discovery again for 1 expected source",
                ),
            ] {
                let action = action.as_deref().unwrap();
                assert_eq!(action.contains(short), earlier, "{budget} {action}");
                assert_eq!(action.contains(advice), earlier, "{budget} {action}");
                assert_eq!(
                    action.contains("not repeat the capped listing"),
                    !earlier,
                    "{budget} {action}"
                );
            }
        }
    }
}

#[test]
fn a_follow_up_of_a_wide_source_takes_the_most_useful_names_first() {
    let mut names: Vec<_> = (0..4_100).map(|i| format!("Vendor.f_{i:04}")).collect();
    names.extend(["user.name", "source.ip"].map(String::from));
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let pack = wide_pack(&["host.name"], &names, None);
    let parser = make_parser("p_wide", "Vendor.z_declared := \"a\"", &[]);
    let mut state = prepared_state(vec![default_source()], TargetScope::SelectedSources);
    state
        .import_parser_inventory(vec![make_catalog_page(&["p_wide"])], vec![parser.clone()])
        .unwrap();
    state.sources[0].binding = Some(ParserBinding::Parser {
        parser_id: parser.id,
        parser_sha256: parser.snapshot.sha256,
        reviewed_at: NOW.into(),
        evidence: "Synthetic reviewed parser binding".into(),
        semantics: vec![],
    });
    attach_active_pack(&mut state, &pack, "wide.json");
    let status = assess_at(&state, std::slice::from_ref(&pack), NOW).unwrap();
    let request = state
        .next_residual_discovery_request(&status, START.into(), NOW.into(), &[], 4, 200, 900)
        .unwrap()
        .unwrap();
    assert_eq!(
        request.population_fields[0].fields,
        [
            "Vendor.z_declared",
            "source.ip",
            "user.name",
            "Vendor.f_0000"
        ]
    );
}
