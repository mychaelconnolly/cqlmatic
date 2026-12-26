#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    census_conflicts::{
        CENSUS_NO_CHANGE, NO_CHANGE_STATUS, SOURCE_CONFLICT_SKIPPED, SelectorRestrictions,
        SkippedSource, no_change_notice, skip_notice,
    },
    contracts::{Cloud, Diagnostic, EnvironmentId, Scope},
    discovery::{self, Capture, DiscoverReport, DiscoverRequest, DiscoveryDepth, Probe},
    environment::{self, Pack, PackData, Selectors},
    inventory::{
        ConfirmedTarget, InventoryState, NativeCoverage, NativeRun, PackReference, TargetScope,
    },
    mcp::{self, Transport},
    network::{JobReceipt, SearchBackend},
    sha256_hex,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

fn env_id() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    }
}

fn scope(repo: &str, type_: Option<&str>) -> Scope {
    Scope {
        repo: Some(repo.into()),
        type_: type_.map(str::to_owned),
        event: None,
    }
}

fn prov(id: &str, coverage_status: &str, retrieved_at: &str, win: &str) -> Value {
    json!({
        "id": id,
        "source_type": "ngsiem-api",
        "canonical_source": "Falcon NG-SIEM search API",
        "retrieved_at": retrieved_at,
        "redaction_status": "none",
        "coverage_status": coverage_status,
        "observation_window": win,
    })
}

#[allow(clippy::too_many_arguments)]
fn source_record(
    id: &str,
    repo: &str,
    type_: Option<&str>,
    event_family: Option<&str>,
    sourcetype: Option<&str>,
    status: &str,
    observed: bool,
    win: &str,
    prov_id: &str,
) -> Value {
    let mut selectors = json!({ "repo": repo });
    if let Some(t) = type_ {
        selectors["type"] = json!(t);
    }
    if let Some(ef) = event_family {
        selectors["event_family"] = json!(ef);
    }
    if let Some(st) = sourcetype {
        selectors["sourcetype"] = json!(st);
    }
    json!({
        "id": id,
        "kind": "repo",
        "name": repo,
        "inventory_status": status,
        "selectors": selectors,
        "evidence": {
            "declared": false,
            "observed": observed,
            "observation_window": win,
        },
        "provenance_ids": [prov_id],
    })
}

#[allow(clippy::too_many_arguments)]
fn field_record(
    id: &str,
    source_id: &str,
    path: &str,
    is_tag: bool,
    observed: bool,
    rate: Option<f64>,
    win: &str,
    prov_id: &str,
    refresh_status: Option<&str>,
) -> Value {
    let mut record = json!({
        "id": id,
        "source_id": source_id,
        "path": path,
        "is_tag": is_tag,
        "data_type": "string",
        "evidence_kind": "observed",
        "observation_window": win,
        "coverage": {
            "declared": false,
            "observed": observed,
            "rate": rate,
        },
        "provenance_ids": [prov_id],
    });
    if let Some(rs) = refresh_status {
        record["refresh_status"] = json!(rs);
    }
    record
}

fn make_request(
    start: &str,
    end: &str,
    depth: DiscoveryDepth,
    sources: Vec<Scope>,
    value_fields: Vec<&str>,
) -> DiscoverRequest {
    serde_json::from_value(json!({
        "schema_version": 1,
        "environment": env_id(),
        "start": start,
        "end": end,
        "depth": depth,
        "sources": sources,
        "value_fields": value_fields,
        "max_queries": 50,
        "max_seconds": 300,
    }))
    .unwrap()
}

fn fieldset_capture(source: Scope, start: &str, end: &str, retrieved_at: &str) -> Capture {
    Capture {
        probe: Probe {
            kind: "fieldset".into(),
            source,
            query: "#repo=\"wide\" | groupBy([@field])".into(),
            start: start.into(),
            end: end.into(),
            fields: vec![],
            field: None,
        },
        retrieved_at: retrieved_at.into(),
        receipt: JobReceipt {
            query: "#repo=\"wide\" | groupBy([@field])".into(),
            start: start.into(),
            end: end.into(),
            job_id: Some("job-fieldset".into()),
            completion: "complete".into(),
            cleanup: "confirmed".into(),
            polls: 1,
            events: vec![json!({"field": "a"})],
            metadata: None,
            issues: BTreeMap::new(),
            diagnostic: None,
        },
    }
}

fn make_report(
    captures: Vec<Capture>,
    diagnostics: Vec<Diagnostic>,
    status: &str,
) -> DiscoverReport {
    DiscoverReport {
        schema_version: 1,
        environment: env_id(),
        status: status.into(),
        active_pack_updated: status == "complete",
        captures,
        diagnostics,
        native_proof: None,
    }
}

fn adopt_run(
    request: &DiscoverRequest,
    report: &DiscoverReport,
    fresh: &Pack,
    active: &Pack,
) -> NativeRun {
    NativeRun::adopt(
        sha256_hex(b"run-id"),
        "/tmp/synthetic-proof.json".into(),
        sha256_hex(b"proof-bytes"),
        0,
        request,
        report,
        fresh,
        active,
    )
    .unwrap()
}

#[test]
fn duplicate_retained_measurements_use_the_same_canonical_winner_in_both_orders() {
    let source = scope("wide", None);
    let sid = discovery::source_id(&source);
    let old_window = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
    let window = "2026-01-02T00:00:00Z/2026-01-03T00:00:00Z";
    let retrieved = "2026-01-03T00:01:00Z";
    let record = source_record(
        &sid,
        "wide",
        None,
        None,
        None,
        "observed-only",
        true,
        window,
        "prov:new",
    );
    let newer = field_record(
        "env:field:new",
        &sid,
        "dataset",
        true,
        false,
        Some(0.0),
        window,
        "prov:new",
        None,
    );
    let older = field_record(
        "env:field:old",
        &sid,
        "#dataset",
        true,
        true,
        Some(0.5),
        old_window,
        "prov:old",
        None,
    );
    let provenance = vec![
        prov("prov:new", "observed-only", retrieved, window),
        prov(
            "prov:old",
            "observed-only",
            "2026-01-02T00:01:00Z",
            old_window,
        ),
    ];
    let fresh = Pack::new(
        env_id(),
        retrieved.into(),
        PackData {
            sources: vec![record.clone()],
            fields: vec![newer.clone()],
            provenance: provenance.clone(),
            ..PackData::default()
        },
    )
    .unwrap();
    let request = make_request(
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        DiscoveryDepth::Full,
        vec![source],
        vec![],
    );
    for fields in [
        vec![newer.clone(), older.clone()],
        vec![older.clone(), newer.clone()],
    ] {
        let active = Pack::new(
            env_id(),
            retrieved.into(),
            PackData {
                sources: vec![record.clone()],
                fields,
                provenance: provenance.clone(),
                ..PackData::default()
            },
        )
        .unwrap();
        let run = adopt_run(
            &request,
            &make_report(vec![], vec![], "complete"),
            &fresh,
            &active,
        );
        assert_eq!(
            run.sources[&sid].fields,
            BTreeSet::from(["#dataset".into()])
        );
    }
    let mut tied = newer.clone();
    tied["id"] = json!("env:field:tied");
    tied["path"] = json!("#dataset");
    tied["coverage"]["observed"] = json!(true);
    tied["coverage"]["rate"] = json!(0.5);
    for fields in [vec![newer.clone(), tied.clone()], vec![tied, newer.clone()]] {
        let active = Pack::new(
            env_id(),
            retrieved.into(),
            PackData {
                sources: vec![record.clone()],
                fields,
                provenance: provenance.clone(),
                ..PackData::default()
            },
        )
        .unwrap();
        assert!(
            adopt_run(
                &request,
                &make_report(vec![], vec![], "complete"),
                &fresh,
                &active
            )
            .sources[&sid]
                .fields
                .is_empty()
        );
    }
    let active = Pack::new(
        env_id(),
        retrieved.into(),
        PackData {
            sources: vec![record.clone()],
            fields: vec![older.clone()],
            provenance: provenance.clone(),
            ..PackData::default()
        },
    )
    .unwrap();
    for fields in [vec![older.clone(), newer.clone()], vec![newer, older]] {
        let duplicate_fresh = Pack::new(
            env_id(),
            retrieved.into(),
            PackData {
                sources: vec![record.clone()],
                fields,
                provenance: provenance.clone(),
                ..PackData::default()
            },
        )
        .unwrap();
        assert!(
            adopt_run(
                &request,
                &make_report(vec![], vec![], "complete"),
                &duplicate_fresh,
                &active
            )
            .sources[&sid]
                .fields
                .is_empty()
        );
    }
}

#[test]
fn wider_followup_credits_verified_fields_and_listing_when_newer_source_stays_active() {
    // Active pack has a newer narrow window [Jan 2 00:00, Jan 2 01:00], while the wider follow-up
    // ran [Jan 1 00:00, Jan 2 01:00] (same end, earlier start -> smaller MeasurementKey).
    // Active keeps the newer source and field `a`, and adopted field `b` from the wider follow-up.
    let s = scope("wide", None);
    let sid = discovery::source_id(&s);
    let win_new = "2026-01-02T00:00:00Z/2026-01-02T01:00:00Z";
    let win_wide = "2026-01-01T00:00:00Z/2026-01-02T01:00:00Z";
    let ret_new = "2026-01-02T01:05:00Z";
    let ret_wide = "2026-01-02T01:10:00Z";

    let fresh = Pack::new(
        env_id(),
        ret_wide.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_wide,
                "prov:wide",
            )],
            fields: vec![
                field_record(
                    "env:field:a",
                    &sid,
                    "a",
                    false,
                    true,
                    Some(0.25),
                    win_wide,
                    "prov:wide",
                    None,
                ),
                field_record(
                    "env:field:b",
                    &sid,
                    "b",
                    false,
                    true,
                    Some(0.75),
                    win_wide,
                    "prov:wide",
                    None,
                ),
                field_record(
                    "env:field:tag",
                    &sid,
                    "env",
                    true,
                    false,
                    Some(0.0),
                    win_wide,
                    "prov:wide",
                    None,
                ),
            ],
            values: vec![],
            provenance: vec![prov("prov:wide", "complete", ret_wide, win_wide)],
            annotations: vec![],
        },
    )
    .unwrap();

    let active = Pack::new(
        env_id(),
        ret_wide.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_new,
                "prov:new",
            )],
            fields: vec![
                // `a` stayed at the newer narrow window -> must NOT be credited to the wider run.
                field_record(
                    "env:field:a",
                    &sid,
                    "a",
                    false,
                    true,
                    Some(0.5),
                    win_new,
                    "prov:new",
                    None,
                ),
                // `b` and `#env` matched the wider follow-up -> MUST be credited.
                field_record(
                    "env:field:b",
                    &sid,
                    "b",
                    false,
                    true,
                    Some(0.75),
                    win_wide,
                    "prov:wide",
                    None,
                ),
                field_record(
                    "env:field:tag",
                    &sid,
                    "env",
                    true,
                    false,
                    Some(0.0),
                    win_wide,
                    "prov:wide",
                    None,
                ),
            ],
            values: vec![],
            provenance: vec![
                prov("prov:new", "complete", ret_new, win_new),
                prov("prov:wide", "complete", ret_wide, win_wide),
            ],
            annotations: vec![],
        },
    )
    .unwrap();

    let request = make_request(
        "2026-01-01T00:00:00Z",
        "2026-01-02T01:00:00Z",
        DiscoveryDepth::Full,
        vec![s.clone()],
        vec!["a", "b"],
    );
    let report = make_report(
        vec![fieldset_capture(
            s,
            "2026-01-01T00:00:00Z",
            "2026-01-02T01:00:00Z",
            ret_wide,
        )],
        vec![],
        "complete",
    );

    let run = adopt_run(&request, &report, &fresh, &active);
    let cov = run
        .sources
        .get(&sid)
        .expect("wider follow-up with matching fields must be credited");
    assert_eq!(
        cov.fields,
        BTreeSet::from(["#env".to_owned(), "b".to_owned()])
    );
    assert_eq!(cov.value_fields, BTreeSet::from(["b".to_owned()]));
    assert_eq!(cov.listing, Some(true));
}

#[test]
fn earlier_window_followup_credits_verified_fields_without_listing() {
    let s = scope("wide", None);
    let sid = discovery::source_id(&s);
    let win_new = "2026-01-02T00:00:00Z/2026-01-02T01:00:00Z";
    let win_earlier = "2026-01-01T00:00:00Z/2026-01-01T01:00:00Z";
    let ret_new = "2026-01-02T01:05:00Z";
    let ret_earlier = "2026-01-02T01:15:00Z";

    let fresh = Pack::new(
        env_id(),
        ret_earlier.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_earlier,
                "prov:earlier",
            )],
            fields: vec![field_record(
                "env:field:b",
                &sid,
                "b",
                false,
                true,
                Some(0.4),
                win_earlier,
                "prov:earlier",
                None,
            )],
            values: vec![],
            provenance: vec![prov("prov:earlier", "complete", ret_earlier, win_earlier)],
            annotations: vec![],
        },
    )
    .unwrap();

    let active = Pack::new(
        env_id(),
        ret_earlier.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_new,
                "prov:new",
            )],
            fields: vec![field_record(
                "env:field:b",
                &sid,
                "b",
                false,
                true,
                Some(0.4),
                win_earlier,
                "prov:earlier",
                None,
            )],
            values: vec![],
            provenance: vec![
                prov("prov:new", "complete", ret_new, win_new),
                prov("prov:earlier", "complete", ret_earlier, win_earlier),
            ],
            annotations: vec![],
        },
    )
    .unwrap();

    let request = make_request(
        "2026-01-01T00:00:00Z",
        "2026-01-01T01:00:00Z",
        DiscoveryDepth::Full,
        vec![s],
        vec!["b"],
    );
    let report = make_report(vec![], vec![], "complete");

    let run = adopt_run(&request, &report, &fresh, &active);
    let cov = run
        .sources
        .get(&sid)
        .expect("earlier-window follow-up with matching field must be credited");
    assert_eq!(cov.fields, BTreeSet::from(["b".to_owned()]));
    assert_eq!(cov.value_fields, BTreeSet::from(["b".to_owned()]));
    assert_eq!(cov.listing, None);
    assert_eq!(cov.end, "2026-01-01T01:00:00Z");
}

#[test]
fn refuses_credit_for_restricted_active_source_even_when_fields_match() {
    let s = scope("wide", None);
    let sid = discovery::source_id(&s);
    let win_new = "2026-01-02T00:00:00Z/2026-01-02T01:00:00Z";
    let win_wide = "2026-01-01T00:00:00Z/2026-01-02T01:00:00Z";
    let ret = "2026-01-02T01:10:00Z";

    let fresh = Pack::new(
        env_id(),
        ret.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_wide,
                "prov:wide",
            )],
            fields: vec![field_record(
                "env:field:b",
                &sid,
                "b",
                false,
                true,
                Some(0.5),
                win_wide,
                "prov:wide",
                None,
            )],
            values: vec![],
            provenance: vec![prov("prov:wide", "complete", ret, win_wide)],
            annotations: vec![],
        },
    )
    .unwrap();

    for (ef, st) in [(Some("auth"), None), (None, Some("custom-st"))] {
        let active = Pack::new(
            env_id(),
            ret.into(),
            PackData {
                sources: vec![source_record(
                    &sid,
                    "wide",
                    None,
                    ef,
                    st,
                    "observed-only",
                    true,
                    win_new,
                    "prov:new",
                )],
                fields: vec![field_record(
                    "env:field:b",
                    &sid,
                    "b",
                    false,
                    true,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    None,
                )],
                values: vec![],
                provenance: vec![
                    prov("prov:new", "complete", "2026-01-02T01:05:00Z", win_new),
                    prov("prov:wide", "complete", ret, win_wide),
                ],
                annotations: vec![],
            },
        )
        .unwrap();

        let request = make_request(
            "2026-01-01T00:00:00Z",
            "2026-01-02T01:00:00Z",
            DiscoveryDepth::Full,
            vec![s.clone()],
            vec![],
        );
        let report = make_report(vec![], vec![], "complete");
        let run = adopt_run(&request, &report, &fresh, &active);
        assert!(
            run.sources.is_empty(),
            "restricted active source ({ef:?}, {st:?}) must not adopt unrestricted native run"
        );
    }
}

#[test]
fn refuses_credit_for_stale_or_negative_active_or_fresh_source() {
    let s = scope("wide", None);
    let sid = discovery::source_id(&s);
    let win_new = "2026-01-02T00:00:00Z/2026-01-02T01:00:00Z";
    let win_wide = "2026-01-01T00:00:00Z/2026-01-02T01:00:00Z";
    let ret_new = "2026-01-02T01:05:00Z";
    let ret_wide = "2026-01-02T01:10:00Z";

    let fresh_ok = Pack::new(
        env_id(),
        ret_wide.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_wide,
                "prov:wide",
            )],
            fields: vec![field_record(
                "env:field:b",
                &sid,
                "b",
                false,
                true,
                Some(0.5),
                win_wide,
                "prov:wide",
                None,
            )],
            values: vec![],
            provenance: vec![prov("prov:wide", "complete", ret_wide, win_wide)],
            annotations: vec![],
        },
    )
    .unwrap();

    let request = make_request(
        "2026-01-01T00:00:00Z",
        "2026-01-02T01:00:00Z",
        DiscoveryDepth::Full,
        vec![s.clone()],
        vec![],
    );
    let report = make_report(vec![], vec![], "complete");

    // 1. Active source inventory_status == "stale"
    // 2. Active source has linked stale provenance
    // 3. Active source observed == false (negative)
    for (status, prov_status, observed) in [
        ("stale", "complete", true),
        ("observed-only", "stale", true),
        ("observed-only", "complete", false),
    ] {
        let active = Pack::new(
            env_id(),
            ret_wide.into(),
            PackData {
                sources: vec![source_record(
                    &sid, "wide", None, None, None, status, observed, win_new, "prov:new",
                )],
                fields: vec![field_record(
                    "env:field:b",
                    &sid,
                    "b",
                    false,
                    true,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    None,
                )],
                values: vec![],
                provenance: vec![
                    prov("prov:new", prov_status, ret_new, win_new),
                    prov("prov:wide", "complete", ret_wide, win_wide),
                ],
                annotations: vec![],
            },
        )
        .unwrap();
        let run = adopt_run(&request, &report, &fresh_ok, &active);
        assert!(
            run.sources.is_empty(),
            "active ({status}, {prov_status}, {observed}) must not adopt native credit"
        );
    }

    // 4. Fresh source is negative or stale while active is newer positive
    let active_ok = Pack::new(
        env_id(),
        ret_wide.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_new,
                "prov:new",
            )],
            fields: vec![field_record(
                "env:field:b",
                &sid,
                "b",
                false,
                true,
                Some(0.5),
                win_wide,
                "prov:wide",
                None,
            )],
            values: vec![],
            provenance: vec![
                prov("prov:new", "complete", ret_new, win_new),
                prov("prov:wide", "complete", ret_wide, win_wide),
            ],
            annotations: vec![],
        },
    )
    .unwrap();
    for (status, prov_status, observed) in [
        ("stale", "complete", true),
        ("observed-only", "stale", true),
        ("observed-only", "complete", false),
    ] {
        let fresh_bad = Pack::new(
            env_id(),
            ret_wide.into(),
            PackData {
                sources: vec![source_record(
                    &sid,
                    "wide",
                    None,
                    None,
                    None,
                    status,
                    observed,
                    win_wide,
                    "prov:wide",
                )],
                fields: vec![field_record(
                    "env:field:b",
                    &sid,
                    "b",
                    false,
                    true,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    None,
                )],
                values: vec![],
                provenance: vec![prov("prov:wide", prov_status, ret_wide, win_wide)],
                annotations: vec![],
            },
        )
        .unwrap();
        let run = adopt_run(&request, &report, &fresh_bad, &active_ok);
        assert!(
            run.sources.is_empty(),
            "fresh ({status}, {prov_status}, {observed}) must not adopt native credit"
        );
    }
}

#[test]
fn refuses_credit_for_skipped_sources_while_keeping_unskipped_peer() {
    let s1 = scope("skipped_repo", None);
    let s2 = scope("kept_repo", None);
    let sid1 = discovery::source_id(&s1);
    let sid2 = discovery::source_id(&s2);
    let win = "2026-01-01T00:00:00Z/2026-01-01T01:00:00Z";
    let ret = "2026-01-01T01:05:00Z";

    let fresh = Pack::new(
        env_id(),
        ret.into(),
        PackData {
            sources: vec![
                source_record(
                    &sid1,
                    "skipped_repo",
                    None,
                    None,
                    None,
                    "observed-only",
                    true,
                    win,
                    "prov:run",
                ),
                source_record(
                    &sid2,
                    "kept_repo",
                    None,
                    None,
                    None,
                    "observed-only",
                    true,
                    win,
                    "prov:run",
                ),
            ],
            fields: vec![
                field_record(
                    "env:field:f1",
                    &sid1,
                    "f1",
                    false,
                    true,
                    Some(0.5),
                    win,
                    "prov:run",
                    None,
                ),
                field_record(
                    "env:field:f2",
                    &sid2,
                    "f2",
                    false,
                    true,
                    Some(0.5),
                    win,
                    "prov:run",
                    None,
                ),
            ],
            values: vec![],
            provenance: vec![prov("prov:run", "complete", ret, win)],
            annotations: vec![],
        },
    )
    .unwrap();

    // Active has a custom retained source ID for s1 to exercise both reference and `(candidate ...)`
    // matching in `SOURCE_CONFLICT_SKIPPED`.
    let active = Pack::new(
        env_id(),
        ret.into(),
        PackData {
            sources: vec![
                source_record(
                    "env:repo:custom-active-id",
                    "skipped_repo",
                    None,
                    None,
                    None,
                    "observed-only",
                    true,
                    win,
                    "prov:run",
                ),
                source_record(
                    &sid2,
                    "kept_repo",
                    None,
                    None,
                    None,
                    "observed-only",
                    true,
                    win,
                    "prov:run",
                ),
            ],
            fields: vec![
                field_record(
                    "env:field:f1",
                    "env:repo:custom-active-id",
                    "f1",
                    false,
                    true,
                    Some(0.5),
                    win,
                    "prov:run",
                    None,
                ),
                field_record(
                    "env:field:f2",
                    &sid2,
                    "f2",
                    false,
                    true,
                    Some(0.5),
                    win,
                    "prov:run",
                    None,
                ),
            ],
            values: vec![],
            provenance: vec![prov("prov:run", "complete", ret, win)],
            annotations: vec![],
        },
    )
    .unwrap();

    let request = make_request(
        "2026-01-01T00:00:00Z",
        "2026-01-01T01:00:00Z",
        DiscoveryDepth::Full,
        vec![s1, s2],
        vec![],
    );

    // Case A: skip_notice whose `reference` is a different predecessor ID, matched via `(candidate sid1, ...)`.
    let notice_by_candidate = skip_notice(&SkippedSource {
        retained_source_id: "env:repo:predecessor-restricted".into(),
        candidate_source_id: sid1.clone(),
        selectors: Selectors {
            repo: Some("skipped_repo".into()),
            type_: None,
            event_family: None,
            sourcetype: None,
        },
        retained_restrictions: SelectorRestrictions {
            event_family: Some("auth".into()),
            sourcetype: None,
        },
        reason: "retained source restricts event_family=auth".into(),
    });
    assert_eq!(notice_by_candidate.code, SOURCE_CONFLICT_SKIPPED);
    let report = make_report(vec![], vec![notice_by_candidate], "complete");
    let run = adopt_run(&request, &report, &fresh, &active);
    assert!(
        !run.sources.contains_key(&sid1),
        "skipped source must not be credited when matched by candidate ID"
    );
    assert!(
        run.sources.contains_key(&sid2),
        "unskipped peer source should still be credited"
    );

    // Case B: skip_notice whose `reference` matches active's retained source ID.
    let mut notice_by_ref = Diagnostic::warning(
        SOURCE_CONFLICT_SKIPPED,
        "Skipped source env:repo:custom-active-id: selector conflict",
    );
    notice_by_ref.reference = Some("env:repo:custom-active-id".into());
    let report_ref = make_report(vec![], vec![notice_by_ref], "complete");
    let run_ref = adopt_run(&request, &report_ref, &fresh, &active);
    assert!(
        !run_ref.sources.contains_key(&sid1),
        "skipped source must not be credited when matched by diagnostic.reference"
    );
    assert!(run_ref.sources.contains_key(&sid2));

    // Case C: all-skipped no-change report / CENSUS_NO_CHANGE refuses all sources.
    let no_change = no_change_notice(2);
    assert_eq!(no_change.code, CENSUS_NO_CHANGE);
    let report_nc = make_report(vec![], vec![no_change], NO_CHANGE_STATUS);
    let run_nc = adopt_run(&request, &report_nc, &fresh, &active);
    assert!(
        run_nc.sources.is_empty(),
        "no-change census report must credit zero sources"
    );
}

#[test]
fn refuses_credit_for_unrelated_older_source_only_and_unmatched_runs() {
    let s = scope("wide", None);
    let sid = discovery::source_id(&s);
    let win_new = "2026-01-02T00:00:00Z/2026-01-02T01:00:00Z";
    let win_old = "2026-01-01T00:00:00Z/2026-01-01T01:00:00Z";
    let ret_new = "2026-01-02T01:05:00Z";
    let ret_old = "2026-01-01T01:05:00Z";

    let active = Pack::new(
        env_id(),
        ret_new.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_new,
                "prov:new",
            )],
            fields: vec![field_record(
                "env:field:a",
                &sid,
                "a",
                false,
                true,
                Some(0.5),
                win_new,
                "prov:new",
                None,
            )],
            values: vec![],
            provenance: vec![prov("prov:new", "complete", ret_new, win_new)],
            annotations: vec![],
        },
    )
    .unwrap();

    // 1. Unrelated older sources-only run
    let fresh_sources_only = Pack::new(
        env_id(),
        ret_old.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_old,
                "prov:old",
            )],
            fields: vec![],
            values: vec![],
            provenance: vec![prov("prov:old", "complete", ret_old, win_old)],
            annotations: vec![],
        },
    )
    .unwrap();
    let req_so = make_request(
        "2026-01-01T00:00:00Z",
        "2026-01-01T01:00:00Z",
        DiscoveryDepth::SourcesOnly,
        vec![s.clone()],
        vec![],
    );
    let run_so = adopt_run(
        &req_so,
        &make_report(vec![], vec![], "complete"),
        &fresh_sources_only,
        &active,
    );
    assert!(
        run_so.sources.is_empty(),
        "unrelated older source-only run must not receive native credit"
    );

    // 2. Older full run with fieldset where ZERO fields match active (all superseded by newer active fields)
    let fresh_superseded = Pack::new(
        env_id(),
        ret_old.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_old,
                "prov:old",
            )],
            fields: vec![field_record(
                "env:field:a",
                &sid,
                "a",
                false,
                true,
                Some(0.5),
                win_old,
                "prov:old",
                None,
            )],
            values: vec![],
            provenance: vec![prov("prov:old", "complete", ret_old, win_old)],
            annotations: vec![],
        },
    )
    .unwrap();
    let req_full = make_request(
        "2026-01-01T00:00:00Z",
        "2026-01-01T01:00:00Z",
        DiscoveryDepth::Full,
        vec![s.clone()],
        vec![],
    );
    let rep_full = make_report(
        vec![fieldset_capture(
            s,
            "2026-01-01T00:00:00Z",
            "2026-01-01T01:00:00Z",
            ret_old,
        )],
        vec![],
        "complete",
    );
    let run_superseded = adopt_run(&req_full, &rep_full, &fresh_superseded, &active);
    assert!(
        run_superseded.sources.is_empty(),
        "older run with zero matching active fields must not receive native credit"
    );
}

#[test]
fn preserves_exact_field_matching_and_refuses_older_active_source() {
    let s = scope("wide", None);
    let sid = discovery::source_id(&s);
    let win_new = "2026-01-02T00:00:00Z/2026-01-02T01:00:00Z";
    let win_wide = "2026-01-01T00:00:00Z/2026-01-02T01:00:00Z";
    let ret_new = "2026-01-02T01:05:00Z";
    let ret_wide = "2026-01-02T01:10:00Z";

    let fresh = Pack::new(
        env_id(),
        ret_wide.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_wide,
                "prov:wide",
            )],
            fields: vec![
                field_record(
                    "env:field:rate",
                    &sid,
                    "rate_mismatch",
                    false,
                    true,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    None,
                ),
                field_record(
                    "env:field:obs",
                    &sid,
                    "obs_mismatch",
                    false,
                    true,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    None,
                ),
                field_record(
                    "env:field:stale",
                    &sid,
                    "stale_field",
                    false,
                    true,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    None,
                ),
                field_record(
                    "env:field:exact",
                    &sid,
                    "exact_match",
                    false,
                    true,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    None,
                ),
            ],
            values: vec![],
            provenance: vec![prov("prov:wide", "complete", ret_wide, win_wide)],
            annotations: vec![],
        },
    )
    .unwrap();

    let active = Pack::new(
        env_id(),
        ret_wide.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_new,
                "prov:new",
            )],
            fields: vec![
                field_record(
                    "env:field:rate",
                    &sid,
                    "rate_mismatch",
                    false,
                    true,
                    Some(0.9),
                    win_wide,
                    "prov:wide",
                    None,
                ),
                field_record(
                    "env:field:obs",
                    &sid,
                    "obs_mismatch",
                    false,
                    false,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    None,
                ),
                field_record(
                    "env:field:stale",
                    &sid,
                    "stale_field",
                    false,
                    true,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    Some("not-reobserved"),
                ),
                field_record(
                    "env:field:exact",
                    &sid,
                    "exact_match",
                    false,
                    true,
                    Some(0.5),
                    win_wide,
                    "prov:wide",
                    None,
                ),
            ],
            values: vec![],
            provenance: vec![
                prov("prov:new", "complete", ret_new, win_new),
                prov("prov:wide", "complete", ret_wide, win_wide),
            ],
            annotations: vec![],
        },
    )
    .unwrap();

    let request = make_request(
        "2026-01-01T00:00:00Z",
        "2026-01-02T01:00:00Z",
        DiscoveryDepth::Full,
        vec![s.clone()],
        vec![],
    );
    let report = make_report(vec![], vec![], "complete");
    let run = adopt_run(&request, &report, &fresh, &active);
    let cov = run
        .sources
        .get(&sid)
        .expect("exact_match should be credited");
    assert_eq!(cov.fields, BTreeSet::from(["exact_match".to_owned()]));

    // Active source measurement OLDER than fresh must be refused (fresh's newer source did not apply).
    let win_older_active = "2026-01-01T00:00:00Z/2026-01-01T01:00:00Z";
    let active_older = Pack::new(
        env_id(),
        ret_wide.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win_older_active,
                "prov:older",
            )],
            fields: vec![field_record(
                "env:field:exact",
                &sid,
                "exact_match",
                false,
                true,
                Some(0.5),
                win_wide,
                "prov:wide",
                None,
            )],
            values: vec![],
            provenance: vec![
                prov(
                    "prov:older",
                    "complete",
                    "2026-01-01T01:05:00Z",
                    win_older_active,
                ),
                prov("prov:wide", "complete", ret_wide, win_wide),
            ],
            annotations: vec![],
        },
    )
    .unwrap();
    let run_older = adopt_run(&request, &report, &fresh, &active_older);
    assert!(
        run_older.sources.is_empty(),
        "must not credit a run whose newer source measurement was not applied to active"
    );
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-native-adopt-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct StaticBackend {
    answers: BTreeMap<String, Vec<Value>>,
    jobs: BTreeMap<String, Vec<Value>>,
    next: usize,
}

impl SearchBackend for StaticBackend {
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        let key = discovery::probe_id_for(view, query, start, end);
        let rows = self
            .answers
            .get(&key)
            .cloned()
            .unwrap_or_else(|| panic!("missing synthetic answer for {query} ({start}..{end})"));
        self.next += 1;
        let job = format!("job-{}", self.next);
        self.jobs.insert(job.clone(), rows);
        Ok(job)
    }

    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        let events = self.jobs.get(job).cloned().unwrap_or_default();
        Ok(json!({ "done": true, "cancelled": false, "metaData": {}, "events": events }))
    }

    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Ok(())
    }
}

fn fill_answers(request: &DiscoverRequest, backend: &mut StaticBackend, fieldset: &[&str]) {
    loop {
        let probes = discovery::frontier(request, &backend.answers).unwrap();
        if probes.is_empty() {
            break;
        }
        for probe in probes {
            let rows = match probe.kind.as_str() {
                "volume-dataset" => vec![json!({ "total": 100 })],
                "fieldset" => fieldset.iter().map(|f| json!({ "field": f })).collect(),
                "tag-batch" | "population" => {
                    let mut row = json!({ "total": 100 });
                    for idx in 0..probe.fields.len() {
                        row[format!("c{idx}")] =
                            json!(if probe.kind == "population" { 25 } else { 0 });
                    }
                    vec![row]
                }
                "value-sample" => vec![],
                other => panic!("unexpected probe kind {other}"),
            };
            backend
                .answers
                .insert(discovery::probe_id(request.repository(), &probe), rows);
        }
    }
}

fn run_inventory_action(home: &Path, state: &Path, action: Value) -> Value {
    let req_path = home.join("action.json");
    fs::write(
        &req_path,
        serde_json::to_vec(&json!({ "schema_version": 1, "action": action })).unwrap(),
    )
    .unwrap();
    let output = cli_support::command_in(home)
        .args(["env", "inventory", "--json", "--state"])
        .arg(state)
        .arg("--request")
        .arg(&req_path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn native_cli_wider_targeted_followup_is_adopted_when_newer_source_stays_active() {
    let dir = TempDir::new("cli-wider");
    let inv_state = dir.0.join("inventory").join("state.json");
    let src = scope("wide", None);
    let sid = discovery::source_id(&src);

    run_inventory_action(
        &dir.0,
        &inv_state,
        json!({
            "kind": "confirm-target",
            "environment": env_id(),
            "scope": "selected-sources",
            "expected_sources": [src],
            "context": "Synthetic wider follow-up adoption check",
        }),
    );

    // Run 1: newer narrow window [Jan 2 00:00, Jan 2 01:00], capped at 1 field -> measures f0, leaves f1 unmeasured.
    let req1: DiscoverRequest = serde_json::from_value(json!({
        "schema_version": 1,
        "environment": env_id(),
        "start": "2026-01-02T00:00:00Z",
        "end": "2026-01-02T01:00:00Z",
        "sources": [{ "repo": "wide" }],
        "max_population_fields_per_source": 1,
        "partial_listing": true,
        "max_queries": 50,
        "max_seconds": 300,
    }))
    .unwrap();
    let run1_dir = dir.0.join("run1");
    fs::create_dir(&run1_dir).unwrap();
    let r1_state = run1_dir.join("state.json");
    let r1_pack = run1_dir.join("pack.json");
    let r1_receipt = run1_dir.join("receipt.json");
    mcp::init_resumable(
        req1.clone(),
        &r1_state,
        &r1_pack,
        &r1_receipt,
        Transport::Native,
    )
    .unwrap();
    let mut b1 = StaticBackend {
        answers: BTreeMap::new(),
        jobs: BTreeMap::new(),
        next: 0,
    };
    fill_answers(&req1, &mut b1, &["f0", "f1"]);
    assert_eq!(
        mcp::run_native(&r1_state, &mut b1).unwrap().status,
        "complete"
    );

    let after1 = run_inventory_action(
        &dir.0,
        &inv_state,
        json!({
            "kind": "import-pack",
            "mode": "update",
            "pack_file": r1_pack,
            "native_proof_file": r1_state,
        }),
    );
    assert_eq!(after1["action"]["native_proof_added"], true);
    assert_eq!(after1["status"]["sources"][0]["measurements"], "pending");
    assert_eq!(
        after1["status"]["sources"][0]["field_coverage"]["counts"]["unmeasured"],
        1
    );

    // Run 2: wider targeted follow-up [Jan 1 00:00, Jan 2 01:00] measuring residual field f1.
    let next = run_inventory_action(
        &dir.0,
        &inv_state,
        json!({
            "kind": "prepare-native-residual",
            "source_id": sid,
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-02T01:00:00Z",
            "max_fields": 10,
            "max_queries": 50,
            "max_seconds": 300,
        }),
    );
    let req2: DiscoverRequest = serde_json::from_value(next["action"]["request"].clone()).unwrap();
    let run2_dir = dir.0.join("run2");
    fs::create_dir(&run2_dir).unwrap();
    let r2_state = run2_dir.join("state.json");
    let r2_pack = run2_dir.join("pack.json");
    let r2_receipt = run2_dir.join("receipt.json");
    mcp::init_resumable(
        req2.clone(),
        &r2_state,
        &r2_pack,
        &r2_receipt,
        Transport::Native,
    )
    .unwrap();
    let mut b2 = StaticBackend {
        answers: BTreeMap::new(),
        jobs: BTreeMap::new(),
        next: 0,
    };
    fill_answers(&req2, &mut b2, &["f0", "f1"]);
    assert_eq!(
        mcp::run_native(&r2_state, &mut b2).unwrap().status,
        "complete"
    );

    let after2 = run_inventory_action(
        &dir.0,
        &inv_state,
        json!({
            "kind": "import-pack",
            "mode": "update",
            "pack_file": r2_pack,
            "native_proof_file": r2_state,
        }),
    );
    assert_eq!(
        after2["action"]["native_proof_added"], true,
        "wider targeted residual proof must be adopted: {after2}"
    );
    assert_eq!(
        after2["status"]["sources"][0]["field_coverage"]["counts"]["unmeasured"], 0,
        "{after2}"
    );
    assert_eq!(
        after2["status"]["sources"][0]["measurements"], "done",
        "{after2}"
    );
}

#[test]
fn native_coverage_measurement_key_orders_end_start_retrieved_and_legacy_records() {
    let make = |start: Option<&str>, end: &str, retrieved_at: Option<&str>| NativeCoverage {
        end: end.into(),
        start: start.map(str::to_owned),
        retrieved_at: retrieved_at.map(str::to_owned),
        depth: DiscoveryDepth::Full,
        listing: Some(true),
        fields: BTreeSet::new(),
        value_fields: BTreeSet::new(),
        measured_at: BTreeSet::new(),
    };

    let earlier_end = make(
        Some("2026-01-01T00:00:00Z"),
        "2026-01-01T01:00:00Z",
        Some("2026-01-02T02:00:00Z"),
    );
    let wider_same_end = make(
        Some("2026-01-01T00:00:00Z"),
        "2026-01-02T01:00:00Z",
        Some("2026-01-02T02:00:00Z"),
    );
    let narrow_same_end_older_ret = make(
        Some("2026-01-02T00:00:00Z"),
        "2026-01-02T01:00:00Z",
        Some("2026-01-02T01:05:00Z"),
    );
    let narrow_same_end_newer_ret = make(
        Some("2026-01-02T00:00:00Z"),
        "2026-01-02T01:00:00Z",
        Some("2026-01-02T01:10:00Z"),
    );
    let legacy_newer_end = make(None, "2026-01-03T01:00:00Z", None);
    let legacy_same_end = make(None, "2026-01-02T01:00:00Z", None);
    let invalid_end = make(None, "not-a-timestamp", None);

    assert_eq!(
        narrow_same_end_newer_ret.measurement_key(),
        (
            Some(environment::parse_time("2026-01-02T01:00:00Z").unwrap()),
            Some(environment::parse_time("2026-01-02T00:00:00Z").unwrap()),
            Some(environment::parse_time("2026-01-02T01:10:00Z").unwrap()),
        )
    );
    assert_eq!(
        legacy_same_end.measurement_key(),
        (
            Some(environment::parse_time("2026-01-02T01:00:00Z").unwrap()),
            None,
            None,
        )
    );
    assert!(invalid_end.measurement_key() < earlier_end.measurement_key());
    assert!(earlier_end.measurement_key() < legacy_same_end.measurement_key());
    assert!(legacy_same_end.measurement_key() < wider_same_end.measurement_key());
    assert!(wider_same_end.measurement_key() < narrow_same_end_older_ret.measurement_key());
    assert!(
        narrow_same_end_older_ret.measurement_key() < narrow_same_end_newer_ret.measurement_key()
    );
    assert!(narrow_same_end_newer_ret.measurement_key() < legacy_newer_end.measurement_key());
}

#[test]
fn current_sources_only_run_is_adopted_with_start_and_retrieved_at() {
    let s = scope("wide", None);
    let sid = discovery::source_id(&s);
    let win = "2026-01-02T00:00:00Z/2026-01-02T01:00:00Z";
    let ret = "2026-01-02T01:05:00Z";

    let pack = Pack::new(
        env_id(),
        ret.into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                win,
                "prov:so",
            )],
            fields: vec![],
            values: vec![],
            provenance: vec![prov("prov:so", "complete", ret, win)],
            annotations: vec![],
        },
    )
    .unwrap();
    let request = make_request(
        "2026-01-02T00:00:00Z",
        "2026-01-02T01:00:00Z",
        DiscoveryDepth::SourcesOnly,
        vec![s],
        vec![],
    );
    let run = adopt_run(
        &request,
        &make_report(vec![], vec![], "complete"),
        &pack,
        &pack,
    );
    let cov = run
        .sources
        .get(&sid)
        .expect("current active sources-only run must still be credited");
    assert_eq!(cov.start.as_deref(), Some("2026-01-02T00:00:00Z"));
    assert_eq!(cov.end, "2026-01-02T01:00:00Z");
    assert_eq!(cov.retrieved_at.as_deref(), Some(ret));
    assert_eq!(cov.depth, DiscoveryDepth::SourcesOnly);
    assert_eq!(cov.listing, None);
    assert!(cov.fields.is_empty());
    assert_eq!(
        cov.measurement_key(),
        (
            Some(environment::parse_time("2026-01-02T01:00:00Z").unwrap()),
            Some(environment::parse_time("2026-01-02T00:00:00Z").unwrap()),
            Some(environment::parse_time(ret).unwrap()),
        )
    );
}

#[test]
fn legacy_native_coverage_without_start_or_retrieved_at_preserves_old_binding_bytes() {
    let dir = TempDir::new("legacy-binding");
    let s = scope("wide", None);
    let sid = discovery::source_id(&s);
    let pack = Pack::new(
        env_id(),
        "2026-01-02T01:05:00Z".into(),
        PackData {
            sources: vec![source_record(
                &sid,
                "wide",
                None,
                None,
                None,
                "observed-only",
                true,
                "2026-01-02T00:00:00Z/2026-01-02T01:00:00Z",
                "prov:legacy",
            )],
            fields: vec![],
            values: vec![],
            provenance: vec![prov(
                "prov:legacy",
                "complete",
                "2026-01-02T01:05:00Z",
                "2026-01-02T00:00:00Z/2026-01-02T01:00:00Z",
            )],
            annotations: vec![],
        },
    )
    .unwrap();
    let pack_path = dir.0.join("pack.json");
    fs::write(&pack_path, serde_json::to_vec(&pack).unwrap()).unwrap();

    // Build exact pre-change NativeCoverage struct bytes (no `start` or `retrieved_at` fields)
    // and compute the exact pre-change `binding_sha256` from those legacy serialized bytes.
    #[derive(serde::Serialize)]
    struct LegacyNativeCoverage {
        end: String,
        depth: DiscoveryDepth,
        listing: Option<bool>,
        fields: BTreeSet<String>,
        value_fields: BTreeSet<String>,
    }

    let proof_path = dir.0.join("proof.json").to_string_lossy().into_owned();
    let proof_sha256 = sha256_hex(b"legacy-proof-bytes");
    let run_id = sha256_hex(b"legacy-run-id");
    let after_relay = 0_usize;
    let legacy_cov = LegacyNativeCoverage {
        end: "2026-01-02T01:00:00Z".into(),
        depth: DiscoveryDepth::Full,
        listing: Some(true),
        fields: BTreeSet::from(["a".to_owned()]),
        value_fields: BTreeSet::new(),
    };
    let mut legacy_sources = BTreeMap::new();
    legacy_sources.insert(sid.clone(), legacy_cov);
    let old_binding_bytes = serde_json::to_vec(&(
        &proof_path,
        &proof_sha256,
        &run_id,
        after_relay,
        &legacy_sources,
    ))
    .unwrap();
    let old_binding_sha256 = sha256_hex(&old_binding_bytes);
    let legacy_cov_bytes = serde_json::to_vec(&legacy_sources[&sid]).unwrap();

    let legacy_run_json = json!({
        "path": proof_path,
        "proof_sha256": proof_sha256,
        "run_id": run_id,
        "after_relay": after_relay,
        "sources": legacy_sources,
        "binding_sha256": old_binding_sha256,
    });
    let legacy_run: NativeRun = serde_json::from_value(legacy_run_json).unwrap();
    let cov = &legacy_run.sources[&sid];
    assert_eq!(cov.start, None);
    assert_eq!(cov.retrieved_at, None);

    // Re-serializing the legacy coverage omits `start` and `retrieved_at`, preserving exact bytes.
    let reserialized_bytes = serde_json::to_vec(cov).unwrap();
    assert_eq!(reserialized_bytes, legacy_cov_bytes);

    let mut state = InventoryState::new("2026-01-02T01:05:00Z").unwrap();
    state.target = Some(ConfirmedTarget {
        environment: env_id(),
        scope: TargetScope::SelectedSources,
        context: "Legacy binding check".into(),
        confirmed_at: "2026-01-02T01:05:00Z".into(),
    });
    let pack_ref = PackReference {
        path: pack_path.to_string_lossy().into_owned(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: "2026-01-02T01:05:00Z".into(),
        discovery_run: None,
        pruned_at: None,
        cleanup_pending: false,
    };
    state.active_pack = Some(pack_ref.clone());
    state.packs.push(pack_ref);
    state.register_pack_sources(&pack).unwrap();
    state.native_runs.push(legacy_run);

    // Must validate cleanly with the legacy binding_sha256 intact!
    state.validate().unwrap();

    // Mutating `start` on a bound run must invalidate the binding.
    state.native_runs[0].sources.get_mut(&sid).unwrap().start = Some("2026-01-02T00:00:00Z".into());
    assert!(
        state.validate().is_err(),
        "mutating NativeCoverage.start without recomputing binding_sha256 must fail validation"
    );
}
