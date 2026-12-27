use cqlmatic::{
    app,
    contracts::*,
    discovery::{self, DiscoverRequest, FieldSelection},
    environment::{Pack, PackData},
};
use serde_json::{Value, json};

const W1_SOURCE: &str = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
const W1_FIELD: &str = "2026-01-01T23:45:00Z/2026-01-02T00:00:00Z";
const W2_SOURCE: &str = "2026-01-05T00:00:00Z/2026-01-06T00:00:00Z";
const W2_FIELD: &str = "2026-01-05T23:45:00Z/2026-01-06T00:00:00Z";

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

fn prov(id: &str, coverage: &str, retrieved_at: &str, window: Option<&str>) -> Value {
    let mut record = json!({
        "id": id,
        "source_type": "ngsiem-api",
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
    selectors: Value,
    provenance_ids: &[&str],
    window: Option<&str>,
    measured_fields: Option<&[&str]>,
) -> Value {
    let mut evidence = json!({ "observed": true });
    if let Some(window) = window {
        evidence["observation_window"] = json!(window);
    }
    if let Some(fields) = measured_fields {
        evidence["measured_fields"] = json!(fields);
    }
    json!({
        "id": id,
        "kind": "source",
        "name": id,
        "inventory_status": "observed-only",
        "selectors": selectors,
        "evidence": evidence,
        "provenance_ids": provenance_ids,
    })
}

fn negative_field(
    source_id: &str,
    path: &str,
    window: Option<&str>,
    provenance_ids: &[&str],
    refresh_status: Option<&str>,
) -> Value {
    let is_tag = path.starts_with('#');
    let clean = path.trim_start_matches('#');
    let mut record = json!({
        "id": discovery::field_id(source_id, clean, is_tag),
        "source_id": source_id,
        "path": clean,
        "data_type": "unknown",
        "is_tag": is_tag,
        "evidence_kind": "observed",
        "coverage": {"declared": false, "observed": false, "rate": 0.0},
        "provenance_ids": provenance_ids,
    });
    if let Some(window) = window {
        record["observation_window"] = json!(window);
    }
    if let Some(status) = refresh_status {
        record["refresh_status"] = json!(status);
    }
    record
}

fn positive_field(
    source_id: &str,
    path: &str,
    window: Option<&str>,
    provenance_ids: &[&str],
) -> Value {
    let is_tag = path.starts_with('#');
    let clean = path.trim_start_matches('#');
    let mut record = json!({
        "id": discovery::field_id(source_id, clean, is_tag),
        "source_id": source_id,
        "path": clean,
        "data_type": "string",
        "is_tag": is_tag,
        "evidence_kind": "observed",
        "coverage": {"declared": false, "observed": true, "rate": 1.0},
        "provenance_ids": provenance_ids,
    });
    if let Some(window) = window {
        record["observation_window"] = json!(window);
    }
    record
}

fn check(query: &str, pack: &Pack) -> Analysis {
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context::default(),
        },
        Some(pack),
    )
}

fn one_unmapped(result: &Analysis) -> &str {
    let found: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_UNMAPPED_FIELD" && d.severity == Severity::Warning)
        .map(|d| d.message.as_str())
        .collect();
    assert_eq!(found.len(), 1, "{:?}", result.diagnostics);
    found[0]
}

fn parse_and_validate_population_fields(message: &str) -> Vec<FieldSelection> {
    let (_, rest) = message
        .split_once("population_fields: ")
        .unwrap_or_else(|| panic!("expected population_fields JSON in: {message}"));
    let json_text = rest.trim_end_matches('.');
    let selections: Vec<FieldSelection> = serde_json::from_str(json_text)
        .unwrap_or_else(|err| panic!("invalid population_fields JSON `{json_text}`: {err}"));
    let sources: Vec<Scope> = selections.iter().map(|s| s.source.clone()).collect();
    let request: DiscoverRequest = serde_json::from_value(json!({
        "schema_version": 1,
        "environment": env_id(),
        "start": "2026-01-07T00:00:00Z",
        "end": "2026-01-08T00:00:00Z",
        "sources": sources,
        "population_fields": selections,
        "max_queries": 20,
        "max_seconds": 300
    }))
    .unwrap();
    discovery::validate_request(&request).unwrap_or_else(|err| {
        panic!("suggested population_fields failed offline validation: {err:?}")
    });
    selections
}

#[test]
fn relative_negative_reports_exact_window_marks_dates_unknown_and_offers_validated_refresh() {
    let alpha_scope = scope(Some("alpha_repo"), Some("alpha-json"));
    let aid = discovery::source_id(&alpha_scope);
    let pack = Pack::new(
        env_id(),
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources: vec![source_record(
                &aid,
                json!({"repo": "alpha_repo", "type": "alpha-json"}),
                &["prov:legacy"],
                None,
                None,
            )],
            fields: vec![
                positive_field(&aid, "src.ip", Some("7d"), &["prov:legacy"]),
                negative_field(&aid, "old.neg", Some("7d"), &["prov:legacy"], None),
                negative_field(&aid, "#old_tag", Some("7d"), &["prov:legacy"], None),
            ],
            provenance: vec![prov(
                "prov:legacy",
                "observed-only",
                "2026-01-01T00:00:00Z",
                None,
            )],
            ..PackData::default()
        },
    )
    .unwrap();

    let result = check(
        "#repo=alpha_repo #type=alpha-json | old.neg=* | #old_tag=* | count()",
        &pack,
    );
    assert_eq!(
        result.outcome,
        Outcome::NeedsFix,
        "{:?}",
        result.diagnostics
    );
    assert_eq!(result.exit_code(false), 1);
    let msg = one_unmapped(&result);
    assert!(msg.contains("during 7d"), "{msg}");
    assert!(
        msg.contains("relative window; absolute dates unknown"),
        "{msg}"
    );
    assert!(
        !msg.contains("2026-01-01"),
        "must not infer absolute dates: {msg}"
    );
    let selections = parse_and_validate_population_fields(msg);
    assert_eq!(selections.len(), 1);
    assert_eq!(selections[0].source, alpha_scope);
    assert_eq!(selections[0].fields, ["#old_tag", "old.neg"]);
}

#[test]
fn relative_negative_skipped_in_newer_run_names_both_windows_and_validates_refresh() {
    let alpha_scope = scope(Some("alpha_repo"), Some("alpha-json"));
    let aid = discovery::source_id(&alpha_scope);
    let pack = Pack::new(
        env_id(),
        "2026-01-06T00:06:00Z".into(),
        PackData {
            sources: vec![source_record(
                &aid,
                json!({"repo": "alpha_repo", "type": "alpha-json"}),
                &["prov:v2"],
                Some(W2_SOURCE),
                Some(&["src.ip"]),
            )],
            fields: vec![
                positive_field(&aid, "src.ip", Some(W2_FIELD), &["prov:p2"]),
                negative_field(&aid, "old.neg", Some("7d"), &["prov:legacy"], None),
            ],
            provenance: vec![
                prov("prov:legacy", "observed-only", "2026-01-01T00:00:00Z", None),
                prov(
                    "prov:v2",
                    "complete",
                    "2026-01-06T00:05:00Z",
                    Some(W2_SOURCE),
                ),
                prov(
                    "prov:p2",
                    "complete",
                    "2026-01-06T00:05:02Z",
                    Some(W2_FIELD),
                ),
            ],
            ..PackData::default()
        },
    )
    .unwrap();

    let result = check(
        "#repo=alpha_repo #type=alpha-json | old.neg=* | count()",
        &pack,
    );
    assert_eq!(result.outcome, Outcome::NeedsFix);
    let msg = one_unmapped(&result);
    assert!(msg.contains("during 7d"), "{msg}");
    assert!(
        msg.contains("relative window; absolute dates unknown"),
        "{msg}"
    );
    assert!(msg.contains("skipped in the newer run"), "{msg}");
    assert!(msg.contains(W2_SOURCE), "{msg}");
    let selections = parse_and_validate_population_fields(msg);
    assert_eq!(selections.len(), 1);
    assert_eq!(selections[0].source, alpha_scope);
    assert_eq!(selections[0].fields, ["old.neg"]);
}

#[test]
fn fresh_dated_zero_stays_quiet_about_refresh_while_stale_dated_and_undated_offer_refresh() {
    let alpha_scope = scope(Some("alpha_repo"), Some("alpha-json"));
    let aid = discovery::source_id(&alpha_scope);
    let pack = Pack::new(
        env_id(),
        "2026-01-02T00:06:00Z".into(),
        PackData {
            sources: vec![source_record(
                &aid,
                json!({"repo": "alpha_repo", "type": "alpha-json"}),
                &["prov:v1"],
                Some(W1_SOURCE),
                Some(&["fresh.zero"]),
            )],
            fields: vec![
                negative_field(&aid, "fresh.zero", Some(W1_FIELD), &["prov:p1"], None),
                negative_field(
                    &aid,
                    "stale.zero",
                    Some(W1_FIELD),
                    &["prov:p1"],
                    Some("not-reobserved"),
                ),
                negative_field(&aid, "undated.zero", None, &["prov:legacy"], None),
            ],
            provenance: vec![
                prov(
                    "prov:v1",
                    "complete",
                    "2026-01-02T00:05:00Z",
                    Some(W1_SOURCE),
                ),
                prov(
                    "prov:p1",
                    "complete",
                    "2026-01-02T00:05:02Z",
                    Some(W1_FIELD),
                ),
                prov("prov:legacy", "observed-only", "2026-01-01T00:00:00Z", None),
            ],
            ..PackData::default()
        },
    )
    .unwrap();

    // Fresh dated zero: blocking, reports dated window, quiet about refresh.
    let fresh = check(
        "#repo=alpha_repo #type=alpha-json | fresh.zero=* | count()",
        &pack,
    );
    assert_eq!(fresh.outcome, Outcome::NeedsFix);
    let fresh_msg = one_unmapped(&fresh);
    assert!(fresh_msg.contains(W1_FIELD), "{fresh_msg}");
    assert!(!fresh_msg.contains("Refresh"), "{fresh_msg}");
    assert!(!fresh_msg.contains("population_fields"), "{fresh_msg}");
    assert!(!fresh_msg.contains("Disambiguate"), "{fresh_msg}");

    // Stale / not-reobserved dated zero: blocking + validated refresh action.
    let stale = check(
        "#repo=alpha_repo #type=alpha-json | stale.zero=* | count()",
        &pack,
    );
    assert_eq!(stale.outcome, Outcome::NeedsFix);
    let stale_msg = one_unmapped(&stale);
    assert!(stale_msg.contains(W1_FIELD), "{stale_msg}");
    assert!(
        stale_msg.contains("stale or not re-observed"),
        "{stale_msg}"
    );
    let stale_sel = parse_and_validate_population_fields(stale_msg);
    assert_eq!(stale_sel[0].fields, ["stale.zero"]);

    // Undated zero: blocking, marks dates unknown, validated refresh action.
    let undated = check(
        "#repo=alpha_repo #type=alpha-json | undated.zero=* | count()",
        &pack,
    );
    assert_eq!(undated.outcome, Outcome::NeedsFix);
    let undated_msg = one_unmapped(&undated);
    assert!(
        undated_msg.contains("absolute dates unknown"),
        "{undated_msg}"
    );
    let undated_sel = parse_and_validate_population_fields(undated_msg);
    assert_eq!(undated_sel[0].fields, ["undated.zero"]);
}

#[test]
fn ambiguous_or_insufficient_scope_requires_disambiguation_instead_of_emitting_population_fields() {
    let a1 = discovery::source_id(&scope(Some("alpha_repo"), Some("alpha-json")));
    let a2 = discovery::source_id(&scope(Some("alpha_repo"), Some("alpha-csv")));

    // 1. Ambiguous multi-source negative: #repo=alpha_repo matches two typed sources, both 7d negative.
    let multi_pack = Pack::new(
        env_id(),
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources: vec![
                source_record(
                    &a1,
                    json!({"repo": "alpha_repo", "type": "alpha-json"}),
                    &["prov:legacy"],
                    None,
                    None,
                ),
                source_record(
                    &a2,
                    json!({"repo": "alpha_repo", "type": "alpha-csv"}),
                    &["prov:legacy"],
                    None,
                    None,
                ),
            ],
            fields: vec![
                negative_field(&a1, "old.neg", Some("7d"), &["prov:legacy"], None),
                negative_field(&a2, "old.neg", Some("7d"), &["prov:legacy"], None),
            ],
            provenance: vec![prov(
                "prov:legacy",
                "observed-only",
                "2026-01-01T00:00:00Z",
                None,
            )],
            ..PackData::default()
        },
    )
    .unwrap();

    for query in [
        "#repo=alpha_repo | old.neg=* | count()",
        "old.neg=* | count()",
    ] {
        let amb = check(query, &multi_pack);
        assert_eq!(amb.outcome, Outcome::NeedsFix, "{query}: {amb:?}");
        let msg = one_unmapped(&amb);
        assert!(msg.contains("during 7d"), "{query}: {msg}");
        assert!(
            msg.contains("relative window; absolute dates unknown"),
            "{query}: {msg}"
        );
        assert!(msg.contains("Disambiguate"), "{query}: {msg}");
        assert!(!msg.contains("population_fields: ["), "{query}: {msg}");
    }

    // Disambiguating with #type=alpha-json unlocks the validated scoped population_fields request.
    let disambiguated = check(
        "#repo=alpha_repo #type=alpha-json | old.neg=* | count()",
        &multi_pack,
    );
    assert_eq!(disambiguated.outcome, Outcome::NeedsFix);
    let dis_msg = one_unmapped(&disambiguated);
    let sel = parse_and_validate_population_fields(dis_msg);
    assert_eq!(sel.len(), 1);
    assert_eq!(sel[0].source, scope(Some("alpha_repo"), Some("alpha-json")));

    // 2. Insufficient scope: selectorless source or restricted event_family/sourcetype requires disambiguation.
    for (label, selectors, query) in [
        ("selectorless", Value::Null, "old.neg=* | count()"),
        (
            "restricted-event-family",
            json!({"repo": "alpha_repo", "event_family": "ProcessEvent"}),
            "#repo=alpha_repo | old.neg=* | count()",
        ),
        (
            "restricted-sourcetype",
            json!({"repo": "alpha_repo", "type": "alpha-json", "sourcetype": "custom:st"}),
            "#repo=alpha_repo #type=alpha-json | old.neg=* | count()",
        ),
    ] {
        let restricted_pack = Pack::new(
            env_id(),
            "2026-01-02T00:00:00Z".into(),
            PackData {
                sources: vec![source_record(
                    "env:source:restricted",
                    selectors,
                    &["prov:legacy"],
                    None,
                    None,
                )],
                fields: vec![negative_field(
                    "env:source:restricted",
                    "old.neg",
                    Some("7d"),
                    &["prov:legacy"],
                    None,
                )],
                provenance: vec![prov(
                    "prov:legacy",
                    "observed-only",
                    "2026-01-01T00:00:00Z",
                    None,
                )],
                ..PackData::default()
            },
        )
        .unwrap();
        let res = check(query, &restricted_pack);
        assert_eq!(res.outcome, Outcome::NeedsFix, "{label}: {res:?}");
        let msg = one_unmapped(&res);
        assert!(msg.contains("during 7d"), "{label}: {msg}");
        assert!(msg.contains("Disambiguate"), "{label}: {msg}");
        assert!(!msg.contains("population_fields: ["), "{label}: {msg}");
    }
}
