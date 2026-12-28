//! A field of an older run that the newest complete field listing no longer has.
use cqlmatic::{app, contracts::*, discovery, environment::*};
use serde_json::json;

const OLD: &str = "2026-01-02T23:45:00Z/2026-01-03T00:00:00Z";
const NEW: &str = "2026-01-09T23:45:00Z/2026-01-10T00:00:00Z";
const QUERY: &str = "#repo=synthetic_fw #type=example-firewall | event.outcome=failure | count()";

fn scope(type_: &str) -> Scope {
    Scope {
        repo: Some("synthetic_fw".into()),
        type_: Some(type_.into()),
        event: None,
    }
}

/// The map of one source after a run over `OLD` and one over `NEW`. Each field is its name, the
/// window it was last measured in and whether it was seen there.
fn map(type_: &str, fields: &[(&str, &str, bool)], newest_listing: &str) -> PackData {
    let id = discovery::source_id(&scope(type_));
    let key = id.trim_start_matches("env:repo:");
    let proof = |kind: &str, window: &str, coverage: &str| {
        let end = window.split_once('/').unwrap().1;
        let day = end[..10].replace('-', "");
        json!({
            "id": format!("prov:mcp:{day}T010000Z:{key}:{kind}:1"), "source_type": "mcp-observation",
            "canonical_source": "Synthetic run", "retrieved_at": format!("{}T01:00:00Z", &end[..10]),
            "redaction_status": "none", "coverage_status": coverage, "observation_window": window
        })
    };
    let mut provenance = Vec::new();
    for window in [OLD, NEW] {
        let listing = if window == NEW {
            newest_listing
        } else {
            "observed-only"
        };
        provenance.push(proof("volume-dataset", window, "observed-only"));
        provenance.push(proof("fieldset", window, listing));
        provenance.push(proof("population", window, "observed-only"));
    }
    let run = |kind: &str, window: &str| proof(kind, window, "")["id"].clone();
    PackData {
        sources: vec![json!({
            "id": id, "kind": "repo", "name": type_, "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_fw", "type": type_},
            "evidence": {"observed": true, "observation_window": NEW},
            "provenance_ids": [run("volume-dataset", NEW)]
        })],
        fields: fields
            .iter()
            .map(|(name, window, seen)| {
                json!({
                    "id": format!("env:field:{key}:{name}"), "source_id": id,
                    "path": name.trim_start_matches('#'), "is_tag": name.starts_with('#'),
                    "data_type": "unknown", "evidence_kind": "observed",
                    "observation_window": window, "coverage": {"observed": seen},
                    "provenance_ids": [run("population", window)]
                })
            })
            .collect(),
        provenance,
        ..PackData::default()
    }
}

fn join(maps: impl IntoIterator<Item = PackData>) -> PackData {
    let mut all = PackData::default();
    for map in maps {
        all.sources.extend(map.sources);
        all.fields.extend(map.fields);
        all.provenance.extend(map.provenance);
    }
    all
}

fn check(query: &str, data: PackData, strict: bool) -> Analysis {
    let environment = EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    };
    let pack = Pack::new(environment, "2026-01-11T00:00:00Z".into(), data).unwrap();
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed: strict,
                ..Context::default()
            },
        },
        Some(&pack),
    )
}

fn notes(result: &Analysis) -> Vec<&str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_INCOMPLETE_MAP")
        .map(|d| d.message.as_str())
        .collect()
}

const CURRENT: [(&str, &str, bool); 3] = [
    ("user.name", NEW, true),
    ("source.ip", NEW, true),
    ("event.action", NEW, true),
];

fn with(fields: &[(&'static str, &'static str, bool)]) -> Vec<(&'static str, &'static str, bool)> {
    CURRENT.iter().chain(fields).copied().collect()
}

#[test]
fn a_field_that_became_a_tag_is_reported_with_both_windows_and_its_present_form() {
    let fields = with(&[("event.outcome", OLD, true), ("#event.outcome", NEW, true)]);
    for strict in [false, true] {
        let result = check(
            QUERY,
            map("example-firewall", &fields, "observed-only"),
            strict,
        );
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        let notes = notes(&result);
        assert_eq!(notes.len(), 1, "strict={strict}: {:?}", result.diagnostics);
        for part in ["event.outcome", OLD, NEW, "`#event.outcome`"] {
            assert!(notes[0].contains(part), "{part}: {}", notes[0]);
        }
    }
}

#[test]
fn a_retired_field_without_another_form_is_reported_with_a_search_that_tells() {
    let fields = with(&[("event.outcome", OLD, true)]);
    let result = check(
        QUERY,
        map("example-firewall", &fields, "observed-only"),
        false,
    );
    assert_eq!(result.outcome, Outcome::Ready);
    let notes = notes(&result);
    assert_eq!(notes.len(), 1, "{:?}", result.diagnostics);
    assert!(!notes[0].contains("#event.outcome"), "{}", notes[0]);
    let search = "`#repo=synthetic_fw #type=example-firewall event.outcome=* | count()`";
    assert!(notes[0].contains(search), "{}", notes[0]);
    // A refresh of chosen fields leaves the same map, so the note must not call the field missing.
    let both = "Either that run did not measure it, or newer events no longer carry it";
    assert!(notes[0].contains(both), "{}", notes[0]);
}

#[test]
fn a_field_with_current_or_unclear_evidence_is_not_reported() {
    let retired = [("event.outcome", OLD, true)];
    // The newest run saw it.
    let seen = with(&[("event.outcome", NEW, true)]);
    // The newest listing was cut off, so it does not show what is missing.
    let cut = map("example-firewall", &with(&retired), "partial");
    // The newest run measured only a few names, so that most fields kept their older window.
    let mut batch: Vec<_> = CURRENT
        .iter()
        .map(|(name, _, seen)| (*name, OLD, *seen))
        .collect();
    batch.extend([("event.outcome", OLD, true), ("event.reason", NEW, true)]);
    let two = |fields: &[_]| {
        join([
            map("example-firewall", &with(&retired), "observed-only"),
            map("example-web", fields, "observed-only"),
        ])
    };
    let across = "#repo=synthetic_fw event.outcome=failure | count()";
    for (name, query, data) in [
        (
            "seen",
            QUERY,
            map("example-firewall", &seen, "observed-only"),
        ),
        ("cut", QUERY, cut),
        (
            "batch",
            QUERY,
            map("example-firewall", &batch, "observed-only"),
        ),
        ("other source", across, two(&seen)),
    ] {
        let result = check(query, data, false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{name}: {:?}",
            result.diagnostics
        );
        assert!(notes(&result).is_empty(), "{name}: {:?}", notes(&result));
    }
    // Retired in every selected source.
    let result = check(across, two(&with(&retired)), false);
    assert_eq!(notes(&result).len(), 1, "{:?}", result.diagnostics);
}

#[test]
fn a_capped_listing_keeps_older_fields_quiet() {
    let names: Vec<_> = (0..35).map(|index| format!("part.f{index:03}")).collect();
    let fields: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(index, name)| (name.as_str(), if index < 20 { NEW } else { OLD }, true))
        .collect();
    let setup = || {
        let mut data = map("example-firewall", &fields, "observed-only");
        data.sources[0]["evidence"]["measured_fields"] = json!(names[..20]);
        data
    };
    for (first_documented, requested) in [(20, 34), (21, 20), (35, 34)] {
        let mut data = setup();
        for record in &mut data.fields[first_documented..] {
            record["evidence_kind"] = json!("documented");
            record["coverage"]["observed"] = serde_json::Value::Null;
            let proof = record["provenance_ids"][0].as_str().unwrap();
            record["provenance_ids"][0] = json!(proof.replace(":population:", ":fieldset:"));
        }
        let query = format!(
            "#repo=synthetic_fw #type=example-firewall {}=* | count()",
            names[requested]
        );
        for strict in [false, true] {
            let result = check(&query, data.clone(), strict);
            assert!(notes(&result).is_empty(), "{query}: {:?}", notes(&result));
        }
    }

    let mut documentation = map(
        "example-firewall",
        &with(&[("event.outcome", OLD, true)]),
        "observed-only",
    );
    let documented = documentation.fields.last_mut().unwrap();
    documented["evidence_kind"] = json!("documented");
    documented["coverage"]["observed"] = serde_json::Value::Null;
    let result = check(QUERY, documentation, false);
    assert!(notes(&result).is_empty(), "{:?}", notes(&result));
}

#[test]
fn fields_retired_together_share_one_note() {
    let fields = with(&[("event.outcome", OLD, true), ("event.reason", OLD, true)]);
    let query = "#repo=synthetic_fw #type=example-firewall | event.outcome=failure | groupBy(event.reason, limit=max)";
    let result = check(
        query,
        map("example-firewall", &fields, "observed-only"),
        false,
    );
    let notes = notes(&result);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].contains("event.outcome, event.reason were"),
        "{}",
        notes[0]
    );
}

#[test]
fn a_query_that_reads_only_current_fields_gets_no_note() {
    let fields = with(&[("event.outcome", OLD, true)]);
    let query = "#repo=synthetic_fw #type=example-firewall | user.name=* | count()";
    let result = check(
        query,
        map("example-firewall", &fields, "observed-only"),
        true,
    );
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert!(notes(&result).is_empty());
}
