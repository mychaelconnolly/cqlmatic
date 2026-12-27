//! A source without a record in the map that the inventory has already counted or searched.
use cqlmatic::{
    app::{self, GroundingEvidence},
    contracts::*,
    discovery,
    environment::{Pack, PackData},
    inventory::{
        InventorySource, InventoryState, QueryObservation, QueryResultAssertion, TargetScope,
    },
};
use serde_json::json;

const QUERY: &str =
    "#repo=synthetic_fw #type=example-web | url.path=* | groupBy(url.path, limit=max)";

fn environment() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    }
}

fn scope(type_: &str) -> Scope {
    Scope {
        repo: Some("synthetic_fw".into()),
        type_: Some(type_.into()),
        event: None,
    }
}

/// A map that has only the type `example-firewall`.
fn map() -> Pack {
    let id = discovery::source_id(&scope("example-firewall"));
    let window = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
    let data = PackData {
        sources: vec![json!({
            "id": id, "kind": "repo", "name": "example-firewall", "inventory_status": "observed-only",
            "selectors": {"repo": "synthetic_fw", "type": "example-firewall"},
            "evidence": {"observed": true, "observation_window": window}, "provenance_ids": ["prov:run"]
        })],
        fields: vec![json!({
            "id": "env:field:synthetic:user.name", "source_id": id, "path": "user.name", "is_tag": false,
            "data_type": "string", "evidence_kind": "observed", "coverage": {"observed": true},
            "observation_window": window, "provenance_ids": ["prov:run"]
        })],
        provenance: vec![json!({
            "id": "prov:run", "source_type": "ngsiem-api", "canonical_source": "Synthetic run",
            "retrieved_at": "2026-01-02T01:00:00Z", "redaction_status": "none",
            "coverage_status": "complete", "observation_window": window
        })],
        ..PackData::default()
    };
    Pack::new(environment(), "2026-01-03T00:00:00Z".into(), data).unwrap()
}

/// An inventory for the map that has counted this many events of `example-web`.
fn inventory(events: Option<u64>, expected: bool) -> InventoryState {
    const NOW: &str = "2026-01-04T00:00:00Z";
    let mut sources = vec![scope("example-firewall")];
    sources.extend(expected.then(|| scope("example-web")));
    let mut state = InventoryState::new(NOW).unwrap();
    let context = "Synthetic target".into();
    state
        .confirm(
            environment(),
            TargetScope::SelectedSources,
            context,
            sources,
            NOW,
        )
        .unwrap();
    let id = discovery::source_id(&scope("example-web"));
    if let Some(source) = state.sources.iter_mut().find(|source| source.id == id) {
        source.scouted_events = events;
    } else {
        state.sources.push(InventorySource {
            id,
            selectors: scope("example-web"),
            scouted_events: events,
            last_event: None,
            expected,
            review: None,
            binding: None,
        });
    }
    state
}

fn saved_search() -> QueryObservation {
    QueryObservation::from_result(
        br##"#repo="synthetic_fw" #type="example-web" | select([url.path]) | head(5)"##,
        br#"{"result":[{"url.path":"/a"}]}"#,
        environment(),
        scope("example-web"),
        "2026-01-04T00:00:00Z".into(),
        "2026-01-05T00:00:00Z".into(),
        "2026-01-05T01:00:00Z".into(),
        QueryResultAssertion::ExactQueryResultTargetWindow,
        std::env::temp_dir()
            .join("synthetic-saved-search.json")
            .to_string_lossy()
            .into_owned(),
    )
    .unwrap()
}

fn check(
    query: &str,
    strict: bool,
    inventory: &InventoryState,
    saved: &[QueryObservation],
) -> Analysis {
    let map = map();
    app::check_with_evidence(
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
        Some(&map),
        Some(GroundingEvidence {
            environment: &environment(),
            active_pack: Some(&map),
            query_observations: saved,
            captured_observations: &[],
            capabilities: None,
            inventory: Some(inventory),
        }),
    )
}

fn messages<'a>(result: &'a Analysis, code: &str) -> Vec<&'a str> {
    let found = result.diagnostics.iter().filter(|d| d.code == code);
    found.map(|d| d.message.as_str()).collect()
}

#[test]
fn a_counted_source_gets_a_note_with_the_next_step_and_no_spelling_advice() {
    let id = discovery::source_id(&scope("example-web"));
    for expected in [false, true] {
        let result = check(QUERY, false, &inventory(Some(25), expected), &[]);
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        assert!(messages(&result, "CQL_UNMAPPED_SOURCE").is_empty());
        let notes = messages(&result, "CQL_INCOMPLETE_MAP");
        assert_eq!(notes.len(), 1, "{notes:?}");
        for part in ["#type=example-web", "25 events", "prepare-discovery", &id] {
            assert!(notes[0].contains(part), "{part}: {}", notes[0]);
        }
        for wrong in ["spelling", "scout again"] {
            assert!(!notes[0].contains(wrong), "{wrong}: {}", notes[0]);
        }
        assert_eq!(
            notes[0].contains("confirm-target"),
            !expected,
            "{}",
            notes[0]
        );
    }
}

#[test]
fn a_query_on_the_repository_alone_is_known_too() {
    let mut other = inventory(Some(25), true);
    let source = other.sources.last_mut().unwrap();
    source.selectors.repo = Some("synthetic_vpn".into());
    source.id = discovery::source_id(&source.selectors);
    let result = check("#repo=synthetic_vpn | count()", false, &other, &[]);
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert_eq!(messages(&result, "CQL_INCOMPLETE_MAP").len(), 1);
}

#[test]
fn a_saved_search_with_rows_makes_the_source_known_and_grounds_a_strict_check() {
    let uncounted = inventory(None, false);
    for strict in [false, true] {
        let result = check(QUERY, strict, &uncounted, &[saved_search()]);
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        let notes = messages(&result, "CQL_INCOMPLETE_MAP");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("saved search"), "{}", notes[0]);
        assert!(
            notes[0].contains("2026-01-04T00:00:00Z/2026-01-05T00:00:00Z"),
            "{}",
            notes[0]
        );
    }
}

#[test]
fn a_strict_check_of_a_counted_source_still_needs_its_fields() {
    let result = check(QUERY, true, &inventory(Some(25), true), &[]);
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(messages(&result, "CQL_UNMAPPED_SOURCE").is_empty());
}

#[test]
fn a_source_without_counted_events_is_still_a_possible_misspelling() {
    for events in [None, Some(0)] {
        let result = check(QUERY, false, &inventory(events, false), &[]);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{events:?}");
        assert_eq!(messages(&result, "CQL_UNMAPPED_SOURCE").len(), 1);
    }
    let misspelled = QUERY.replace("example-web", "example-wbe");
    let result = check(
        &misspelled,
        false,
        &inventory(Some(25), true),
        &[saved_search()],
    );
    assert_eq!(result.outcome, Outcome::NeedsFix);
}
