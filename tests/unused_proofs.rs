//! A map that is refreshed again and again keeps the proofs that something uses, not those of
//! every run before.
use cqlmatic::{
    app,
    contracts::{CheckRequest, Context, Scope},
    discovery,
    environment::{self, Pack, PackData},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// The ID that a relayed run gives to the proof of one search.
fn proof_id(repo: &str, day: u32, kind: &str) -> String {
    let scope = Scope {
        repo: Some(repo.into()),
        type_: None,
        event: None,
    };
    let source = discovery::source_id(&scope);
    let source = source.trim_start_matches("env:repo:");
    format!("prov:mcp:202601{:02}T000500Z:{source}:{kind}:1", day + 1)
}

fn proof(repo: &str, day: u32, kind: &str, coverage: &str) -> Value {
    json!({"id": proof_id(repo, day, kind), "source_type": "mcp-observation",
        "canonical_source": "CrowdStrike Falcon MCP falcon_search_ngsiem (agent-relayed)",
        "retrieved_at": format!("2026-01-{:02}T00:05:00Z", day + 1), "redaction_status": "none",
        "coverage_status": coverage, "observation_window": window(day)})
}

fn window(day: u32) -> String {
    format!(
        "2026-01-{day:02}T00:00:00Z/2026-01-{:02}T00:00:00Z",
        day + 1
    )
}

/// One source, measured on one day in January 2026. The source names the proof of its volume and
/// the field that of its population. Nothing names the tag batch and the field listing.
fn run(repo: &str, day: u32, listing: Option<&str>) -> Pack {
    let source = proof_id(repo, day, "volume");
    let source_id = format!("env:repo:{}", source.split(':').nth(3).unwrap());
    let mut proofs = vec![
        proof(repo, day, "volume", "observed-only"),
        proof(repo, day, "tag-batch", "observed-only"),
        proof(repo, day, "population", "observed-only"),
    ];
    proofs.extend(listing.map(|coverage| proof(repo, day, "fieldset", coverage)));
    let data = PackData {
        sources: vec![json!({"id": source_id, "kind": "repo", "name": repo,
            "inventory_status": "observed-only", "selectors": {"repo": repo},
            "evidence": {"observed": true, "observation_window": window(day),
                "measured_fields": ["user"]},
            "provenance_ids": [source]})],
        fields: vec![
            json!({"id": format!("env:field:{repo}:user"), "source_id": source_id,
            "path": "user", "data_type": "unknown", "is_tag": false, "evidence_kind": "observed",
            "observation_window": window(day), "coverage": {"observed": true, "rate": 1.0},
            "provenance_ids": [proof_id(repo, day, "population")]}),
        ],
        provenance: proofs,
        ..PackData::default()
    };
    pack(day, data)
}

fn pack(day: u32, data: PackData) -> Pack {
    let environment = json!({"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"});
    let environment = serde_json::from_value(environment).unwrap();
    let created = format!("2026-01-{:02}T00:06:00Z", day + 1);
    Pack::new(environment, created, data).unwrap()
}

/// The proofs of searches, without the records that name the merged snapshots.
fn proofs(pack: &Pack) -> BTreeSet<String> {
    let records = pack.data.provenance.iter();
    records
        .filter(|record| record["source_type"] == "mcp-observation")
        .map(|record| record["id"].as_str().unwrap().to_owned())
        .collect()
}

fn ids(repo: &str, day: u32, kinds: &[&str]) -> BTreeSet<String> {
    kinds.iter().map(|kind| proof_id(repo, day, kind)).collect()
}

fn codes(pack: &Pack, query: &str) -> BTreeSet<String> {
    let request = CheckRequest {
        parameters: Default::default(),
        schema_version: 1,
        id: None,
        query: query.into(),
        context: Context::default(),
    };
    let checked = app::check(request, Some(pack));
    checked.diagnostics.into_iter().map(|d| d.code).collect()
}

const USED: &[&str] = &["volume", "population", "fieldset"];

#[test]
fn a_refreshed_map_drops_the_proofs_of_earlier_runs() {
    let mut merged = run("alpha", 1, Some("observed-only"));
    let mut updated = merged.clone();
    for day in 2..7 {
        let new = run("alpha", day, Some("observed-only"));
        merged = environment::merge(&merged, &new).unwrap();
        assert_eq!(proofs(&merged), ids("alpha", day, USED), "day {day}");
        updated = environment::import_update(&updated, &new, &BTreeSet::new())
            .unwrap()
            .pack;
        assert_eq!(proofs(&updated), ids("alpha", day, USED), "day {day}");
    }
}

#[test]
fn a_refreshed_map_keeps_the_proofs_of_other_sources_and_of_older_values() {
    let mut old = run("alpha", 1, None).data;
    old.provenance
        .push(proof("alpha", 1, "value-facet", "observed-only"));
    old.values.push(
        json!({"id": "env:value:user", "field_id": "env:field:alpha:user",
        "value": "a", "value_kind": "sample", "vocabulary": "sampled",
        "evidence_kind": "observed", "provenance_ids": [proof_id("alpha", 1, "value-facet")]}),
    );
    let old = pack(1, old);
    let map = environment::merge(&old, &run("beta", 2, None)).unwrap();
    let map = environment::merge(&map, &run("alpha", 3, None)).unwrap();
    let mut expected = ids("alpha", 3, &["volume", "population"]);
    expected.extend(ids("alpha", 1, &["value-facet"]));
    expected.extend(ids("beta", 2, &["volume", "population"]));
    assert_eq!(proofs(&map), expected);
}

#[test]
fn proofs_that_discovery_did_not_write_stay_in_the_map() {
    let mut old = run("alpha", 1, None).data;
    let mut foreign = proof("alpha", 1, "volume", "observed-only");
    foreign["id"] = json!("prov:mcp:kept-by-hand");
    let mut other = proof("alpha", 1, "population", "observed-only");
    other["canonical_source"] = json!("Synthetic export");
    other["id"] = json!(proof_id("alpha", 1, "export"));
    let mut manual = proof("alpha", 1, "note", "observed-only");
    manual["source_type"] = json!("manual-curation");
    old.provenance
        .extend([foreign.clone(), other.clone(), manual.clone()]);
    let merged = environment::merge(&pack(1, old), &run("alpha", 2, None)).unwrap();
    assert!(merged.data.provenance.contains(&foreign));
    assert!(merged.data.provenance.contains(&other));
    assert!(merged.data.provenance.contains(&manual));
}

#[test]
fn the_latest_field_listing_stays_because_a_check_reads_it() {
    let query = "#repo=alpha | other=* | count()";
    let old = run("alpha", 1, Some("partial"));
    assert!(codes(&old, query).contains("CQL_INCOMPLETE_MAP"));
    // This run listed no names, so the names that the first listing left out are still unknown.
    let map = environment::merge(&old, &run("alpha", 2, None)).unwrap();
    assert!(proofs(&map).contains(&proof_id("alpha", 1, "fieldset")));
    assert_eq!(codes(&map, query), codes(&old, query));
    let map = environment::merge(&map, &run("alpha", 3, Some("partial"))).unwrap();
    assert_eq!(proofs(&map), ids("alpha", 3, USED));
    assert_eq!(codes(&map, query), codes(&old, query));
    // A later complete listing ends the doubt.
    let map = environment::merge(&map, &run("alpha", 4, Some("observed-only"))).unwrap();
    assert!(codes(&map, query).contains("CQL_UNMAPPED_FIELD"));
}

#[test]
fn the_count_of_the_latest_listing_stays_because_a_check_compares_their_windows() {
    let query = "#repo=alpha | other=* | count()";
    // The first run counts a day and lists only the names of its last 15 minutes.
    let mut first = run("alpha", 1, Some("observed-only")).data;
    let listing = first.provenance.last_mut().unwrap();
    listing["observation_window"] = json!("2026-01-01T23:45:00Z/2026-01-02T00:00:00Z");
    let first = pack(1, first);
    assert!(!codes(&first, query).contains("CQL_UNMAPPED_FIELD"));
    // The next run counts ten minutes and lists nothing.
    let next = serde_json::to_string(&run("alpha", 2, None).data).unwrap();
    let next = next.replace(&window(2), "2026-01-02T23:50:00Z/2026-01-03T00:00:00Z");
    let next = pack(2, serde_json::from_str(&next).unwrap());
    let map = environment::merge(&first, &next).unwrap();
    let mut expected = ids("alpha", 2, &["volume", "population"]);
    expected.extend(ids("alpha", 1, &["volume", "fieldset"]));
    assert_eq!(proofs(&map), expected);
    assert_eq!(codes(&map, query), codes(&first, query));
}

#[test]
fn a_pack_whose_unused_proofs_were_dropped_is_still_known() {
    let first = run("alpha", 1, Some("observed-only"));
    let map = environment::merge(&first, &run("beta", 2, None)).unwrap();
    assert!(!proofs(&map).contains(&proof_id("alpha", 1, "tag-batch")));
    let again = environment::import_history(&map, &first).unwrap();
    assert_eq!(again.content_digest, map.content_digest);
    let again = environment::import_update(&map, &first, &BTreeSet::new()).unwrap();
    assert_eq!(again.pack.content_digest, map.content_digest);

    // A listing that the map does not have is news.
    let mut listed = first.data.clone();
    listed
        .provenance
        .push(proof("alpha", 2, "fieldset", "partial"));
    let more = environment::import_history(&map, &pack(1, listed)).unwrap();
    assert!(proofs(&more).contains(&proof_id("alpha", 2, "fieldset")));
}

#[test]
fn an_appended_pack_of_another_source_arrives_whole() {
    let (map, new) = (run("alpha", 1, None), run("beta", 2, Some("partial")));
    let merged = environment::import_history(&map, &new).unwrap();
    let both = [map.data.provenance, new.data.provenance].concat();
    assert_eq!(merged.data.provenance, both);
}

#[test]
fn the_proofs_of_searches_through_the_api_are_dropped_like_relayed_ones() {
    let api = |day: u32| {
        let mut data =
            serde_json::to_string(&run("alpha", day, Some("observed-only")).data).unwrap();
        for (relayed, direct) in [
            ("prov:mcp:", "prov:api:"),
            ("\"mcp-observation\"", "\"ngsiem-api\""),
            (
                "CrowdStrike Falcon MCP falcon_search_ngsiem (agent-relayed)",
                "Falcon NG-SIEM search API",
            ),
        ] {
            assert!(data.contains(relayed));
            data = data.replace(relayed, direct);
        }
        pack(day, serde_json::from_str(&data).unwrap())
    };
    let mut merged = api(1);
    for day in 2..5 {
        merged = environment::merge(&merged, &api(day)).unwrap();
        let records = merged.data.provenance.iter();
        let kept: BTreeSet<_> = records
            .filter(|record| record["source_type"] == "ngsiem-api")
            .map(|record| {
                record["id"]
                    .as_str()
                    .unwrap()
                    .replace("prov:api:", "prov:mcp:")
            })
            .collect();
        assert_eq!(kept, ids("alpha", day, USED), "day {day}");
    }
}

#[test]
fn a_later_listing_does_not_replace_one_that_says_something_else() {
    let query = "#repo=alpha | other=* | count()";
    // A cut-off listing leaves names unknown until a complete one is newer. Both stay, so that a
    // check can compare them.
    let map = environment::merge(
        &run("alpha", 1, Some("observed-only")),
        &run("alpha", 2, Some("partial")),
    )
    .unwrap();
    let mut both = ids("alpha", 2, USED);
    both.extend(ids("alpha", 1, &["fieldset"]));
    assert_eq!(proofs(&map), both);
    assert!(codes(&map, query).contains("CQL_INCOMPLETE_MAP"));

    // The listing of one record kind does not say which names the source has.
    let mut kind = run("alpha", 2, None).data;
    kind.provenance
        .push(proof("alpha", 2, "kind-fieldset", "partial"));
    let map = environment::merge(&run("alpha", 1, Some("partial")), &pack(2, kind)).unwrap();
    let mut both = ids("alpha", 2, &["volume", "population", "kind-fieldset"]);
    both.extend(ids("alpha", 1, &["volume", "fieldset"]));
    assert_eq!(proofs(&map), both);
}
