//! Adding results to a large map takes time in proportion to the size of the map and the results.
//! It took close to a minute when every field searched the whole map again.
use cqlmatic::{
    environment::{self, Pack, PackData},
    storage,
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, ops::Range, time::Instant};

const SOURCES: usize = 30;
const FIELDS: usize = 400;

/// Sources measured on one day in January 2026, each with `FIELDS` fields. Every field has a value,
/// and every two fields share a proof.
fn map(sources: Range<usize>, day: u32) -> Pack {
    let next = day + 1;
    let window = window(day);
    let mut data = PackData::default();
    for source in sources {
        let source_id = format!("env:repo:{source}");
        let proof = |field: usize| format!("prov:mcp:{day}:{source}:{}", field / 2);
        for field in (0..FIELDS).step_by(2) {
            let record = json!({"id": proof(field), "source_type": "mcp-observation",
                "canonical_source": "CrowdStrike Falcon MCP falcon_search_ngsiem (agent-relayed)",
                "retrieved_at": format!("2026-01-{next:02}T01:00:00Z"), "redaction_status": "none",
                "coverage_status": "observed-only", "observation_window": window});
            data.provenance.push(record);
        }
        let record = json!({"id": source_id, "kind": "repo", "name": source_id,
            "inventory_status": "observed-only", "selectors": {"repo": source_id},
            "evidence": {"declared": false, "observed": true, "observation_window": window},
            "provenance_ids": [proof(0)]});
        data.sources.push(record);
        for field in 0..FIELDS {
            let field_id = format!("env:field:{source}:{field}");
            let value = json!({"id": format!("env:value:{source}:{field}"), "field_id": field_id,
                "value": "a", "value_kind": "sample", "vocabulary": "sampled",
                "evidence_kind": "observed", "provenance_ids": [proof(field)]});
            data.values.push(value);
            let record = json!({"id": field_id, "source_id": source_id,
                "path": format!("Vendor.field{field}"), "is_tag": false, "data_type": "unknown",
                "evidence_kind": "observed", "observation_window": window,
                "coverage": {"observed": true, "rate": 0.5}, "provenance_ids": [proof(field)]});
            data.fields.push(record);
        }
    }
    let environment = json!({"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"});
    let environment = serde_json::from_value(environment).unwrap();
    Pack::new(environment, format!("2026-01-{next:02}T02:00:00Z"), data).unwrap()
}

fn window(day: u32) -> String {
    let next = day + 1;
    format!("2026-01-{day:02}T00:00:00Z/2026-01-{next:02}T00:00:00Z")
}

/// Adding results takes 5 to 15 times as long as one check of the finished map, on any machine. A
/// search of the map for each field takes it far past 25. A busy machine gets three attempts.
fn quickly(add: impl Fn() -> Pack) -> Pack {
    let mut ratios = Vec::new();
    loop {
        let start = Instant::now();
        let pack = add();
        let added = start.elapsed().as_secs_f64();
        let start = Instant::now();
        pack.validate().unwrap();
        ratios.push(added / start.elapsed().as_secs_f64());
        if ratios.last().unwrap() < &25.0 {
            return pack;
        }
        assert!(ratios.len() < 3, "times one check of the map: {ratios:?}");
    }
}

fn measured_on(pack: &Pack, day: u32) -> usize {
    let window = Value::String(window(day));
    let fields = pack.data.fields.iter();
    fields
        .filter(|field| field["observation_window"] == window)
        .count()
}

#[test]
fn a_run_that_measures_a_large_map_again_merges_quickly() {
    let (held, new) = (map(0..SOURCES, 2), map(0..SOURCES, 5));
    let merged = quickly(|| environment::merge(&held, &new).unwrap());
    assert_eq!(merged.data.fields.len(), SOURCES * FIELDS);
    assert_eq!(measured_on(&merged, 5), SOURCES * FIELDS);
}

#[test]
fn a_pack_imports_into_a_large_map_quickly() {
    let (held, new) = (map(0..SOURCES, 2), map(SOURCES / 2..SOURCES + 1, 5));
    let import = || environment::import_update(&held, &new, &BTreeSet::new());
    let merged = quickly(|| import().unwrap().pack);
    assert_eq!(measured_on(&merged, 2), SOURCES / 2 * FIELDS);
    assert_eq!(measured_on(&merged, 5), (SOURCES / 2 + 1) * FIELDS);
}

#[test]
fn a_pack_of_other_sources_is_appended_to_a_large_map_quickly() {
    let (held, new) = (map(0..SOURCES, 2), map(SOURCES..2 * SOURCES, 5));
    let merged = quickly(|| environment::import_history(&held, &new).unwrap()).data;
    let both = |a: &[Value], b: &[Value]| [a, b].concat();
    assert_eq!(merged.sources, both(&held.data.sources, &new.data.sources));
    assert_eq!(merged.fields, both(&held.data.fields, &new.data.fields));
    assert_eq!(merged.values, both(&held.data.values, &new.data.values));
    let proofs = both(&held.data.provenance, &new.data.provenance);
    assert_eq!(merged.provenance, proofs);
}

#[test]
fn a_map_above_64_mib_is_saved_and_read_back() {
    let mut data = map(0..1, 2).data;
    data.provenance[0]["notes"] = json!("n".repeat(65 << 20));
    let environment = json!({"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"});
    let environment = serde_json::from_value(environment).unwrap();
    let pack = Pack::new(environment, "2026-01-03T02:00:00Z".into(), data).unwrap();
    let path = std::env::temp_dir().join(format!("cqlmatic-large-map-{}", std::process::id()));
    let written = storage::Writer::acquire(&path).and_then(|writer| writer.commit(&pack));
    let read = storage::read_pack(&path);
    let _ = std::fs::remove_file(&path);
    written.unwrap();
    assert_eq!(read.unwrap().content_digest, pack.content_digest);
}
