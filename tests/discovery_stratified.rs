use cqlmatic::{
    contracts::{Diagnostic, EnvironmentId},
    discovery::{self, DiscoverRequest, Probe},
    environment::{Pack, PackData},
    mcp,
    network::SearchBackend,
    storage,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

fn request() -> DiscoverRequest {
    serde_json::from_value(json!({
        "schema_version":1,
        "environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"search-all"},
        "start":"2026-01-01T00:00:00Z",
        "end":"2026-01-01T01:00:00Z",
        "sources":[{"repo":"synthetic"}],
        "max_population_fields_per_source":128,
        "max_queries":40,
        "max_seconds":3600
    }))
    .unwrap()
}
struct Scenario {
    volume: u64,
    sampled: Vec<String>,
    facets: BTreeMap<String, Vec<Value>>,
    datasets: Vec<Value>,
    rare_fields: Vec<String>,
    missing_fields: Option<Vec<String>>,
}
impl Default for Scenario {
    fn default() -> Self {
        Self {
            volume: 1_000_000,
            sampled: vec!["#type".into(), "recent".into()],
            facets: BTreeMap::from([(
                "#type".into(),
                vec![
                    json!({"#type":"rare","events":10}),
                    json!({"#type":"common","events":999990}),
                ],
            )]),
            datasets: vec![json!({"#event.dataset":"synthetic","events":1000000})],
            rare_fields: vec!["rare.new".into(), "recent".into(), "rare.new".into()],
            missing_fields: None,
        }
    }
}
impl Scenario {
    fn rows(&self, request: &DiscoverRequest, p: &Probe) -> Vec<Value> {
        match p.kind.as_str() {
            "volume-dataset" if self.datasets.is_empty() => vec![json!({"total":self.volume})],
            "volume-dataset" => self
                .datasets
                .iter()
                .cloned()
                .map(|mut row| {
                    row["total"] = json!(self.volume);
                    row
                })
                .collect(),
            "fieldset" => self
                .sampled
                .iter()
                .map(|field| json!({"field":field}))
                .collect(),
            "tag-batch" => {
                let total = if p.start == request.start {
                    self.volume
                } else {
                    100
                };
                let mut row = json!({"total":total});
                for (index, _) in p.fields.iter().enumerate() {
                    row[format!("c{index}")] = json!(0);
                }
                vec![row]
            }
            "record-kind-facet" => self.facets[p.field.as_ref().unwrap()].clone(),
            "kind-fieldset" => {
                let fields = if p.query.contains("!= \"*\"") {
                    self.missing_fields.as_ref().unwrap_or(&self.rare_fields)
                } else {
                    &self.rare_fields
                };
                fields.iter().map(|field| json!({"field":field})).collect()
            }
            "population" => {
                let (count, total) = if p.start == request.start {
                    (10, self.volume)
                } else {
                    (50, 100)
                };
                let mut row = json!({"total":total});
                for (index, _) in p.fields.iter().enumerate() {
                    row[format!("c{index}")] = json!(count);
                }
                vec![row]
            }
            "value-facet" => vec![json!({p.field.as_ref().unwrap():"synthetic","events":1})],
            "value-sample" => vec![json!({p.fields[0].as_str():"synthetic-sampled"})],
            _ => panic!("unexpected probe: {p:?}"),
        }
    }
    fn graph(&self, request: &DiscoverRequest) -> (Vec<Probe>, BTreeMap<String, Vec<Value>>) {
        let mut answered = BTreeMap::new();
        let mut probes = Vec::new();
        loop {
            let pending = discovery::frontier(request, &answered).unwrap();
            if pending.is_empty() {
                return (probes, answered);
            }
            assert!(probes.len() < 1000);
            for p in pending {
                answered.insert(
                    discovery::probe_id(&request.environment.view, &p),
                    self.rows(request, &p),
                );
                probes.push(p);
            }
        }
    }
}
struct Backend {
    answers: BTreeMap<String, Vec<Value>>,
    emitted: Vec<(String, String, String, String)>,
    stops: usize,
    timeout: Option<String>,
}
impl Backend {
    fn new(answers: BTreeMap<String, Vec<Value>>) -> Self {
        Self {
            answers,
            emitted: vec![],
            stops: 0,
            timeout: None,
        }
    }
}
impl SearchBackend for Backend {
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        let id = discovery::probe_id_for(view, query, start, end);
        assert!(self.answers.contains_key(&id), "unexpected query: {query}");
        self.emitted
            .push((view.into(), query.into(), start.into(), end.into()));
        Ok(id)
    }
    fn poll(&mut self, _: &str, id: &str, _: Instant) -> Result<Value, Diagnostic> {
        if self.timeout.as_deref() == Some(id) {
            return Err(Diagnostic::error("TEST_TIMEOUT", "synthetic timeout"));
        }
        Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":self.answers[id]}))
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        self.stops += 1;
        Ok(())
    }
}
fn execute(request: &DiscoverRequest, scenario: &Scenario) -> (Pack, Vec<Probe>) {
    let (probes, answers) = scenario.graph(request);
    let mut backend = Backend::new(answers);
    let (candidate, report) = discovery::execute(request, &mut backend);
    assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
    assert!(!report.active_pack_updated);
    assert_eq!(backend.emitted.len(), backend.stops);
    assert_eq!(backend.emitted.len(), probes.len());
    // Every completed scenario stays within the range stated before its first search.
    let expected = discovery::expected_searches(request).unwrap();
    assert!(
        expected.low as usize <= probes.len() && probes.len() <= expected.high as usize,
        "{expected:?} does not hold {} searches",
        probes.len()
    );
    (candidate.unwrap(), probes)
}
fn field<'a>(pack: &'a Pack, path: &str) -> &'a Value {
    pack.data
        .fields
        .iter()
        .find(|field| field["path"] == path && field["is_tag"] == false)
        .unwrap()
}

#[test]
fn bounded_mode_is_opt_in_and_checks_the_population_cap() {
    let mut r = request();
    for cap in [0, 4001] {
        r.max_population_fields_per_source = Some(cap);
        assert!(discovery::validate_request(&r).is_err());
    }
    for cap in [1, 128, 4000] {
        r.max_population_fields_per_source = Some(cap);
        discovery::validate_request(&r).unwrap();
    }
    let mut old = serde_json::to_value(&r).unwrap();
    old.as_object_mut()
        .unwrap()
        .remove("max_population_fields_per_source");
    let old: DiscoverRequest = serde_json::from_value(old).unwrap();
    assert!(old.max_population_fields_per_source.is_none());
    assert!(
        serde_json::to_value(&old)
            .unwrap()
            .get("max_population_fields_per_source")
            .is_none()
    );
    // Without the cap a run lists the same rare kinds.
    let rare = |r: &DiscoverRequest| {
        let (probes, _) = Scenario::default().graph(r);
        let rare = probes.into_iter().filter(|p| p.kind == "kind-fieldset");
        rare.map(|p| p.query).collect::<Vec<_>>()
    };
    assert_eq!(rare(&old), rare(&r));
    assert_eq!(rare(&old).len(), 1);
}

/// The words of `event.action` are listed for the checks and kept as samples. They choose no rare
/// kinds, so they cost a source with many events one search, unless the request names the field as
/// a kind of record.
#[test]
fn the_values_of_a_standard_field_are_listed_without_further_searches() {
    let scenario = Scenario {
        sampled: vec!["event.action".into(), "user".into()],
        facets: BTreeMap::from([(
            "event.action".into(),
            vec![
                json!({"event.action":"PROCESS/CREATE","events":999_000}),
                json!({"event.action":"FILE/CREATE","events":1_000}),
            ],
        )]),
        rare_fields: vec!["file.name".into()],
        ..Scenario::default()
    };
    let mut kind = json!({
        "field":"event.action", "values":["PROCESS/CREATE", "FILE/CREATE"], "truncated":false
    });
    let mut named = request();
    named.kind_fields = vec!["event.action".into()];
    for (request, listings) in [(named, 1), (request(), 0)] {
        let (pack, probes) = execute(&request, &scenario);
        let of_kind = |kind: &str| probes.iter().filter(|p| p.kind == kind).count();
        assert_eq!(of_kind("record-kind-facet"), 1);
        assert_eq!(of_kind("kind-fieldset"), listings);
        if listings == 0 {
            kind["values_only"] = json!(true);
        }
        let kinds = &pack.data.sources[0]["relationship"]["record_kinds"];
        assert!(kinds.as_array().unwrap().contains(&kind), "{kinds}");
        let values: Vec<_> = pack.data.values.iter().map(|v| &v["value"]).collect();
        assert_eq!(values, ["PROCESS/CREATE", "FILE/CREATE"]);
    }
}

#[test]
fn discovery_saves_scalar_value_lists_as_text() {
    let scenario = Scenario {
        sampled: vec!["event.code".into()],
        facets: BTreeMap::from([(
            "event.code".into(),
            vec![
                json!({"event.code": 4624, "events": 979_000}),
                json!({"event.code": true, "events": 20_000}),
                json!({"event.code": false, "events": 1_000}),
            ],
        )]),
        ..Scenario::default()
    };
    let mut named = request();
    named.kind_fields = vec!["event.code".into()];
    for request in [request(), named] {
        let (pack, _) = execute(&request, &scenario);
        let kinds = pack.data.sources[0]["relationship"]["record_kinds"]
            .as_array()
            .unwrap();
        let kind = kinds
            .iter()
            .find(|kind| kind["field"] == "event.code")
            .unwrap();
        assert_eq!(kind["values"], json!(["4624", "true", "false"]));
        assert_eq!(kind["truncated"], false);
        let values: Vec<_> = pack
            .data
            .values
            .iter()
            .map(|value| &value["value"])
            .collect();
        assert_eq!(values, ["4624", "true", "false"]);
    }
}

#[test]
fn rare_kind_cutoff_is_inclusive_and_zero_and_larger_groups_are_skipped() {
    let mut scenario = Scenario::default();
    scenario.facets.insert(
        "#type".into(),
        vec![
            json!({"#type":"above","events":50001}),
            json!({"#type":"at","events":"50000"}),
            json!({"#type":"below","events":49999}),
            json!({"#type":"zero","events":0}),
        ],
    );
    let (probes, _) = scenario.graph(&request());
    let rare = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect::<Vec<_>>();
    assert_eq!(rare.len(), 2);
    assert_eq!(
        rare[0].query,
        "#repo = \"synthetic\" | #type = \"below\" | fieldset() | head(20000)"
    );
    assert_eq!(
        rare[1].query,
        "#repo = \"synthetic\" | #type = \"at\" | fieldset() | head(20000)"
    );
    assert!(rare.iter().all(|p| p.start == request().start));
}

#[test]
fn rare_values_sort_by_count_then_value_and_stop_at_ten() {
    let mut scenario = Scenario::default();
    scenario.facets.insert(
        "#type".into(),
        (0..12)
            .rev()
            .map(|i| json!({"#type":format!("k{i:02}"),"events":if i < 2 {2} else {1}}))
            .collect(),
    );
    let (probes, _) = scenario.graph(&request());
    let rare = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect::<Vec<_>>();
    assert_eq!(rare.len(), 10);
    for (index, p) in rare.iter().enumerate() {
        assert_eq!(
            p.query,
            format!(
                "#repo = \"synthetic\" | #type = \"k{:02}\" | fieldset() | head(20000)",
                index + 2
            )
        );
    }
}

#[test]
fn selection_prioritizes_requested_then_new_fields_and_retains_pending_fields() {
    let mut r = request();
    r.max_population_fields_per_source = Some(4);
    r.kind_fields = vec!["custom.kind".into()];
    r.value_fields = vec!["requested.value".into()];
    let scenario = Scenario {
        sampled: vec![
            "old.z".into(),
            "requested.value".into(),
            "custom.kind".into(),
            "old.a".into(),
            "old.a".into(),
        ],
        facets: BTreeMap::from([(
            "custom.kind".into(),
            vec![
                json!({"custom.kind":"a","events":1}),
                json!({"custom.kind":"b","events":2}),
            ],
        )]),
        rare_fields: vec![
            "new.z".into(),
            "old.a".into(),
            "new.a".into(),
            "new.a".into(),
        ],
        ..Scenario::default()
    };
    let (pack, probes) = execute(&r, &scenario);
    let selected = probes
        .iter()
        .filter(|p| p.kind == "population")
        .flat_map(|p| p.fields.iter().cloned())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        selected,
        BTreeSet::from([
            "custom.kind".into(),
            "requested.value".into(),
            "new.a".into(),
            "new.z".into()
        ])
    );
    for path in ["old.a", "old.z"] {
        let pending = field(&pack, path);
        assert!(pending["coverage"]["observed"].is_null());
        assert!(pending["coverage"]["rate"].is_null());
    }
    assert_eq!(
        pack.data
            .fields
            .iter()
            .filter(|f| f["path"] == "new.a")
            .count(),
        1
    );
    assert!(
        probes
            .iter()
            .filter(|p| p.kind == "kind-fieldset")
            .all(|p| p.field.as_deref() == Some("custom.kind"))
    );

    r.max_population_fields_per_source = Some(3);
    let (pack, probes) = execute(&r, &scenario);
    let selected = probes
        .iter()
        .filter(|p| p.kind == "population")
        .flat_map(|p| p.fields.iter().cloned())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        selected,
        BTreeSet::from([
            "custom.kind".into(),
            "requested.value".into(),
            "new.a".into()
        ])
    );
    let pending = field(&pack, "new.z");
    assert!(pending["coverage"]["observed"].is_null());
    assert!(pending["coverage"]["rate"].is_null());
    let full_window = format!("{}/{}", r.start, r.end);
    assert_eq!(pending["observation_window"], full_window);
    let provenance = pack
        .data
        .provenance
        .iter()
        .find(|p| p["id"] == pending["provenance_ids"][0])
        .unwrap();
    assert_eq!(provenance["observation_window"], full_window);

    r.max_population_fields_per_source = Some(1);
    let mut answered = BTreeMap::new();
    loop {
        let pending = match discovery::frontier(&r, &answered) {
            Ok(pending) => pending,
            Err(diagnostic) => {
                assert!(diagnostic.message.contains("requested kind/value fields"));
                break;
            }
        };
        assert!(!pending.is_empty());
        for p in pending {
            assert_ne!(p.kind, "population");
            answered.insert(
                discovery::probe_id(&r.environment.view, &p),
                scenario.rows(&r, &p),
            );
        }
    }
}

#[test]
fn new_field_population_uses_source_full_window_and_its_own_denominator() {
    let r = request();
    let (pack, probes) = execute(&r, &Scenario::default());
    let rare = field(&pack, "rare.new");
    let recent = field(&pack, "recent");
    assert_eq!(rare["coverage"]["rate"], 10.0 / 1_000_000.0);
    assert_eq!(recent["coverage"]["rate"], 0.5);
    let full_window = format!("{}/{}", r.start, r.end);
    assert_eq!(rare["observation_window"], full_window);
    assert_eq!(
        recent["observation_window"],
        "2026-01-01T00:45:00Z/2026-01-01T01:00:00Z"
    );
    for item in [rare, recent] {
        let provenance = pack
            .data
            .provenance
            .iter()
            .find(|p| p["id"] == item["provenance_ids"][0])
            .unwrap();
        assert_eq!(provenance["observation_window"], item["observation_window"]);
    }
    let source = &pack.data.sources[0];
    let provenance = pack
        .data
        .provenance
        .iter()
        .find(|p| p["id"] == source["provenance_ids"][0])
        .unwrap();
    assert_eq!(source["evidence"]["observation_window"], full_window);
    assert_eq!(provenance["observation_window"], full_window);
    let population = probes
        .iter()
        .find(|p| p.kind == "population" && p.fields.contains(&"rare.new".into()))
        .unwrap();
    assert_eq!(population.start, r.start);
    assert!(
        population
            .query
            .starts_with("#repo = \"synthetic\" | stats([")
    );
    assert!(!population.query.contains("#type ="));
}

#[test]
fn requested_discriminator_precedes_generic_and_truncated_facets_are_not_stratified() {
    let mut r = request();
    r.kind_fields = vec!["custom.kind".into()];
    let mut scenario = Scenario::default();
    scenario.sampled.push("custom.kind".into());
    scenario.facets.insert(
        "custom.kind".into(),
        vec![
            json!({"custom.kind":"first","events":1}),
            json!({"custom.kind":"second","events":2}),
        ],
    );
    let (probes, _) = scenario.graph(&r);
    assert!(
        probes
            .iter()
            .filter(|p| p.kind == "kind-fieldset")
            .all(|p| p.field.as_deref() == Some("custom.kind"))
    );
    scenario.facets.insert(
        "custom.kind".into(),
        (0..50)
            .map(|i| json!({"custom.kind":format!("k{i}"),"events":1}))
            .collect(),
    );
    let (pack, probes) = execute(&r, &scenario);
    assert!(
        probes
            .iter()
            .filter(|p| p.kind == "kind-fieldset")
            .all(|p| p.field.as_deref() == Some("#type"))
    );
    assert!(
        pack.data.sources[0]["relationship"]["record_kinds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|facet| facet["field"] == "custom.kind" && facet["truncated"] == true)
    );
    scenario.facets.insert(
        "#type".into(),
        (0..50)
            .map(|i| json!({"#type":format!("k{i}"),"events":1}))
            .collect(),
    );
    let (probes, _) = scenario.graph(&r);
    assert!(probes.iter().all(|p| p.kind != "kind-fieldset"));
}

#[test]
fn generic_discriminators_follow_the_documented_order_with_dataset_as_fallback() {
    let candidates = [
        "#event_simpleName",
        "#type",
        "#event.kind",
        "event.kind",
        "#event.module",
        "#event.dataset",
    ];
    for index in 0..candidates.len() {
        let scenario = Scenario {
            sampled: candidates[index..]
                .iter()
                .map(|field| field.to_string())
                .collect(),
            facets: candidates
                .iter()
                .map(|field| {
                    (
                        field.to_string(),
                        vec![
                            json!({*field:"a","events":1}),
                            json!({*field:"b","events":2}),
                        ],
                    )
                })
                .collect(),
            datasets: vec![
                json!({"#event.dataset":"a","events":1}),
                json!({"#event.dataset":"b","events":2}),
            ],
            ..Scenario::default()
        };
        let (probes, _) = scenario.graph(&request());
        let rare = probes
            .iter()
            .filter(|p| p.kind == "kind-fieldset")
            .collect::<Vec<_>>();
        assert_eq!(rare.len(), 2);
        assert!(
            rare.iter()
                .all(|p| p.field.as_deref() == Some(candidates[index]))
        );
        assert!(
            probes
                .iter()
                .all(|p| p.kind != "record-kind-facet"
                    || p.field.as_deref() != Some("#event.dataset"))
        );
    }
}

#[test]
fn repeated_fieldsets_do_not_merge_tag_and_ordinary_namespaces() {
    let scenario = Scenario {
        sampled: vec![
            "event.kind".into(),
            "#event.kind".into(),
            "event.kind".into(),
        ],
        facets: BTreeMap::from([
            (
                "event.kind".into(),
                vec![
                    json!({"event.kind":"a","events":1}),
                    json!({"event.kind":"b","events":2}),
                ],
            ),
            (
                "#event.kind".into(),
                vec![
                    json!({"#event.kind":"a","events":1}),
                    json!({"#event.kind":"b","events":2}),
                ],
            ),
        ]),
        ..Scenario::default()
    };
    let (pack, probes) = execute(&request(), &scenario);
    let fields = pack
        .data
        .fields
        .iter()
        .filter(|f| f["path"] == "event.kind")
        .collect::<Vec<_>>();
    assert_eq!(fields.len(), 2);
    assert_ne!(fields[0]["is_tag"], fields[1]["is_tag"]);
    assert_ne!(fields[0]["id"], fields[1]["id"]);
    // The tag column is counted once, by the tag batch, and reused for population.
    let selected = probes
        .iter()
        .filter(|p| matches!(p.kind.as_str(), "population" | "tag-batch"))
        .flat_map(|p| &p.fields)
        .collect::<Vec<_>>();
    assert_eq!(
        selected
            .iter()
            .filter(|field| field.as_str() == "event.kind")
            .count(),
        1
    );
    assert_eq!(
        selected
            .iter()
            .filter(|field| field.as_str() == "#event.kind")
            .count(),
        1
    );
}

#[test]
fn invalid_population_counts_cannot_produce_a_candidate() {
    let r = request();
    for row in [
        json!({"total":0,"c0":0}),
        json!({"total":10,"c0":11}),
        json!({"total":10}),
        json!({"total":"unknown","c0":1}),
    ] {
        let (probes, mut answers) = Scenario::default().graph(&r);
        let full = probes
            .iter()
            .find(|p| p.kind == "population" && p.start == r.start)
            .unwrap();
        answers.insert(discovery::probe_id(&r.environment.view, full), vec![row]);
        let mut backend = Backend::new(answers);
        let (candidate, report) = discovery::execute(&r, &mut backend);
        assert!(candidate.is_none());
        assert_eq!(report.status, "error");
        assert_eq!(report.diagnostics[0].code, "DISCOVERY_EVIDENCE");
        assert!(!report.active_pack_updated);
        assert_eq!(backend.emitted.len(), backend.stops);
    }
}

#[test]
fn rare_fieldset_filters_escape_literals_without_expanding_globs_or_injecting_stages() {
    let mut scenario = Scenario::default();
    scenario.facets.insert(
        "#type".into(),
        vec![
            json!({"#type":"literal*kind","events":1}),
            json!({"#type":"a\" | count() | x=\"b\\\n","events":2}),
        ],
    );
    let (probes, _) = scenario.graph(&request());
    let rare = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect::<Vec<_>>();
    assert_eq!(rare.len(), 2);
    assert_eq!(
        rare[0].query,
        "#repo = \"synthetic\" | #type = /\\Aliteral\\*kind\\z/ | fieldset() | head(20000)"
    );
    assert_eq!(
        rare[1].query,
        "#repo = \"synthetic\" | #type = \"a\\\" | count() | x=\\\"b\\\\\\n\" | fieldset() | head(20000)"
    );
}

#[test]
fn discovery_probe_text_keeps_the_original_spellings_of_names_and_values() {
    for (character, escape) in [
        ("\t", r"\t"),
        ("\n", r"\n"),
        ("\r", r"\r"),
        ("\"", r#"\""#),
        ("\\", r"\\"),
        ("\\\t", r"\\\t"),
        (r"\u0009", r"\\u0009"),
    ] {
        let name = format!("a{character}b");
        let quoted = format!(r#""a{escape}b""#);
        // No map holds a field name with a control character.
        let (field, quoted_field) = if name.contains(char::is_control) {
            ("a name".to_owned(), r#""a name""#.to_owned())
        } else {
            (name.clone(), quoted.clone())
        };
        let facet = format!(
            "groupBy([{quoted_field}], function=count(as=events), limit=max) | sort(events, order=desc, limit=50)"
        );
        let mut r = request();
        r.sources[0].repo = Some(name.clone());
        r.kind_fields = vec![field.clone()];
        r.value_fields = vec![field.clone()];
        let mut scenario = Scenario {
            sampled: vec![field.clone()],
            ..Scenario::default()
        };
        scenario.facets.insert(
            field.clone(),
            vec![
                json!({field.as_str(): name.as_str(), "events": 10}),
                json!({field.as_str(): "common", "events": 999990}),
            ],
        );
        let listing = "fieldset() | head(20000)";
        for partial in [false, true] {
            r.partial_listing = partial;
            let (probes, _) = scenario.graph(&r);
            let expected = [
                ("volume-dataset", "stats([count(as=total), groupBy([#repo, #type, #Vendor, #event.module, #event.dataset], function=[count(as=events), collect([#repo.cid], limit=1000)], limit=max)])".into()),
                ("fieldset", listing.into()),
                (
                    "tag-batch",
                    concat!(
                        r##"stats([count(as=total), count(field="#event_simpleName", as=c0), "##,
                        r##"count(field="#event.dataset", as=c1), count(field="#event.module", as=c2), "##,
                        r##"count(field="#event.outcome", as=c3), count(field="#ecs.version", as=c4), "##,
                        r##"count(field="#Cps.version", as=c5), count(field="#Vendor", as=c6), "##,
                        r##"count(field="#type", as=c7), count(field="#event.kind", as=c8), collect([#repo.cid], limit=1000)])"##,
                    ).into(),
                ),
                ("record-kind-facet", facet.clone()),
                ("kind-fieldset", format!("{quoted_field} = {quoted} | {listing}")),
                ("population", format!("stats([count(as=total), count(field={quoted_field}, as=c0), collect([#repo.cid], limit=1000)])")),
                ("population", r#"stats([count(as=total), count(field="rare.new", as=c0), count(field="recent", as=c1), collect([#repo.cid], limit=1000)])"#.into()),
                ("value-sample", format!("head(10) | select([{quoted_field}])")),
                ("value-sample", r#"(rare.new = "*" OR recent = "*") | head(10) | select(["rare.new", "recent"])"#.into()),
            ];
            assert_eq!(probes.len(), expected.len(), "{name:?}: {probes:?}");
            for (probe, (kind, suffix)) in probes.iter().zip(expected) {
                assert_eq!(probe.kind, kind);
                assert_eq!(probe.query, format!("#repo = {quoted} | {suffix}"));
            }
        }
    }
    for character in ["\x08", "\x0c", "\x01"] {
        let name = format!("a{character}b");
        for location in ["repo", "kind_fields", "value_fields"] {
            let mut r = request();
            match location {
                "repo" => r.sources[0].repo = Some(name.clone()),
                "kind_fields" => r.kind_fields = vec![name.clone()],
                _ => r.value_fields = vec![name.clone()],
            }
            let diagnostic = discovery::validate_request(&r).unwrap_err();
            assert_eq!(diagnostic.code, "CQL_TEXT_LIMIT", "{location}: {name:?}");
        }
    }
}

#[test]
fn one_hundred_twenty_eight_fields_fit_the_forty_query_budget() {
    let r = request();
    let candidates = [
        "#event_simpleName",
        "#type",
        "#event.kind",
        "event.kind",
        "#event.module",
    ];
    let scenario = Scenario {
        sampled: candidates
            .iter()
            .map(|s| s.to_string())
            .chain((0..500).map(|i| format!("sampled.{i:03}")))
            .collect(),
        rare_fields: (0..200).map(|i| format!("rare.{i:03}")).collect(),
        facets: candidates
            .iter()
            .map(|field| {
                (
                    field.to_string(),
                    (0..12)
                        .map(|i| json!({*field:format!("kind-{i:02}"),"events":i+1}))
                        .collect(),
                )
            })
            .collect(),
        ..Scenario::default()
    };
    let (_, probes) = execute(&r, &scenario);
    assert!(probes.len() <= 40, "{}", probes.len());
    assert_eq!(
        probes.iter().filter(|p| p.kind == "kind-fieldset").count(),
        10
    );
    assert_eq!(
        probes
            .iter()
            .filter(|p| p.kind == "population")
            .map(|p| p.fields.len())
            .sum::<usize>(),
        128
    );
    assert!(probes.iter().filter(|p| p.kind == "population").count() <= 8);
    let kinds_end = probes
        .iter()
        .rposition(|p| matches!(p.kind.as_str(), "tag-batch" | "record-kind-facet"))
        .unwrap();
    let rare_start = probes
        .iter()
        .position(|p| p.kind == "kind-fieldset")
        .unwrap();
    assert!(kinds_end < rare_start);
}

#[test]
fn sampled_selection_is_lexical_and_direct_kind_metadata_does_not_consume_the_cap() {
    let mut r = request();
    r.max_population_fields_per_source = Some(2);
    let scenario = Scenario {
        sampled: vec!["z".into(), "b".into(), "a".into(), "b".into()],
        facets: BTreeMap::new(),
        rare_fields: vec![],
        ..Scenario::default()
    };
    let (pack, probes) = execute(&r, &scenario);
    let selected = probes
        .iter()
        .filter(|p| p.kind == "population")
        .flat_map(|p| p.fields.iter().map(String::as_str))
        .collect::<Vec<_>>();
    assert_eq!(selected, vec!["a", "b"]);
    assert_eq!(
        pack.data
            .fields
            .iter()
            .filter(|field| field["is_tag"] == false)
            .count(),
        3
    );
    let pending = field(&pack, "z");
    assert!(pending["coverage"]["observed"].is_null());
    assert!(pending["coverage"]["rate"].is_null());
    let dataset = pack
        .data
        .fields
        .iter()
        .find(|field| field["path"] == "event.dataset")
        .unwrap();
    assert_eq!(dataset["is_tag"], true);
    // The full-window dataset facet saw it; the tag batch's recent zero does not hide that.
    assert_eq!(dataset["coverage"]["observed"], true);
    assert!(dataset["coverage"]["rate"].is_null());
}

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".local")
            .join(format!(
                "stratified-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn wire_probe(wire: &Value) -> Probe {
    let args = &wire["mcp"]["arguments"];
    Probe {
        kind: wire["kind"].as_str().unwrap().into(),
        source: serde_json::from_value(wire["source"].clone()).unwrap(),
        query: args["query_string"].as_str().unwrap().into(),
        start: args["start"].as_str().unwrap().into(),
        end: args["end"].as_str().unwrap().into(),
        fields: serde_json::from_value(wire["fields"].clone()).unwrap(),
        field: serde_json::from_value(wire["field"].clone()).unwrap(),
    }
}
fn existing_pack(path: &Path, environment: EnvironmentId) -> Vec<u8> {
    let pack = Pack::new(environment, discovery::timestamp(), PackData::default()).unwrap();
    storage::Writer::acquire(path)
        .unwrap()
        .commit(&pack)
        .unwrap();
    fs::read(path).unwrap()
}

#[test]
fn api_and_mcp_emit_identical_stratified_probes_and_population_rates() {
    let dir = TestDir::new();
    let r = request();
    let scenario = Scenario::default();
    let state = dir.0.join("state.json");
    let pack_path = dir.0.join("pack.json");
    let receipt = dir.0.join("receipt.json");
    let mut output = mcp::init(r.clone(), &state, &pack_path, &receipt).unwrap();
    let mut relayed = BTreeSet::new();
    let mut rounds = 0;
    let expected = discovery::expected_searches(&r).unwrap();
    assert_eq!(output.cost.searches.used, 0);
    assert_eq!(output.cost.searches.ready, output.probes.len());
    assert_eq!(output.cost.searches.expected_low, Some(expected.low));
    assert_eq!(output.cost.searches.expected_high, Some(expected.high));
    assert_eq!(output.cost.searches.limit, r.max_queries);
    assert_eq!(output.cost.answer_bytes, Some(0));
    let mut answer_bytes = 0;
    while output.status == "needs-probes" {
        rounds += 1;
        // Volume, listings, tags, kinds, rare listings, population, then the value sample.
        assert!(rounds <= 7);
        let answers = output
            .probes
            .iter()
            .enumerate()
            .map(|(index, wire)| {
                assert_eq!(wire["mcp"]["arguments"]["repository"], "search-all");
                let p = wire_probe(wire);
                relayed.insert((
                    "search-all".to_string(),
                    p.query.clone(),
                    p.start.clone(),
                    p.end.clone(),
                ));
                let path = dir.0.join(format!("answer-{rounds}-{index}.json"));
                let answer = json!({"result":scenario.rows(&r,&p)}).to_string();
                answer_bytes += answer.len();
                fs::write(&path, answer).unwrap();
                (wire["probe_id"].as_str().unwrap().to_string(), path)
            })
            .collect::<Vec<_>>();
        output = mcp::step(&state, &answers).unwrap();
        assert_eq!(output.cost.searches.used, relayed.len());
        assert_eq!(output.cost.searches.ready, output.probes.len());
        assert_eq!(output.cost.answer_bytes, Some(answer_bytes));
    }
    assert_eq!(output.status, "complete", "{:?}", output.diagnostics);
    assert!((expected.low as usize..=expected.high as usize).contains(&relayed.len()));
    let relayed_pack = storage::read_pack(&pack_path).unwrap();
    let (_, answers) = scenario.graph(&r);
    let mut backend = Backend::new(answers);
    let (candidate, report) = discovery::execute(&r, &mut backend);
    assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
    let api = candidate.unwrap();
    assert_eq!(relayed, backend.emitted.into_iter().collect());
    assert_eq!(
        field(&relayed_pack, "rare.new")["coverage"],
        field(&api, "rare.new")["coverage"]
    );
    assert_eq!(
        field(&relayed_pack, "recent")["coverage"],
        field(&api, "recent")["coverage"]
    );
}

#[test]
fn malformed_facets_budgets_and_timeouts_leave_the_active_pack_untouched() {
    for failure in ["malformed", "truncated", "timeout", "budget"] {
        let dir = TestDir::new();
        let mut r = request();
        if failure == "budget" {
            r.max_queries = 2;
        }
        let scenario = Scenario::default();
        let state = dir.0.join("state.json");
        let pack = dir.0.join("pack.json");
        let receipt = dir.0.join("receipt.json");
        let old = existing_pack(&pack, r.environment.clone());
        let mut output = mcp::init(r, &state, &pack, &receipt).unwrap();
        // The volume and datasets answer first; the listing follows in the second batch.
        for _ in 0..2 {
            let answers = output
                .probes
                .iter()
                .enumerate()
                .map(|(index, wire)| {
                    let p = wire_probe(wire);
                    let payload = if p.kind == "volume-dataset" && failure != "budget" {
                        match failure {
                            "malformed" => {
                                json!({"result":[{"#event.dataset":7,"events":1,"total":1}]})
                            }
                            "truncated" => {
                                json!({"result":scenario.rows(&request(), &p),"partial":true})
                            }
                            "timeout" => json!({"result":[],"error":"synthetic timeout"}),
                            _ => unreachable!(),
                        }
                    } else {
                        json!({"result":scenario.rows(&request(), &p)})
                    };
                    let path = dir.0.join(format!("answer-{index}.json"));
                    fs::write(&path, payload.to_string()).unwrap();
                    (wire["probe_id"].as_str().unwrap().to_string(), path)
                })
                .collect::<Vec<_>>();
            output = mcp::step(&state, &answers).unwrap();
        }
        assert_eq!(
            output.status, "failed",
            "{failure}: {:?}",
            output.diagnostics
        );
        assert!(!output.active_pack_updated);
        assert_eq!(fs::read(&pack).unwrap(), old);
    }
    let r = request();
    let (probes, answers) = Scenario::default().graph(&r);
    let mut backend = Backend::new(answers);
    backend.timeout = Some(discovery::probe_id(
        &r.environment.view,
        probes.iter().find(|p| p.kind == "kind-fieldset").unwrap(),
    ));
    let (candidate, report) = discovery::execute(&r, &mut backend);
    assert!(candidate.is_none());
    assert_eq!(report.status, "error");
    assert!(!report.active_pack_updated);
    assert_eq!(backend.emitted.len(), backend.stops);
}

#[test]
fn expected_searches_follow_the_request_shape() {
    let capped = request();
    // Two base searches and one tag batch at least; at most five facets, three value lists, ten
    // rare-kind listings, and 128 fields split between the sample and the full window, each with a
    // value sample.
    let expected = discovery::expected_searches(&capped).unwrap();
    assert_eq!(
        (expected.low, expected.minimum_all_live, expected.high),
        (3, 3, 31)
    );
    let plan = discovery::initial_plan(&capped).unwrap();
    assert_eq!(
        plan["searches"],
        json!({"expected_low":3,"minimum_all_live":3,"expected_high":31,"limit":capped.max_queries,"below_expected_high":false})
    );
    let mut two = capped.clone();
    two.sources
        .push(serde_json::from_value(json!({"repo":"second"})).unwrap());
    let two = discovery::expected_searches(&two).unwrap();
    assert_eq!((two.low, two.minimum_all_live, two.high), (4, 6, 62));
    let mut valued = capped.clone();
    valued.value_fields = vec!["user".into()];
    assert_eq!(discovery::expected_searches(&valued).unwrap().low, 4);
    // An uncapped field run measures at most 4000 listed fields.
    let mut uncapped = capped.clone();
    uncapped.max_population_fields_per_source = None;
    let full = discovery::expected_searches(&uncapped).unwrap();
    assert_eq!((full.low, full.high), (3, 224));
    // A census names its own sources.
    let mut census = uncapped.clone();
    census.census = true;
    census.sources.clear();
    assert_eq!(discovery::expected_searches(&census), None);
    assert!(
        discovery::initial_plan(&census)
            .unwrap()
            .get("searches")
            .is_none()
    );
    let sources_only: DiscoverRequest = serde_json::from_value(json!({
        "schema_version":1,
        "environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"search-all"},
        "start":"2026-01-01T00:00:00Z",
        "end":"2026-01-01T01:00:00Z",
        "sources":[{"repo":"a"},{"repo":"b"}],
        "depth":"sources-only",
        "max_queries":5,
        "max_seconds":120
    }))
    .unwrap();
    let sources_only = discovery::expected_searches(&sources_only).unwrap();
    assert_eq!(
        (
            sources_only.low,
            sources_only.minimum_all_live,
            sources_only.high
        ),
        (2, 2, 2)
    );
}

#[test]
fn missing_discriminator_stratum_adds_absence_fieldset_within_ten_probe_limit() {
    let r = request();
    let scenario = Scenario {
        volume: 68_000,
        sampled: vec!["recent".into()],
        facets: BTreeMap::new(),
        datasets: vec![
            json!({"#event.dataset":"ds.a","events":45_000}),
            json!({"#event.dataset":"ds.b","events":20_000}),
            json!({"#event.dataset":"ds.c","events":500}),
        ],
        rare_fields: vec!["rare.value.field".into()],
        missing_fields: Some(vec!["missing.only.field".into()]),
    };
    let (pack, probes) = execute(&r, &scenario);
    let rare: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect();
    assert_eq!(rare.len(), 4);
    assert_eq!(
        rare[0].query,
        "#repo = \"synthetic\" | #event.dataset != \"*\" | fieldset() | head(20000)"
    );
    assert_eq!(rare[0].field.as_deref(), Some("#event.dataset"));
    assert_eq!(rare[0].start, r.start);
    assert_eq!(
        rare[1].query,
        "#repo = \"synthetic\" | #event.dataset = \"ds.c\" | fieldset() | head(20000)"
    );
    let missing_field = field(&pack, "missing.only.field");
    assert_eq!(missing_field["coverage"]["rate"], 10.0 / 68_000.0);
    assert_eq!(
        missing_field["observation_window"],
        format!("{}/{}", r.start, r.end)
    );

    // Relay and API emit the exact same absence probe and population rate.
    let dir = TestDir::new();
    let state = dir.0.join("state.json");
    let pack_path = dir.0.join("pack.json");
    let receipt = dir.0.join("receipt.json");
    let mut output = mcp::init(r.clone(), &state, &pack_path, &receipt).unwrap();
    let mut relayed_rare = Vec::new();
    let mut round = 0;
    while output.status == "needs-probes" {
        round += 1;
        let answers = output
            .probes
            .iter()
            .enumerate()
            .map(|(index, wire)| {
                let p = wire_probe(wire);
                if p.kind == "kind-fieldset" {
                    relayed_rare.push(p.query.clone());
                }
                let path = dir.0.join(format!("missing-{round}-{index}.json"));
                fs::write(&path, json!({"result":scenario.rows(&r, &p)}).to_string()).unwrap();
                (wire["probe_id"].as_str().unwrap().to_string(), path)
            })
            .collect::<Vec<_>>();
        output = mcp::step(&state, &answers).unwrap();
    }
    assert_eq!(output.status, "complete", "{:?}", output.diagnostics);
    assert_eq!(
        relayed_rare,
        rare.iter().map(|p| p.query.clone()).collect::<Vec<_>>()
    );
    let relayed_pack = storage::read_pack(&pack_path).unwrap();
    assert_eq!(
        field(&relayed_pack, "missing.only.field")["coverage"],
        missing_field["coverage"]
    );

    // Exact coverage (missing == 0) emits no absence probe.
    let covered = Scenario {
        volume: 65_500,
        ..scenario
    };
    let (probes, _) = covered.graph(&r);
    assert!(
        probes
            .iter()
            .filter(|p| p.kind == "kind-fieldset")
            .all(|p| !p.query.contains("!= \"*\""))
    );

    // Boundary: missing == 50,000 is listed; missing == 50,001 is skipped.
    for (missing, expect_missing) in [(50_000_u64, true), (50_001, false)] {
        let bound = Scenario {
            volume: 65_500 + missing,
            ..Scenario {
                volume: 0,
                sampled: vec!["recent".into()],
                facets: BTreeMap::new(),
                datasets: vec![
                    json!({"#event.dataset":"ds.a","events":45_000}),
                    json!({"#event.dataset":"ds.b","events":20_000}),
                    json!({"#event.dataset":"ds.c","events":500}),
                ],
                rare_fields: vec!["rare.value.field".into()],
                missing_fields: None,
            }
        };
        let (probes, _) = bound.graph(&r);
        let has_missing = probes
            .iter()
            .any(|p| p.kind == "kind-fieldset" && p.query.contains("!= \"*\""));
        assert_eq!(has_missing, expect_missing, "missing={missing}");
    }

    // Eleven eligible values plus missing events still stop at ten probes: the absence probe
    // takes the first slot and the nine rarest values fill the rest.
    let crowded = Scenario {
        volume: 50_100,
        sampled: vec!["#type".into(), "recent".into()],
        facets: BTreeMap::from([(
            "#type".into(),
            (0..11)
                .map(|i| json!({"#type":format!("k{i:02}"),"events":10 + i}))
                .collect(),
        )]),
        datasets: vec![json!({"#event.dataset":"synthetic","events":500})],
        rare_fields: vec!["rare.value".into()],
        missing_fields: None,
    };
    let (probes, _) = crowded.graph(&r);
    let rare: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect();
    assert_eq!(rare.len(), 10);
    assert_eq!(
        rare[0].query,
        "#repo = \"synthetic\" | #type != \"*\" | fieldset() | head(20000)"
    );
    assert_eq!(
        rare[1].query,
        "#repo = \"synthetic\" | #type = \"k00\" | fieldset() | head(20000)"
    );
    assert_eq!(
        rare[9].query,
        "#repo = \"synthetic\" | #type = \"k08\" | fieldset() | head(20000)"
    );

    // Same-window runs (<= 15m) still emit zero kind-fieldset probes even with missing events.
    let mut short = r;
    short.start = "2026-01-01T00:45:00Z".into();
    let (probes, _) = crowded.graph(&short);
    assert!(probes.iter().all(|p| p.kind != "kind-fieldset"));
}

#[test]
fn single_value_discriminator_with_missing_events_falls_back_when_no_multi_valued_facet_exists() {
    let r = request();
    // Single positive value + missing events <= 50,000 lists both strata.
    let both_rare = Scenario {
        volume: 50_200,
        sampled: vec!["recent".into()],
        facets: BTreeMap::new(),
        datasets: vec![json!({"#event.dataset":"only.ds","events":200})],
        rare_fields: vec!["only.field".into()],
        missing_fields: Some(vec!["missing.field".into()]),
    };
    let (pack, probes) = execute(&r, &both_rare);
    let rare: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect();
    assert_eq!(
        rare.iter().map(|p| p.query.as_str()).collect::<Vec<_>>(),
        [
            "#repo = \"synthetic\" | #event.dataset != \"*\" | fieldset() | head(20000)",
            "#repo = \"synthetic\" | #event.dataset = \"only.ds\" | fieldset() | head(20000)",
        ]
    );
    assert_eq!(
        field(&pack, "missing.field")["coverage"]["rate"],
        10.0 / 50_200.0
    );
    assert_eq!(
        field(&pack, "only.field")["coverage"]["rate"],
        10.0 / 50_200.0
    );

    // Single rare value + large missing stratum (> 50,000) lists only the rare value.
    let rare_named = Scenario {
        volume: 100_000,
        ..both_rare
    };
    let (probes, _) = rare_named.graph(&r);
    let rare: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect();
    assert_eq!(
        rare.iter().map(|p| p.query.as_str()).collect::<Vec<_>>(),
        ["#repo = \"synthetic\" | #event.dataset = \"only.ds\" | fieldset() | head(20000)"]
    );

    // Single common value (> 50,000) + rare missing stratum lists only the absence probe.
    let rare_missing = Scenario {
        volume: 100_000,
        sampled: vec!["recent".into()],
        facets: BTreeMap::new(),
        datasets: vec![json!({"#event.dataset":"common.ds","events":99_500})],
        rare_fields: vec!["common.field".into()],
        missing_fields: Some(vec!["missing.field".into()]),
    };
    let (probes, _) = rare_missing.graph(&r);
    let rare: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect();
    assert_eq!(
        rare.iter().map(|p| p.query.as_str()).collect::<Vec<_>>(),
        ["#repo = \"synthetic\" | #event.dataset != \"*\" | fieldset() | head(20000)"]
    );

    // Single value covering every event (missing == 0) emits zero kind-fieldset probes.
    let full_single = Scenario {
        volume: 50_001,
        sampled: vec!["recent".into()],
        facets: BTreeMap::new(),
        datasets: vec![json!({"#event.dataset":"only.ds","events":50_001})],
        rare_fields: vec![],
        missing_fields: None,
    };
    let (probes, _) = full_single.graph(&r);
    assert!(probes.iter().all(|p| p.kind != "kind-fieldset"));

    // Multi-valued candidate always beats an earlier single-value-plus-missing candidate.
    let prefer_multi = Scenario {
        volume: 50_200,
        sampled: vec!["#type".into(), "recent".into()],
        facets: BTreeMap::from([("#type".into(), vec![json!({"#type":"only","events":200})])]),
        datasets: vec![
            json!({"#event.dataset":"ds.a","events":400}),
            json!({"#event.dataset":"ds.b","events":49_800}),
        ],
        rare_fields: vec!["rare.ds".into()],
        missing_fields: None,
    };
    let (probes, _) = prefer_multi.graph(&r);
    let rare: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect();
    assert!(
        rare.iter()
            .all(|p| p.field.as_deref() == Some("#event.dataset"))
    );
    assert_eq!(rare.len(), 2);

    // A discriminator name with a space lowers through typed exists-negation and validates.
    let mut spaced_request = r;
    spaced_request.kind_fields = vec!["custom kind".into()];
    let spaced = Scenario {
        volume: 50_200,
        sampled: vec!["custom kind".into(), "recent".into()],
        facets: BTreeMap::from([(
            "custom kind".into(),
            vec![json!({"custom kind":"only","events":200})],
        )]),
        datasets: vec![],
        rare_fields: vec!["spaced.value".into()],
        missing_fields: Some(vec!["spaced.missing".into()]),
    };
    let (probes, _) = spaced.graph(&spaced_request);
    let rare: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect();
    assert_eq!(
        rare[0].query,
        "#repo = \"synthetic\" | \"custom kind\" != \"*\" | fieldset() | head(20000)"
    );
    assert_eq!(
        rare[1].query,
        "#repo = \"synthetic\" | \"custom kind\" = \"only\" | fieldset() | head(20000)"
    );

    // Zero-count rows do not count as positive strata in either pass, so an unobserved
    // explicit-selection discriminator cannot emit an extra absence fieldset past expected_high,
    // which allows for a facet of each requested kind beside a listing that stopped at its limit.
    let mut explicit = request();
    explicit.max_population_fields_per_source = Some(2);
    explicit.kind_fields = vec![
        "#event_simpleName".into(),
        "#type".into(),
        "#event.kind".into(),
        "event.kind".into(),
        "#event.module".into(),
        "#event.dataset".into(),
    ];
    explicit.population_fields = serde_json::from_value(json!([
        {"source":{"repo":"synthetic"},"fields":["user","later"]}
    ]))
    .unwrap();
    let zero_datasets = Scenario {
        volume: 50_001,
        sampled: vec!["user".into()],
        facets: BTreeMap::new(),
        datasets: vec![
            json!({"#event.dataset":"z.a","events":0}),
            json!({"#event.dataset":"z.b","events":0}),
        ],
        rare_fields: vec!["user".into(), "later".into()],
        missing_fields: Some(vec!["user".into(), "later".into()]),
    };
    let (_, probes) = execute(&explicit, &zero_datasets);
    assert!(probes.iter().all(|p| p.kind != "kind-fieldset"));
    assert_eq!(discovery::expected_searches(&explicit).unwrap().high, 15);
    assert_eq!(probes.len(), 7);

    // One positive value plus a zero-count row does not beat a later multi-valued candidate.
    let one_positive_plus_zero = Scenario {
        volume: 50_200,
        sampled: vec!["#type".into(), "recent".into()],
        facets: BTreeMap::from([(
            "#type".into(),
            vec![
                json!({"#type":"only","events":200}),
                json!({"#type":"zero","events":0}),
            ],
        )]),
        datasets: vec![
            json!({"#event.dataset":"ds.a","events":400}),
            json!({"#event.dataset":"ds.b","events":49_800}),
        ],
        rare_fields: vec!["rare.ds".into()],
        missing_fields: None,
    };
    let (probes, _) = one_positive_plus_zero.graph(&request());
    let rare: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect();
    assert_eq!(rare.len(), 2);
    assert!(
        rare.iter()
            .all(|p| p.field.as_deref() == Some("#event.dataset"))
    );
}
