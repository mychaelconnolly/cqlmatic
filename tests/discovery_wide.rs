use cqlmatic::{
    app,
    contracts::*,
    discovery::{
        self, DiscoverRequest, ListingCoverage, PARTIAL_LISTING_BUDGET, PARTIAL_LISTING_METHOD,
        Probe, TARGETED_LISTING_OMITTED_BUDGET, TARGETED_LISTING_OMITTED_METHOD,
    },
    environment::{self, Pack},
    mcp::{self, MAX_RESULT_BYTES, Transport},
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

const VIEW: &str = "synthetic_view";
const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-01T01:00:00Z";
const SHORT_END_2M: &str = "2026-01-01T00:02:00Z";
const SHORT_END_15M: &str = "2026-01-01T00:15:00Z";

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-wide-{}-{}",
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
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn env_json() -> Value {
    json!({"cloud":"us1","tenant":"00000000000000000000000000000000","view":VIEW})
}

fn wide_names(prefix: &str, count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("{prefix}_{index:05}"))
        .collect()
}

fn request(extra: Value) -> DiscoverRequest {
    let mut value = json!({
        "schema_version": 1,
        "environment": env_json(),
        "start": START,
        "end": END,
        "partial_listing": true,
        "sources": [{"repo": "wide"}],
        "max_queries": 300,
        "max_seconds": 900
    });
    for (key, item) in extra.as_object().unwrap() {
        value[key] = item.clone();
    }
    serde_json::from_value(value).unwrap()
}

#[derive(Clone)]
struct WideSource {
    volume: u64,
    datasets: Vec<(String, u64)>,
    sample_fields: Vec<String>,
    full_fields: Option<Vec<String>>,
    rare_fields: Vec<String>,
    tag_counts: BTreeMap<String, u64>,
    counts: BTreeMap<String, u64>,
    facets: BTreeMap<String, Vec<Value>>,
    values: BTreeMap<String, Vec<Value>>,
    server_head_limit: Option<usize>,
    truncate_kind_fieldset: Option<usize>,
}

impl Default for WideSource {
    fn default() -> Self {
        Self {
            volume: 1000,
            datasets: vec![],
            sample_fields: wide_names("f", 4000),
            full_fields: None,
            rare_fields: vec![],
            tag_counts: BTreeMap::new(),
            counts: BTreeMap::new(),
            facets: BTreeMap::new(),
            values: BTreeMap::new(),
            server_head_limit: Some(4001),
            truncate_kind_fieldset: Some(4001),
        }
    }
}

impl WideSource {
    fn listing_rows(&self, names: &[String], query: &str, cap: Option<usize>) -> Vec<Value> {
        let take = if query.contains("| head(4001)") {
            cap.unwrap_or(names.len())
        } else {
            names.len()
        };
        names
            .iter()
            .take(take)
            .map(|name| json!({"field": name}))
            .collect()
    }

    fn rows(&self, r: &DiscoverRequest, p: &Probe) -> Vec<Value> {
        match p.kind.as_str() {
            "volume-dataset" if self.volume == 0 => vec![json!({"total": 0})],
            "volume-dataset" if self.datasets.is_empty() => vec![json!({"total": self.volume})],
            "volume-dataset" => self
                .datasets
                .iter()
                .map(|(ds, events)| {
                    json!({"#event.dataset": ds, "events": events, "total": self.volume})
                })
                .collect(),
            "fieldset" => {
                let is_full = p.start == r.start
                    && environment::parse_time(&r.end).unwrap()
                        - environment::parse_time(&r.start).unwrap()
                        > time::Duration::minutes(15);
                let names = if is_full {
                    self.full_fields.as_deref().unwrap_or(&self.sample_fields)
                } else {
                    &self.sample_fields
                };
                self.listing_rows(names, &p.query, self.server_head_limit)
            }
            "kind-fieldset" => {
                self.listing_rows(&self.rare_fields, &p.query, self.truncate_kind_fieldset)
            }
            "tag-batch" => {
                let mut row = json!({"total": self.volume});
                for (index, field) in p.fields.iter().enumerate() {
                    row[format!("c{index}")] =
                        json!(self.tag_counts.get(field).copied().unwrap_or(0));
                }
                vec![row]
            }
            "record-kind-facet" => {
                let field = p.field.as_deref().unwrap();
                self.facets.get(field).cloned().unwrap_or_default()
            }
            "population" => {
                let mut row = json!({"total": self.volume});
                for (index, field) in p.fields.iter().enumerate() {
                    let count = self.counts.get(field).copied().unwrap_or_else(|| {
                        if self.sample_fields.contains(field)
                            || self.rare_fields.contains(field)
                            || self
                                .full_fields
                                .as_ref()
                                .is_some_and(|list| list.contains(field))
                        {
                            10
                        } else {
                            0
                        }
                    });
                    row[format!("c{index}")] = json!(count);
                }
                vec![row]
            }
            "value-sample" => {
                let mut row = serde_json::Map::new();
                for field in &p.fields {
                    let count = self.counts.get(field).copied().unwrap_or(1);
                    if count > 0 {
                        row.insert(field.clone(), json!("sampled-val"));
                    }
                }
                if row.is_empty() {
                    vec![]
                } else {
                    vec![Value::Object(row)]
                }
            }
            "value-facet" => {
                let field = p.field.as_deref().unwrap();
                if let Some(custom) = self.values.get(field) {
                    return custom.clone();
                }
                let count = self.counts.get(field).copied().unwrap_or(0);
                if count > 0 {
                    vec![json!({field: "sample-v1", "events": count})]
                } else {
                    vec![]
                }
            }
            other => panic!("unexpected probe kind: {other} ({})", p.query),
        }
    }
}

struct World(BTreeMap<String, WideSource>);
impl World {
    fn single(source: WideSource) -> Self {
        Self(BTreeMap::from([("wide".into(), source)]))
    }
    fn of(entries: &[(&str, WideSource)]) -> Self {
        Self(
            entries
                .iter()
                .map(|(name, source)| ((*name).to_string(), source.clone()))
                .collect(),
        )
    }
    fn rows(&self, r: &DiscoverRequest, p: &Probe) -> Vec<Value> {
        let key = p
            .source
            .repo
            .as_deref()
            .or(p.source.type_.as_deref())
            .unwrap();
        self.0[key].rows(r, p)
    }
    fn graph(&self, r: &DiscoverRequest) -> (Vec<Probe>, BTreeMap<String, Vec<Value>>) {
        let mut answers = BTreeMap::new();
        let mut probes = Vec::new();
        loop {
            let pending = discovery::frontier(r, &answers).unwrap();
            if pending.is_empty() {
                return (probes, answers);
            }
            assert!(probes.len() < 1000, "runaway frontier");
            for probe in pending {
                let rows = self.rows(r, &probe);
                answers.insert(discovery::probe_id(r.repository(), &probe), rows);
                probes.push(probe);
            }
        }
    }
}

struct Backend {
    answers: BTreeMap<String, Vec<Value>>,
    emitted: Vec<String>,
    observed_at: String,
    partial_metadata_for: Option<String>,
    fail_stop: bool,
}

impl Backend {
    fn new(answers: BTreeMap<String, Vec<Value>>, observed_at: &str) -> Self {
        Self {
            answers,
            emitted: vec![],
            observed_at: observed_at.into(),
            partial_metadata_for: None,
            fail_stop: false,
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
        assert!(
            self.answers.contains_key(&id),
            "unexpected query executed: {query} [{start}..{end}]"
        );
        self.emitted.push(id.clone());
        Ok(id)
    }
    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        let metadata = if self.partial_metadata_for.as_deref() == Some(job) {
            json!({"partial": true})
        } else {
            json!({})
        };
        Ok(json!({
            "done": true,
            "cancelled": false,
            "metaData": metadata,
            "events": self.answers[job]
        }))
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        if self.fail_stop {
            Err(Diagnostic::error("HTTP_CLEANUP", "simulated stop failure"))
        } else {
            Ok(())
        }
    }
    fn observed_at(&self, _: &str) -> Option<String> {
        Some(self.observed_at.clone())
    }
}

fn run_api(r: &DiscoverRequest, world: &World) -> (Vec<Probe>, Pack, discovery::DiscoverReport) {
    let (probes, answers) = world.graph(r);
    let mut backend = Backend::new(answers, "2026-02-01T00:00:00Z");
    let (pack, report) = discovery::execute(r, &mut backend);
    assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
    (probes, pack.expect("completed pack"), report)
}

fn find_source(pack: &Pack, repo: &str) -> environment::LegacySource {
    pack.data
        .sources
        .iter()
        .map(|value| environment::source(value).unwrap())
        .find(|source| source.selectors.as_ref().and_then(|s| s.repo.as_deref()) == Some(repo))
        .unwrap()
}

fn find_field<'a>(pack: &'a Pack, path: &str, is_tag: bool) -> Option<&'a Value> {
    pack.data
        .fields
        .iter()
        .find(|f| f["path"] == path && f["is_tag"] == is_tag)
}

fn drive_mcp_relay(dir: &Temp, r: &DiscoverRequest, world: &World) -> (Pack, Value) {
    let state = dir.path("relay-state.json");
    let pack_path = dir.path("relay-pack.json");
    let receipt_path = dir.path("relay-receipt.json");
    let mut step =
        mcp::init_resumable(r.clone(), &state, &pack_path, &receipt_path, Transport::Mcp).unwrap();
    let mut index = 0usize;
    while step.status == "needs-probes" {
        let wire = &step.probes[0];
        let pid = wire["probe_id"].as_str().unwrap().to_string();
        let probe = Probe {
            kind: wire["kind"].as_str().unwrap().into(),
            source: serde_json::from_value(wire["source"].clone()).unwrap(),
            query: wire["mcp"]["arguments"]["query_string"]
                .as_str()
                .unwrap()
                .into(),
            start: wire["mcp"]["arguments"]["start"].as_str().unwrap().into(),
            end: wire["mcp"]["arguments"]["end"].as_str().unwrap().into(),
            fields: serde_json::from_value(wire["fields"].clone()).unwrap(),
            field: serde_json::from_value(wire["field"].clone()).unwrap(),
        };
        mcp::dispatch(&state, &pid).unwrap();
        let rows = world.rows(r, &probe);
        let answer_file = dir.path(&format!("answer-{index}.json"));
        index += 1;
        fs::write(
            &answer_file,
            serde_json::to_vec(&json!({"result": rows})).unwrap(),
        )
        .unwrap();
        step = mcp::step_resumable(&state, &[(pid, answer_file)]).unwrap();
    }
    assert_eq!(step.status, "complete", "{:?}", step.diagnostics);
    let pack = storage::read_pack(&pack_path).unwrap();
    let receipt: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    (pack, receipt)
}

fn write_json(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

#[test]
fn strict_default_unchanged_and_omits_partial_listing_field() {
    let strict: DiscoverRequest = serde_json::from_value(json!({
        "schema_version": 1,
        "environment": env_json(),
        "start": START,
        "end": END,
        "sources": [{"repo": "wide"}],
        "max_queries": 300,
        "max_seconds": 900
    }))
    .unwrap();
    assert!(!strict.partial_listing);
    let serialized = serde_json::to_value(&strict).unwrap();
    assert!(
        serialized.get("partial_listing").is_none(),
        "strict default must omit partial_listing: {serialized}"
    );
    let plan = discovery::initial_plan(&strict).unwrap();
    assert!(plan.get("partial_listing").is_none());

    // Strict mode emits unbounded `fieldset()` and rejects 4,001 distinct names.
    let mut answers = BTreeMap::new();
    let first = discovery::frontier(&strict, &answers).unwrap();
    assert_eq!(first.len(), 1);
    answers.insert(
        discovery::probe_id(strict.repository(), &first[0]),
        vec![json!({"total": 100})],
    );
    let listing_probe = discovery::frontier(&strict, &answers)
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(listing_probe.kind, "fieldset");
    assert_eq!(listing_probe.query, "#repo = \"wide\" | fieldset()");
    let ok_strict = World::single(WideSource {
        sample_fields: wide_names("f", 4000),
        server_head_limit: None,
        ..WideSource::default()
    });
    let (_, ok_pack, _) = run_api(&strict, &ok_strict);
    assert_eq!(
        discovery::source_listing_coverage(&ok_pack, &find_source(&ok_pack, "wide").provenance_ids),
        ListingCoverage::Complete
    );
    let too_wide_rows: Vec<Value> = wide_names("f", 4001)
        .into_iter()
        .map(|name| json!({"field": name}))
        .collect();
    let mut bad_answers = answers;
    bad_answers.insert(
        discovery::probe_id(strict.repository(), &listing_probe),
        too_wide_rows,
    );
    let err = discovery::frontier(&strict, &bad_answers).unwrap_err();
    assert!(err.message.contains("Field budget exceeded"), "{err:?}");

    // `partial_listing` is rejected with `sources-only` depth.
    let bad_depth = request(json!({"depth": "sources-only"}));
    assert!(discovery::validate_request(&bad_depth).is_err());
    assert!(discovery::initial_plan(&bad_depth).is_err());
}

#[test]
fn bounded_fieldset_exact_4000_complete_vs_4001_sentinel_partial_duplicates_and_wide_windows() {
    // 1. Exact 4,000 rows: no sentinel -> complete listing coverage.
    let r_4000 = request(json!({"max_population_fields_per_source": 10}));
    let source_4000 = WideSource {
        sample_fields: wide_names("f", 4000),
        ..WideSource::default()
    };
    let (probes, pack_4000, report_4000) = run_api(&r_4000, &World::single(source_4000));
    let listing_probe = probes.iter().find(|p| p.kind == "fieldset").unwrap();
    assert_eq!(
        listing_probe.query,
        "#repo = \"wide\" | fieldset() | head(4001)"
    );
    let src_4000 = find_source(&pack_4000, "wide");
    assert_eq!(
        discovery::source_listing_coverage(&pack_4000, &src_4000.provenance_ids),
        ListingCoverage::Complete
    );
    assert!(
        report_4000
            .diagnostics
            .iter()
            .all(|d| d.code != "DISCOVERY_PARTIAL_LISTING")
    );

    // 2. Exact 4,001 rows (unsorted): sentinel hit -> partial provenance, 4,000 retained sorted.
    let mut unsorted = wide_names("f", 4000);
    unsorted.reverse();
    unsorted.insert(0, "zz_dropped_sentinel".into());
    let source_4001 = WideSource {
        sample_fields: unsorted,
        ..WideSource::default()
    };
    let (_, pack_4001, report_4001) = run_api(&r_4000, &World::single(source_4001));
    let src_4001 = find_source(&pack_4001, "wide");
    assert_eq!(
        discovery::source_listing_coverage(&pack_4001, &src_4001.provenance_ids),
        ListingCoverage::Partial
    );
    assert!(find_field(&pack_4001, "f_00000", false).is_some());
    assert!(find_field(&pack_4001, "f_03999", false).is_some());
    assert!(
        find_field(&pack_4001, "zz_dropped_sentinel", false).is_none(),
        "4,001st sorted sentinel name must not be retained"
    );
    let partial_proof = pack_4001
        .data
        .provenance
        .iter()
        .find(|p| {
            src_4001
                .provenance_ids
                .iter()
                .any(|id| p["id"].as_str() == Some(id.as_str()))
                && p["coverage_status"] == "partial"
        })
        .expect("partial fieldset provenance linked on source");
    assert_eq!(partial_proof["sampling"]["method"], PARTIAL_LISTING_METHOD);
    assert_eq!(partial_proof["sampling"]["budget"], PARTIAL_LISTING_BUDGET);
    assert!(
        report_4001
            .diagnostics
            .iter()
            .any(|d| d.code == "DISCOVERY_PARTIAL_LISTING")
    );

    // 3. 4,001 rows containing duplicates (3,995 distinct + 6 duplicates): STILL partial!
    let mut duped = wide_names("d", 3995);
    for idx in 0..6 {
        duped.push(format!("d_{idx:05}"));
    }
    assert_eq!(duped.len(), 4001);
    let source_duped = WideSource {
        sample_fields: duped,
        ..WideSource::default()
    };
    let (_, pack_duped, report_duped) = run_api(&r_4000, &World::single(source_duped));
    let src_duped = find_source(&pack_duped, "wide");
    assert_eq!(
        discovery::source_listing_coverage(&pack_duped, &src_duped.provenance_ids),
        ListingCoverage::Partial,
        "4,001-row sentinel must report partial even when duplicates shrink distinct count <= 4000"
    );
    assert!(
        report_duped
            .diagnostics
            .iter()
            .any(|d| d.code == "DISCOVERY_PARTIAL_LISTING")
    );
    let listed_count = pack_duped
        .data
        .fields
        .iter()
        .filter(|f| f["path"].as_str().unwrap().starts_with("d_"))
        .count();
    assert_eq!(listed_count, 3995);

    // 4. Wide cardinalities over a 2-minute window (7,000 fields) and 15-minute window (14,000).
    for (end, cardinality) in [(SHORT_END_2M, 7_000usize), (SHORT_END_15M, 14_000usize)] {
        let r_wide = request(json!({
            "end": end,
            "max_population_fields_per_source": 20
        }));
        let wide_src = WideSource {
            sample_fields: wide_names("w", cardinality),
            ..WideSource::default()
        };
        let (_, pack, _) = run_api(&r_wide, &World::single(wide_src));
        let src = find_source(&pack, "wide");
        assert_eq!(
            discovery::source_listing_coverage(&pack, &src.provenance_ids),
            ListingCoverage::Partial,
            "cardinality={cardinality} end={end}"
        );
        let retained_w = pack
            .data
            .fields
            .iter()
            .filter(|f| f["path"].as_str().unwrap().starts_with("w_"))
            .count();
        assert_eq!(retained_w, 4000);
    }
}

#[test]
fn single_huge_dataset_bounds_rare_kind_fieldsets_and_propagates_partial() {
    // Base sample listing is small (50 fields, non-partial), while a rare-kind full-window
    // listing hits the 4,001 sentinel on a single huge dataset.
    let r = request(json!({
        "max_population_fields_per_source": 10,
        "kind_fields": ["z_extra_kind"],
        "value_fields": ["z_extra_val"]
    }));
    let mut source = WideSource {
        volume: 100_000,
        datasets: vec![("single-huge-dataset".into(), 100_000)],
        sample_fields: {
            let mut f = wide_names("base", 49);
            f.push("event.kind".into());
            f
        },
        rare_fields: wide_names("rare", 12_000),
        ..WideSource::default()
    };
    source.facets.insert(
        "event.kind".into(),
        vec![
            json!({"event.kind": "common", "events": 90_000}),
            json!({"event.kind": "rare", "events": 5_000}),
        ],
    );
    source.facets.insert(
        "z_extra_kind".into(),
        vec![json!({"z_extra_kind": "k1", "events": 250})],
    );
    source.counts.insert("z_extra_kind".into(), 250);
    source.counts.insert("z_extra_val".into(), 120);

    let (probes, pack, report) = run_api(&r, &World::single(source));
    let kind_fieldsets: Vec<&Probe> = probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect();
    assert!(!kind_fieldsets.is_empty());
    assert!(
        kind_fieldsets
            .iter()
            .all(|p| p.query.ends_with(" | fieldset() | head(4001)")),
        "every rare-kind fieldset must be bounded: {kind_fieldsets:?}"
    );
    let src = find_source(&pack, "wide");
    assert_eq!(
        discovery::source_listing_coverage(&pack, &src.provenance_ids),
        ListingCoverage::Partial,
        "partial rare-kind listing must mark source listing coverage partial"
    );
    // Out-of-sample requested kind and value fields were measured and validated even though base
    // sample listing was non-partial and rare-kind listing turned partial.
    let extra_val = find_field(&pack, "z_extra_val", false).expect("z_extra_val measured");
    assert_eq!(extra_val["coverage"]["observed"], true);
    let extra_kind = find_field(&pack, "z_extra_kind", false).expect("z_extra_kind measured");
    assert_eq!(extra_kind["coverage"]["observed"], true);
    assert!(
        pack.data
            .values
            .iter()
            .any(|v| v["field_id"] == extra_val["id"])
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "DISCOVERY_PARTIAL_LISTING")
    );
}

#[test]
fn sparse_empty_recent_listing_falls_back_to_bounded_full_window_listing() {
    let r = request(json!({
        "max_population_fields_per_source": 15,
        "value_fields": ["z_sparse_out"]
    }));
    let mut source = WideSource {
        volume: 500,
        sample_fields: vec![],
        full_fields: Some(wide_names("sp", 11_000)),
        ..WideSource::default()
    };
    source.counts.insert("z_sparse_out".into(), 42);
    let world = World::single(source);

    let (probes, pack, report) = run_api(&r, &world);
    let fieldsets: Vec<&Probe> = probes.iter().filter(|p| p.kind == "fieldset").collect();
    assert_eq!(fieldsets.len(), 2, "sample listing + full-window fallback");
    assert_ne!(fieldsets[0].start, START);
    assert_eq!(fieldsets[1].start, START);
    assert!(fieldsets[0].query.ends_with(" | fieldset() | head(4001)"));
    assert!(fieldsets[1].query.ends_with(" | fieldset() | head(4001)"));
    assert!(
        probes
            .iter()
            .filter(|p| matches!(
                p.kind.as_str(),
                "tag-batch" | "population" | "value-sample" | "value-facet"
            ))
            .all(|p| p.start == START),
        "dependent probes after sparse fallback must use full request window"
    );
    let src = find_source(&pack, "wide");
    assert_eq!(
        discovery::source_listing_coverage(&pack, &src.provenance_ids),
        ListingCoverage::Partial
    );
    let sparse_val = find_field(&pack, "z_sparse_out", false).unwrap();
    assert_eq!(sparse_val["coverage"]["observed"], true);
    assert!(
        pack.data
            .values
            .iter()
            .any(|v| v["field_id"] == sparse_val["id"])
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "DISCOVERY_PARTIAL_LISTING")
    );

    // MCP relay agrees on the exact same sparse wide fallback path.
    let dir = Temp::new();
    let (relay_pack, _) = drive_mcp_relay(&dir, &r, &world);
    let relay_src = find_source(&relay_pack, "wide");
    assert_eq!(
        discovery::source_listing_coverage(&relay_pack, &relay_src.provenance_ids),
        ListingCoverage::Partial
    );
}

#[test]
fn out_of_sample_kind_and_value_fields_unobserved_and_impossible_cap() {
    // 1. Capped partial listing with out-of-sample present value, present kind, and unobserved value.
    let r = request(json!({
        "max_population_fields_per_source": 5,
        "kind_fields": ["z_out_kind"],
        "value_fields": ["z_out_val", "z_unobserved"]
    }));
    let mut source = WideSource {
        sample_fields: wide_names("f", 6_000),
        ..WideSource::default()
    };
    source.counts.insert("z_out_val".into(), 200);
    source.counts.insert("z_out_kind".into(), 300);
    source.counts.insert("z_unobserved".into(), 0);
    source.facets.insert(
        "z_out_kind".into(),
        vec![
            json!({"z_out_kind": "alpha", "events": 200}),
            json!({"z_out_kind": "beta", "events": 100}),
        ],
    );

    let (probes, pack, report) = run_api(&r, &World::single(source.clone()));
    let pop_fields: BTreeSet<String> = probes
        .iter()
        .filter(|p| p.kind == "population")
        .flat_map(|p| p.fields.iter().cloned())
        .collect();
    assert_eq!(pop_fields.len(), 5);
    assert!(pop_fields.contains("z_out_val"));
    assert!(pop_fields.contains("z_out_kind"));
    assert!(pop_fields.contains("z_unobserved"));
    // Previously unknown fields from the retained 4,000 sample are also discovered & measured.
    assert!(pop_fields.iter().any(|name| name.starts_with("f_")));

    let out_val = find_field(&pack, "z_out_val", false).unwrap();
    assert_eq!(out_val["coverage"]["observed"], true);
    assert_eq!(out_val["observation_window"], format!("{START}/{END}"));
    assert!(
        pack.data
            .values
            .iter()
            .any(|v| v["field_id"] == out_val["id"])
    );

    let unobserved = find_field(&pack, "z_unobserved", false).unwrap();
    assert_eq!(unobserved["coverage"]["observed"], false);
    assert_eq!(unobserved["coverage"]["rate"], 0.0);
    assert!(
        pack.data
            .values
            .iter()
            .all(|v| v["field_id"] != unobserved["id"])
    );

    let src = find_source(&pack, "wide");
    assert!(
        src.relationship
            .as_ref()
            .unwrap()
            .record_kinds
            .iter()
            .any(|rk| rk.field == "z_out_kind" && rk.values == ["alpha", "beta"])
    );
    let partial_diag = report
        .diagnostics
        .iter()
        .find(|d| d.code == "DISCOVERY_PARTIAL_LISTING")
        .unwrap();
    assert!(partial_diag.message.contains("z_out_val"));
    assert!(partial_diag.message.contains("z_unobserved"));

    // 2. Contradictory positive value-facet rows for an unobserved undeclared field are rejected.
    let mut bad_source = source.clone();
    bad_source.values.insert(
        "z_unobserved".into(),
        vec![json!({"z_unobserved": "bogus", "events": 5})],
    );
    let bad_world = World::single(bad_source);
    let (_, answers) = bad_world.graph(&r);
    let mut backend = Backend::new(answers, "2026-02-01T00:00:00Z");
    let (bad_pack, bad_report) = discovery::execute(&r, &mut backend);
    assert!(bad_pack.is_none());
    assert!(bad_report.diagnostics.iter().any(|d| {
        d.message
            .contains("Requested value field was not observed or declared")
    }));

    // 3. Uncapped partial listing reserves slot within MAX_MEASURED_FIELDS=4000 for out-of-sample value.
    let r_uncapped = request(json!({
        "value_fields": ["z_out_val"],
        "max_queries": 300
    }));
    let (_, uncapped_pack, _) = run_api(&r_uncapped, &World::single(source));
    let uncapped_src = find_source(&uncapped_pack, "wide");
    assert_eq!(
        uncapped_src
            .evidence
            .as_ref()
            .unwrap()
            .measured_fields
            .as_ref()
            .unwrap()
            .len(),
        4000
    );
    assert_eq!(
        find_field(&uncapped_pack, "z_out_val", false).unwrap()["coverage"]["observed"],
        true
    );
    // The 4,000th listed field remains documented even when displaced from the 4,000 measured slots.
    let displaced = find_field(&uncapped_pack, "f_03999", false).unwrap();
    assert_eq!(displaced["evidence_kind"], "documented");

    // 4. Impossible cap (2 slots, 3 requested kind/value fields) rejected before execution.
    let impossible = request(json!({
        "max_population_fields_per_source": 2,
        "kind_fields": ["z_out_kind"],
        "value_fields": ["z_out_val", "z_unobserved"]
    }));
    assert!(discovery::validate_request(&impossible).is_err());
    assert!(discovery::initial_plan(&impossible).is_err());
    assert!(discovery::admit(&impossible, None, END).is_err());
    assert!(discovery::frontier(&impossible, &BTreeMap::new()).is_err());
    let mut empty_backend = Backend::new(BTreeMap::new(), "2026-02-01T00:00:00Z");
    let (pack_none, err_report) = discovery::execute(&impossible, &mut empty_backend);
    assert!(pack_none.is_none());
    assert!(err_report.captures.is_empty());
}

#[test]
fn targeted_population_fields_skips_listing_and_reports_unknown_coverage() {
    let r = request(json!({
        "sources": [{"repo": "wide", "type": "custom_type"}],
        "population_fields": [{
            "source": {"repo": "wide", "type": "custom_type"},
            "fields": ["z_target_a", "z_target_b", "#Vendor"]
        }],
        "value_fields": ["z_target_a"],
        "max_queries": 30
    }));
    let plan = discovery::initial_plan(&r).unwrap();
    assert_eq!(plan["partial_listing"], true);
    let mut source = WideSource {
        volume: 800,
        sample_fields: vec![], // Even a sparse source works because full window is used!
        ..WideSource::default()
    };
    source.tag_counts.insert("#Vendor".into(), 800);
    source.counts.insert("z_target_a".into(), 600);
    source.counts.insert("z_target_b".into(), 0);
    let world = World::single(source);

    let (probes, pack, report) = run_api(&r, &world);
    assert!(
        probes
            .iter()
            .all(|p| p.kind != "fieldset" && p.kind != "kind-fieldset"),
        "targeted population_fields with partial_listing must skip field listings: {probes:?}"
    );
    // All population/tag/value probes preserve exact source scope and full request window.
    let pop = probes.iter().find(|p| p.kind == "population").unwrap();
    assert_eq!(pop.start, START);
    assert_eq!(pop.end, END);
    assert_eq!(pop.fields, vec!["z_target_a", "z_target_b"]);
    assert!(
        pop.query
            .contains("#repo = \"wide\" | #type = \"custom_type\"")
    );

    let src = find_source(&pack, "wide");
    assert_eq!(
        discovery::source_listing_coverage(&pack, &src.provenance_ids),
        ListingCoverage::Unknown
    );
    let omitted_proof = pack
        .data
        .provenance
        .iter()
        .find(|p| {
            src.provenance_ids
                .iter()
                .any(|id| p["id"].as_str() == Some(id.as_str()))
                && p["coverage_status"] == "incomplete"
        })
        .expect("omitted listing provenance linked on source");
    assert_eq!(
        omitted_proof["sampling"]["method"],
        TARGETED_LISTING_OMITTED_METHOD
    );
    assert_eq!(
        omitted_proof["sampling"]["budget"],
        TARGETED_LISTING_OMITTED_BUDGET
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "DISCOVERY_LISTING_UNKNOWN")
    );

    let target_a = find_field(&pack, "z_target_a", false).unwrap();
    assert_eq!(target_a["coverage"]["observed"], true);
    assert_eq!(target_a["coverage"]["rate"], 0.75);
    assert!(
        pack.data
            .values
            .iter()
            .any(|v| v["field_id"] == target_a["id"])
    );
    let target_b = find_field(&pack, "z_target_b", false).unwrap();
    assert_eq!(target_b["coverage"]["observed"], false);
    assert_eq!(target_b["coverage"]["rate"], 0.0);
    let vendor = find_field(&pack, "Vendor", true).unwrap();
    assert_eq!(vendor["coverage"]["observed"], true);
    assert_eq!(vendor["coverage"]["rate"], 1.0);

    // Mixed multi-source: source_a targeted (Unknown) + source_b bounded wide (Partial).
    let mixed = request(json!({
        "sources": [{"repo": "targeted"}, {"repo": "wide"}],
        "population_fields": [{"source": {"repo": "targeted"}, "fields": ["only_on_a"]}],
        "value_fields": ["only_on_a"],
        "max_population_fields_per_source": 5,
        "max_queries": 100
    }));
    let mut src_a = WideSource::default();
    src_a.counts.insert("only_on_a".into(), 50);
    let mut src_b = WideSource {
        sample_fields: wide_names("b", 5_000),
        ..WideSource::default()
    };
    src_b.counts.insert("only_on_a".into(), 0);
    let (mixed_probes, mixed_pack, _) =
        run_api(&mixed, &World::of(&[("targeted", src_a), ("wide", src_b)]));
    assert!(
        mixed_probes
            .iter()
            .all(|p| !(p.source.repo.as_deref() == Some("targeted") && p.kind == "fieldset"))
    );
    assert!(
        mixed_probes
            .iter()
            .any(|p| p.source.repo.as_deref() == Some("wide") && p.kind == "fieldset")
    );
    assert_eq!(
        discovery::source_listing_coverage(
            &mixed_pack,
            &find_source(&mixed_pack, "targeted").provenance_ids
        ),
        ListingCoverage::Unknown
    );
    assert_eq!(
        discovery::source_listing_coverage(
            &mixed_pack,
            &find_source(&mixed_pack, "wide").provenance_ids
        ),
        ListingCoverage::Partial
    );
}

#[test]
fn oversized_rows_bytes_invalid_shapes_and_incomplete_transports_are_rejected() {
    let r = request(json!({"max_population_fields_per_source": 5}));
    let mut answers = BTreeMap::new();
    let vol = discovery::frontier(&r, &answers).unwrap().pop().unwrap();
    answers.insert(
        discovery::probe_id(r.repository(), &vol),
        vec![json!({"total": 100})],
    );
    let listing = discovery::frontier(&r, &answers).unwrap().pop().unwrap();
    assert_eq!(listing.kind, "fieldset");

    // 1. 4,002 rows rejected by frontier and execution.
    let rows_4002: Vec<Value> = wide_names("f", 4002)
        .into_iter()
        .map(|name| json!({"field": name}))
        .collect();
    let mut answers_4002 = answers.clone();
    answers_4002.insert(
        discovery::probe_id(r.repository(), &listing),
        rows_4002.clone(),
    );
    let err_4002 = discovery::frontier(&r, &answers_4002).unwrap_err();
    assert!(err_4002.message.contains("4001-row limit"), "{err_4002:?}");
    let mut backend_4002 = Backend::new(answers_4002, "2026-02-01T00:00:00Z");
    let (pack_4002, report_4002) = discovery::execute(&r, &mut backend_4002);
    assert!(pack_4002.is_none());
    assert!(
        report_4002
            .diagnostics
            .iter()
            .any(|d| d.message.contains("4001-row limit")),
        "{:?}",
        report_4002.diagnostics
    );

    // 2. 10,000 rows rejected by frontier, execution and MCP relay.
    let rows_10000: Vec<Value> = wide_names("f", 10_000)
        .into_iter()
        .map(|name| json!({"field": name}))
        .collect();
    let mut answers_10000 = answers.clone();
    answers_10000.insert(
        discovery::probe_id(r.repository(), &listing),
        rows_10000.clone(),
    );
    assert!(discovery::frontier(&r, &answers_10000).is_err());

    // 3. Invalid 4,001st sentinel row (empty name, control char, or missing field key) rejected.
    let base_4000: Vec<Value> = wide_names("f", 4000)
        .into_iter()
        .map(|name| json!({"field": name}))
        .collect();
    for bad_row in [
        json!({"field": ""}),
        json!({"field": "bad\u{0000}name"}),
        json!({"wrong_key": "x"}),
    ] {
        let mut bad_sentinel = base_4000.clone();
        bad_sentinel.push(bad_row);
        let mut bad_answers = answers.clone();
        bad_answers.insert(discovery::probe_id(r.repository(), &listing), bad_sentinel);
        assert!(discovery::frontier(&r, &bad_answers).is_err());
        let mut bad_backend = Backend::new(bad_answers, "2026-02-01T00:00:00Z");
        let (none_pack, _) = discovery::execute(&r, &mut bad_backend);
        assert!(none_pack.is_none());
    }

    // 4. MCP relay rejects 4,002 rows, 10,000 rows, and oversized (> MAX_RESULT_BYTES) payloads.
    for (case_name, payload_bytes) in [
        (
            "4002-rows",
            serde_json::to_vec(&json!({"result": rows_4002})).unwrap(),
        ),
        (
            "10000-rows",
            serde_json::to_vec(&json!({"result": rows_10000})).unwrap(),
        ),
        ("oversize-bytes", vec![b' '; MAX_RESULT_BYTES + 16]),
    ] {
        let dir = Temp::new();
        let state = dir.path("state.json");
        let pack = dir.path("pack.json");
        let receipt = dir.path("receipt.json");
        let step = mcp::init_resumable(r.clone(), &state, &pack, &receipt, Transport::Mcp).unwrap();
        let vol_id = step.probes[0]["probe_id"].as_str().unwrap().to_string();
        mcp::dispatch(&state, &vol_id).unwrap();
        let vol_file = dir.path("vol.json");
        write_json(&vol_file, &json!({"result": [{"total": 100}]}));
        let step = mcp::step_resumable(&state, &[(vol_id, vol_file)]).unwrap();
        let list_id = step.probes[0]["probe_id"].as_str().unwrap().to_string();
        mcp::dispatch(&state, &list_id).unwrap();
        let bad_file = dir.path(&format!("{case_name}.json"));
        fs::write(&bad_file, &payload_bytes).unwrap();
        let outcome = mcp::step_resumable(&state, &[(list_id, bad_file)]);
        assert!(
            outcome
                .as_ref()
                .map_or(true, |step| matches!(step.status, "paused" | "failed")
                    && step.answered == 1
                    && !step.diagnostics.is_empty()),
            "case {case_name} must be rejected: {outcome:?}"
        );
        assert!(!pack.exists(), "case {case_name} must not activate pack");
    }

    // 5. Incomplete native transport (metaData.partial=true or failed cleanup) rejected.
    let world = World::single(WideSource {
        sample_fields: wide_names("f", 4001),
        ..WideSource::default()
    });
    let (_, valid_answers) = world.graph(&r);
    let mut partial_transport = Backend::new(valid_answers.clone(), "2026-02-01T00:00:00Z");
    partial_transport.partial_metadata_for = Some(discovery::probe_id(r.repository(), &listing));
    let (pack_none, report) = discovery::execute(&r, &mut partial_transport);
    assert!(pack_none.is_none());
    assert_eq!(report.status, "error");

    let mut bad_cleanup = Backend::new(valid_answers, "2026-02-01T00:00:00Z");
    bad_cleanup.fail_stop = true;
    let (pack_none, report) = discovery::execute(&r, &mut bad_cleanup);
    assert!(pack_none.is_none());
    assert_eq!(report.status, "error");
}

#[test]
fn native_relay_replay_merge_import_check_and_admission_bounds() {
    // 1. Native API, resumable native checkpoint, and MCP relay agree on partial wide source.
    let r = request(json!({
        "max_population_fields_per_source": 5,
        "value_fields": ["z_out_val"],
        "max_queries": 100
    }));
    let mut unsorted = wide_names("f", 4001);
    unsorted.reverse();
    let mut source = WideSource {
        sample_fields: unsorted,
        ..WideSource::default()
    };
    source.counts.insert("z_out_val".into(), 150);
    let world = World::single(source);
    let (_, api_pack, _) = run_api(&r, &world);

    // Resumable MCP relay (replays saved 4,001-row capture at activation).
    let dir = Temp::new();
    let (relay_pack, relay_receipt) = drive_mcp_relay(&dir, &r, &world);
    assert_eq!(
        discovery::source_listing_coverage(
            &relay_pack,
            &find_source(&relay_pack, "wide").provenance_ids
        ),
        ListingCoverage::Partial
    );
    assert!(
        relay_receipt["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "DISCOVERY_PARTIAL_LISTING")
    );
    // Retained field sets match identically between API and MCP relay replay.
    let api_paths: BTreeSet<&str> = api_pack
        .data
        .fields
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    let relay_paths: BTreeSet<&str> = relay_pack
        .data
        .fields
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(api_paths, relay_paths);
    assert!(api_paths.contains("z_out_val"));
    assert!(!api_paths.contains("f_04000"));

    // Resumable native checkpoint replay.
    let native_state = dir.path("native-state.json");
    let native_pack_path = dir.path("native-pack.json");
    let native_receipt_path = dir.path("native-receipt.json");
    mcp::init_resumable(
        r.clone(),
        &native_state,
        &native_pack_path,
        &native_receipt_path,
        Transport::Native,
    )
    .unwrap();
    let (_, answers) = world.graph(&r);
    let mut native_backend = Backend::new(answers, "2026-02-01T00:00:00Z");
    let native_step = mcp::run_native(&native_state, &mut native_backend).unwrap();
    assert_eq!(
        native_step.status, "complete",
        "{:?}",
        native_step.diagnostics
    );
    let native_pack = storage::read_pack(&native_pack_path).unwrap();
    assert_eq!(
        discovery::source_listing_coverage(
            &native_pack,
            &find_source(&native_pack, "wide").provenance_ids
        ),
        ListingCoverage::Partial
    );

    // 2. app::check: measured field passes --require-observed; documented field stays unmeasured.
    let strict_ctx = Context {
        require_observed: true,
        ..Context::default()
    };
    let ok_measured = app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: "#repo = \"wide\" | z_out_val = \"sample-v1\" | count()".into(),
            context: strict_ctx.clone(),
        },
        Some(&api_pack),
    );
    assert_eq!(
        ok_measured.outcome,
        Outcome::Ready,
        "{:?}",
        ok_measured.diagnostics
    );

    let unmeasured_doc = app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: "#repo = \"wide\" | f_03999 = \"x\" | count()".into(),
            context: strict_ctx,
        },
        Some(&api_pack),
    );
    assert_ne!(
        unmeasured_doc.outcome,
        Outcome::Ready,
        "documented-only field from partial listing must not satisfy --require-observed"
    );

    // 3. Merge and import_update preserve omitted fields (never mark not-reobserved) and keep
    // partial provenance until a newer complete listing replaces it.
    let r_old = request(json!({
        "partial_listing": false,
        "start": "2025-12-31T00:00:00Z",
        "end": "2025-12-31T01:00:00Z",
        "max_population_fields_per_source": 5
    }));
    let mut old_src = WideSource {
        sample_fields: vec!["legacy_known".into(), "f_00000".into()],
        ..WideSource::default()
    };
    old_src.counts.insert("legacy_known".into(), 50);
    old_src.counts.insert("f_00000".into(), 50);
    let old_world = World::single(old_src);
    let (_, old_answers) = old_world.graph(&r_old);
    let mut old_backend = Backend::new(old_answers, "2025-12-31T02:00:00Z");
    let (old_pack, _) = discovery::execute(&r_old, &mut old_backend);
    let mut old_pack = old_pack.unwrap();
    old_pack = Pack::new(
        old_pack.environment.clone(),
        "2025-12-31T03:00:00Z".into(),
        old_pack.data.clone(),
    )
    .unwrap();

    let merged = environment::merge(&old_pack, &api_pack).unwrap();
    let legacy_after_merge = find_field(&merged, "legacy_known", false).unwrap();
    assert!(
        legacy_after_merge.get("refresh_status").is_none()
            || legacy_after_merge["refresh_status"].is_null(),
        "omission from partial listing must never mark an earlier field not-reobserved"
    );
    assert_eq!(
        discovery::source_listing_coverage(&merged, &find_source(&merged, "wide").provenance_ids),
        ListingCoverage::Partial
    );

    let imported = environment::import_update(&old_pack, &api_pack, &BTreeSet::new())
        .unwrap()
        .pack;
    assert_eq!(
        discovery::source_listing_coverage(
            &imported,
            &find_source(&imported, "wide").provenance_ids
        ),
        ListingCoverage::Partial
    );

    // A newer complete listing clears partial coverage back to Complete.
    let r_newer = request(json!({
        "start": "2026-01-02T00:00:00Z",
        "end": "2026-01-02T01:00:00Z",
        "max_population_fields_per_source": 5
    }));
    let small_world = World::single(WideSource {
        sample_fields: wide_names("f", 20),
        ..WideSource::default()
    });
    let (_, newer_answers) = small_world.graph(&r_newer);
    let mut newer_backend = Backend::new(newer_answers, "2026-02-02T00:00:00Z");
    let (newer_pack, _) = discovery::execute(&r_newer, &mut newer_backend);
    let newer_pack = Pack::new(
        newer_pack.as_ref().unwrap().environment.clone(),
        environment::earliest_follow_up_start(environment::parse_time(&merged.created_at).unwrap())
            .unwrap(),
        newer_pack.unwrap().data,
    )
    .unwrap();
    let cleared = environment::merge(&merged, &newer_pack).unwrap();
    assert_eq!(
        discovery::source_listing_coverage(&cleared, &find_source(&cleared, "wide").provenance_ids),
        ListingCoverage::Complete
    );

    // 4. Admission cost bounds match witnesses for targeted-only and partial-listing split paths.
    let targeted_req = request(json!({
        "population_fields": [{"source": {"repo": "wide"}, "fields": ["a", "b"]}],
        "max_queries": 100
    }));
    let expected_targeted = discovery::expected_searches(&targeted_req).unwrap();
    let mut cheap_targeted = WideSource::default();
    cheap_targeted.counts.insert("a".into(), 10);
    cheap_targeted.counts.insert("b".into(), 10);
    let (cheap_probes, _, _) = run_api(&targeted_req, &World::single(cheap_targeted));
    assert_eq!(
        cheap_probes.len() as u32,
        expected_targeted.minimum_all_live
    );
    assert_eq!(expected_targeted.low, expected_targeted.minimum_all_live);

    let mut under_budget = targeted_req.clone();
    under_budget.max_queries = expected_targeted.minimum_all_live - 1;
    assert!(discovery::admit(&under_budget, None, END).is_err());
    discovery::admit(&targeted_req, None, END).unwrap();

    // Capped split partial listing with 2 plain kind_fields (one listed, one unlisted):
    // actual executed search count never exceeds expected_high.
    let capped_split = request(json!({
        "max_population_fields_per_source": 2,
        "kind_fields": ["k_in", "k_out"],
        "max_queries": 100
    }));
    let expected_capped = discovery::expected_searches(&capped_split).unwrap();
    let mut split_src = WideSource {
        sample_fields: {
            let mut v = wide_names("f", 4000);
            v[0] = "k_in".into();
            v.push("zz_sentinel".into());
            v
        },
        rare_fields: wide_names("r", 10),
        ..WideSource::default()
    };
    split_src.facets.insert(
        "k_in".into(),
        (0..10)
            .map(|i| json!({"k_in": format!("v{i}"), "events": 5}))
            .collect(),
    );
    split_src
        .facets
        .insert("k_out".into(), vec![json!({"k_out": "only", "events": 5})]);
    split_src.counts.insert("k_in".into(), 50);
    split_src.counts.insert("k_out".into(), 5);
    let (capped_probes, _, _) = run_api(&capped_split, &World::single(split_src));
    assert!(
        capped_probes.len() as u32 <= expected_capped.high,
        "executed {} > expected_high {}",
        capped_probes.len(),
        expected_capped.high
    );
    assert!(capped_probes.len() as u32 >= expected_capped.minimum_all_live);

    // Uncapped split partial listing with out-of-sample value_field: high includes the 201st chunk.
    let uncapped_split = request(json!({
        "value_fields": ["z_out_val"],
        "max_queries": 300
    }));
    let expected_uncapped = discovery::expected_searches(&uncapped_split).unwrap();
    let mut uncapped_src = WideSource {
        sample_fields: wide_names("f", 4001),
        ..WideSource::default()
    };
    uncapped_src.counts.insert("z_out_val".into(), 10);
    let (uncapped_probes, _, _) = run_api(&uncapped_split, &World::single(uncapped_src));
    assert!(
        uncapped_probes.len() as u32 <= expected_uncapped.high,
        "executed {} > expected_high {}",
        uncapped_probes.len(),
        expected_uncapped.high
    );

    // 5. Exhausted query budget mid-run leaves working pack untouched.
    let mut exhausted = r.clone();
    exhausted.max_queries = 2;
    let (_, full_answers) = world.graph(&r);
    let mut limited_backend = Backend::new(full_answers, "2026-02-01T00:00:00Z");
    let (none_pack, limited_report) = discovery::execute(&exhausted, &mut limited_backend);
    assert!(none_pack.is_none());
    assert_eq!(limited_report.status, "error");
    assert!(
        limited_report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("budget exhausted"))
    );
    assert_eq!(limited_report.captures.len(), 2);
}
