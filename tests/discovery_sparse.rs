use cqlmatic::{
    contracts::Diagnostic,
    discovery::{self, DiscoverRequest, Probe},
    environment::Pack,
    mcp::{self, Transport},
    network::{self, SearchBackend},
    sha256_hex, storage,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

static SIGNAL: Mutex<()> = Mutex::new(());

fn request(cap: Option<usize>, ordinary_source: bool) -> DiscoverRequest {
    let mut r: DiscoverRequest = serde_json::from_value(json!({
        "schema_version":1,
        "environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"synthetic_view"},
        "start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z",
        "sources":[{"repo":"sparse","type":"literal,type"}],
        "population_fields":[{"source":{"repo":"sparse","type":"literal,type"},"fields":["field.real","field.zero"]}],
        "value_fields":["field.real"],"max_queries":120,"max_seconds":3600
    })).unwrap();
    r.max_population_fields_per_source = cap;
    if ordinary_source {
        let source = serde_json::from_value(json!({"repo":"recent"})).unwrap();
        r.sources.push(source);
        r.population_fields.push(
            serde_json::from_value(
                json!({"source":{"repo":"recent"},"fields":["field.real","field.zero"]}),
            )
            .unwrap(),
        );
    }
    r
}

#[derive(Default)]
struct Scenario {
    empty_full: bool,
    zero_volume: bool,
}
impl Scenario {
    fn rows(&self, r: &DiscoverRequest, p: &Probe) -> Vec<Value> {
        // Too many events for one listing of the whole window.
        let total = if self.zero_volume { 0 } else { 60_000 };
        match p.kind.as_str() {
            "volume-dataset" if self.zero_volume => vec![json!({"total":0})],
            "volume-dataset" => {
                vec![json!({"#event.dataset":"synthetic","events":total,"total":total})]
            }
            "fieldset"
                if (p.source.repo.as_deref() == Some("sparse") && p.start != r.start)
                    || self.empty_full =>
            {
                vec![]
            }
            "fieldset" => ["field.real", "hint.only", "paired", "#paired", "event.kind"]
                .map(|f| json!({"field":f}))
                .to_vec(),
            "tag-batch" => {
                let counted = if p.start == r.start { total } else { 20 };
                let mut row = json!({"total":counted});
                for (i, f) in p.fields.iter().enumerate() {
                    row[format!("c{i}")] =
                        json!(if matches!(f.as_str(), "#type" | "#event.dataset") {
                            counted
                        } else {
                            0
                        });
                }
                vec![row]
            }
            "record-kind-facet" if p.field.as_deref() == Some("#type") => {
                vec![json!({"#type":"literal,type","events":total})]
            }
            "record-kind-facet" => vec![
                json!({p.field.as_ref().unwrap():"alpha","events":1}),
                json!({p.field.as_ref().unwrap():"beta","events":2}),
            ],
            "kind-fieldset" => vec![json!({"field":"rare.extra"})],
            "population" => {
                let full = p.start == r.start;
                let mut row = json!({"total":if full {total}else{20}});
                for (i, f) in p.fields.iter().enumerate() {
                    row[format!("c{i}")] = json!(if f == "field.real" {
                        if full { 20_000 } else { 10 }
                    } else {
                        0
                    });
                }
                vec![row]
            }
            "value-facet" => vec![json!({p.field.as_ref().unwrap():"sample","events":1})],
            // One projected event over the sample's own window.
            "value-sample" => vec![json!({p.fields[0].as_str():format!("sampled-{}", p.start)})],
            _ => panic!("Unexpected probe {p:?}"),
        }
    }
    fn graph(&self, r: &DiscoverRequest) -> (Vec<Probe>, BTreeMap<String, Vec<Value>>) {
        let mut probes = vec![];
        let mut answers = BTreeMap::new();
        loop {
            let pending = discovery::frontier(r, &answers).unwrap();
            if pending.is_empty() {
                return (probes, answers);
            }
            assert!(probes.len() < 200);
            for p in pending {
                assert!(
                    answers
                        .insert(
                            discovery::probe_id(&r.environment.view, &p),
                            self.rows(r, &p)
                        )
                        .is_none()
                );
                probes.push(p);
            }
        }
    }
}

struct Backend {
    answers: BTreeMap<String, Vec<Value>>,
    calls: Vec<String>,
    stops: usize,
    cancel_after: Option<usize>,
}
impl Backend {
    fn new(answers: BTreeMap<String, Vec<Value>>) -> Self {
        Self {
            answers,
            calls: vec![],
            stops: 0,
            cancel_after: None,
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
            "Unexpected probe {query} {start}/{end}"
        );
        assert!(!self.calls.contains(&id), "Accepted probe repeated: {id}");
        self.calls.push(id);
        Ok(format!("native-job-{}", self.calls.len()))
    }
    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        let index = job
            .strip_prefix("native-job-")
            .unwrap()
            .parse::<usize>()
            .unwrap()
            - 1;
        Ok(
            json!({"done":true,"cancelled":false,"metaData":{},"events":self.answers[&self.calls[index]]}),
        )
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        self.stops += 1;
        if self.cancel_after == Some(self.stops) {
            network::CANCELLED.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
    fn observed_at(&self, _: &str) -> Option<String> {
        Some("2026-02-01T00:00:00Z".into())
    }
}

struct Saved {
    directory: PathBuf,
    state: PathBuf,
    pack: PathBuf,
    receipt: PathBuf,
}
impl Saved {
    fn new(r: DiscoverRequest, transport: Transport) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "cqlmatic-sparse-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let run = Self {
            state: directory.join("state.json"),
            pack: directory.join("pack.json"),
            receipt: directory.join("receipt.json"),
            directory,
        };
        mcp::init_resumable(r, &run.state, &run.pack, &run.receipt, transport).unwrap();
        run
    }
    fn read(&self) -> Value {
        serde_json::from_slice(&fs::read(&self.state).unwrap()).unwrap()
    }
    fn save(&self, v: &Value) {
        storage::Writer::acquire(&self.state)
            .unwrap()
            .commit_bytes(&serde_json::to_vec(v).unwrap(), 64 * 1024 * 1024)
            .unwrap();
    }
    fn legacy(&self, missing: bool) {
        let mut v = self.read();
        let mut binding = serde_json::to_vec(&json!([
            v["request_sha256"],
            v["created_at"],
            v["pack"],
            v["receipt"],
            v["session"]["transport"],
            v["session"]["predecessor_sha256"]
        ]))
        .unwrap();
        if v["discovery_algorithm"] == "bounded-discovery-v8" {
            binding.extend_from_slice(b"\0bounded-discovery-v8");
        }
        if v["discovery_algorithm"] == "bounded-discovery-v6" {
            binding.extend_from_slice(b"\0bounded-discovery-v6");
        }
        if v["discovery_algorithm"] == "bounded-discovery-v5" {
            binding.extend_from_slice(b"\0bounded-discovery-v5");
        }
        if v["discovery_algorithm"] == "bounded-discovery-v4" {
            binding.extend_from_slice(b"\0bounded-discovery-v4");
        }
        if v["discovery_algorithm"] == "bounded-discovery-v3" {
            binding.extend_from_slice(b"\0bounded-discovery-v3");
        }
        v["session"]["binding_sha256"] = json!(sha256_hex(&binding));
        if missing {
            v["session"]
                .as_object_mut()
                .unwrap()
                .remove("sparse_fieldset_fallback");
        } else {
            v["session"]["sparse_fieldset_fallback"] = json!(false);
        }
        self.save(&v);
        mcp::inspect_state(&self.state).unwrap();
    }
    fn answer(&self, p: &Probe, rows: Vec<Value>) -> mcp::StepOutput {
        let id = discovery::probe_id("synthetic_view", p);
        mcp::dispatch(&self.state, &id).unwrap();
        self.settle(p, rows)
    }
    fn settle(&self, p: &Probe, rows: Vec<Value>) -> mcp::StepOutput {
        let id = discovery::probe_id("synthetic_view", p);
        let file = self.directory.join(format!("{id}.json"));
        fs::write(&file, json!({"result":rows}).to_string()).unwrap();
        mcp::step_resumable(&self.state, &[(id, file)]).unwrap()
    }
}
impl Drop for Saved {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}
fn wire(p: &Value) -> Probe {
    let a = &p["mcp"]["arguments"];
    Probe {
        kind: p["kind"].as_str().unwrap().into(),
        source: serde_json::from_value(p["source"].clone()).unwrap(),
        query: a["query_string"].as_str().unwrap().into(),
        start: a["start"].as_str().unwrap().into(),
        end: a["end"].as_str().unwrap().into(),
        fields: serde_json::from_value(p["fields"].clone()).unwrap(),
        field: serde_json::from_value(p["field"].clone()).unwrap(),
    }
}
fn field<'a>(
    pack: &'a Pack,
    r: &DiscoverRequest,
    index: usize,
    path: &str,
    tag: bool,
) -> &'a Value {
    let id = discovery::field_id(&discovery::source_id(&r.sources[index]), path, tag);
    pack.data.fields.iter().find(|f| f["id"] == id).unwrap()
}

#[test]
fn sparse_fallback_matches_api_mcp_and_preserves_actual_windows_and_schema_hints() {
    let _lock = SIGNAL.lock().unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    for cap in [Some(2), None] {
        let r = request(cap, true);
        let scenario = Scenario::default();
        let (probes, answers) = scenario.graph(&r);
        let mut backend = Backend::new(answers);
        let (pack, report) = discovery::execute(&r, &mut backend);
        assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
        let pack = pack.unwrap();
        let saved = Saved::new(r.clone(), Transport::Mcp);
        let mut output = mcp::step(&saved.state, &[]).unwrap();
        let mut relayed = BTreeSet::new();
        while output.status == "needs-probes" {
            let p = wire(&output.probes[0]);
            assert!(relayed.insert(discovery::probe_id(&r.environment.view, &p)));
            output = saved.answer(&p, scenario.rows(&r, &p));
        }
        assert_eq!(output.status, "complete", "{:?}", output.diagnostics);
        assert_eq!(relayed, backend.calls.iter().cloned().collect());
        let relayed_pack = storage::read_pack(&saved.pack).unwrap();
        let full = format!("{}/{}", r.start, r.end);
        let recent = format!("2026-01-01T00:45:00Z/{}", r.end);
        // Each source takes one value sample: the sparse source over the whole window after
        // its fallback listing, the other over the recent window.
        let samples = probes
            .iter()
            .filter(|p| p.kind == "value-sample")
            .map(|p| (p.source.repo.as_deref().unwrap(), p.start.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(samples.len(), 2, "{samples:?}");
        assert!(
            samples.contains(&("sparse", r.start.as_str())),
            "{samples:?}"
        );
        assert!(
            samples
                .iter()
                .any(|(repo, start)| *repo != "sparse" && *start == "2026-01-01T00:45:00Z"),
            "{samples:?}"
        );
        for (index, window) in [(0, &full), (1, &recent)] {
            for (path, tag) in [
                ("field.real", false),
                ("field.zero", false),
                ("hint.only", false),
                ("paired", false),
                ("paired", true),
            ] {
                let f = field(&pack, &r, index, path, tag);
                let other = field(&relayed_pack, &r, index, path, tag);
                assert_eq!(f["coverage"], other["coverage"]);
                assert_eq!(f["observation_window"], other["observation_window"]);
                assert_eq!(
                    f["observation_window"],
                    if path == "field.zero" { &full } else { window }.as_str()
                );
                let proof = pack
                    .data
                    .provenance
                    .iter()
                    .find(|p| p["id"] == f["provenance_ids"][0])
                    .unwrap();
                assert_eq!(proof["observation_window"], f["observation_window"]);
            }
            let hint = field(&pack, &r, index, "hint.only", false);
            assert_eq!(hint["evidence_kind"], "documented");
            assert!(hint["coverage"]["observed"].is_null());
            assert!(hint["coverage"]["rate"].is_null());
            assert_eq!(
                field(&pack, &r, index, "field.zero", false)["coverage"]["observed"],
                false
            );
            let value = &pack.data.values[index];
            let proof = pack
                .data
                .provenance
                .iter()
                .find(|p| p["id"] == value["provenance_ids"][0])
                .unwrap();
            assert_eq!(proof["observation_window"], window.as_str());
            assert_eq!(
                field(&pack, &r, index, "Vendor", true)["observation_window"],
                window.as_str()
            );
        }
        assert_eq!(
            field(&pack, &r, 0, "field.real", false)["coverage"]["rate"],
            1.0 / 3.0
        );
        assert_eq!(
            field(&pack, &r, 1, "field.real", false)["coverage"]["rate"],
            0.5
        );
        assert_eq!(
            probes
                .iter()
                .filter(|p| p.source == r.sources[0] && p.kind == "fieldset")
                .count(),
            2
        );
        assert_eq!(
            probes
                .iter()
                .filter(|p| p.source == r.sources[1] && p.kind == "fieldset")
                .count(),
            1
        );
        for p in probes.iter().filter(|p| p.source == r.sources[0]) {
            assert!(
                p.query
                    .starts_with("#repo = \"sparse\" | #type = \"literal,type\" |")
            );
            if p.kind != "fieldset" {
                assert_eq!(p.start, r.start);
            }
        }
    }
}

#[test]
fn empty_recent_fieldset_defers_auxiliaries_and_reaches_one_fallback() {
    let _lock = SIGNAL.lock().unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    for cap in [None, Some(2)] {
        let r = request(cap, false);
        let scenario = Scenario::default();
        let saved = Saved::new(r.clone(), Transport::Mcp);
        let initial = mcp::step(&saved.state, &[]).unwrap();
        assert_eq!(initial.probes.len(), 1);
        let volume = wire(&initial.probes[0]);
        assert_eq!(volume.kind, "volume-dataset");
        let mut output = saved.answer(&volume, scenario.rows(&r, &volume));
        assert_eq!(output.probes.len(), 1);
        let p = wire(&output.probes[0]);
        assert_eq!(p.kind, "fieldset");
        output = saved.answer(&p, vec![]);
        assert_eq!(output.probes.len(), 1);
        let fallback = wire(&output.probes[0]);
        assert_eq!(fallback.kind, "fieldset");
        assert_eq!(fallback.start, r.start);
        assert_ne!(
            discovery::probe_id(&r.environment.view, &fallback),
            discovery::probe_id(&r.environment.view, &p)
        );
        assert_eq!(mcp::pause(&saved.state).unwrap().status, "paused");
        output = mcp::resume(&saved.state).unwrap();
        assert_eq!(wire(&output.probes[0]), fallback);
        let mut seen = BTreeSet::from([
            discovery::probe_id(&r.environment.view, &p),
            discovery::probe_id(&r.environment.view, &volume),
        ]);
        while output.status == "needs-probes" {
            let p = wire(&output.probes[0]);
            assert!(seen.insert(discovery::probe_id(&r.environment.view, &p)));
            output = saved.answer(&p, scenario.rows(&r, &p));
        }
        assert_eq!(output.status, "complete", "{:?}", output.diagnostics);
    }
}

#[test]
fn full_empty_short_zero_and_insufficient_budget_never_activate() {
    let _lock = SIGNAL.lock().unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    for case in ["full-empty", "short", "zero", "budget"] {
        let mut r = request(Some(2), false);
        if case == "short" {
            r.start = "2026-01-01T00:45:00Z".into();
        }
        if case == "budget" {
            r.max_queries = 2;
        }
        let scenario = Scenario {
            empty_full: case == "full-empty" || case == "short",
            zero_volume: case == "zero",
        };
        // The volume, then the listing unless the volume is zero.
        let mut answers = BTreeMap::new();
        for _ in 0..2 {
            let Ok(pending) = discovery::frontier(&r, &answers) else {
                break;
            };
            for p in pending {
                answers.insert(
                    discovery::probe_id(&r.environment.view, &p),
                    scenario.rows(&r, &p),
                );
            }
        }
        if case == "full-empty" {
            let fallback = discovery::frontier(&r, &answers).unwrap().remove(0);
            answers.insert(discovery::probe_id(&r.environment.view, &fallback), vec![]);
        }
        let mut backend = Backend::new(answers);
        let (pack, report) = discovery::execute(&r, &mut backend);
        assert!(pack.is_none());
        assert_ne!(report.status, "complete");
        assert_eq!(
            backend.calls.len(),
            match case {
                "full-empty" => 3,
                "zero" => 1,
                _ => 2,
            }
        );
        let saved = Saved::new(r.clone(), Transport::Mcp);
        let mut output = mcp::step(&saved.state, &[]).unwrap();
        while output.status == "needs-probes" {
            let p = wire(&output.probes[0]);
            output = saved.answer(&p, scenario.rows(&r, &p));
        }
        assert_eq!(output.status, "failed", "{case}: {:?}", output.diagnostics);
        assert!(!saved.pack.exists());
        assert!(!saved.receipt.exists());
        assert_eq!(mcp::resume(&saved.state).unwrap().status, "failed");
    }
}

#[test]
fn sparse_native_resume_matches_uninterrupted_without_accepted_remote_replay() {
    let _lock = SIGNAL.lock().unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    let r = request(Some(2), false);
    let (_, answers) = Scenario::default().graph(&r);
    let interrupted = Saved::new(r.clone(), Transport::Native);
    let mut backend = Backend::new(answers.clone());
    backend.cancel_after = Some(4);
    assert_eq!(
        mcp::run_native(&interrupted.state, &mut backend)
            .unwrap()
            .status,
        "paused"
    );
    assert_eq!(backend.calls.len(), 4);
    assert!(!interrupted.pack.exists());
    let before = interrupted.read()["session"]["captures"].clone();
    assert_eq!(before.as_object().unwrap().len(), 4);
    network::CANCELLED.store(false, Ordering::Relaxed);
    backend.cancel_after = None;
    mcp::resume(&interrupted.state).unwrap();
    assert_eq!(
        mcp::run_native(&interrupted.state, &mut backend)
            .unwrap()
            .status,
        "complete"
    );
    let uninterrupted = Saved::new(r, Transport::Native);
    let mut other = Backend::new(answers);
    assert_eq!(
        mcp::run_native(&uninterrupted.state, &mut other)
            .unwrap()
            .status,
        "complete"
    );
    assert_eq!(backend.calls, other.calls);
    let a = storage::read_pack(&interrupted.pack).unwrap();
    let b = storage::read_pack(&uninterrupted.pack).unwrap();
    assert_eq!(
        serde_json::to_value(a.data).unwrap(),
        serde_json::to_value(b.data).unwrap()
    );
    for (id, capture) in before.as_object().unwrap() {
        assert_eq!(&interrupted.read()["session"]["captures"][id], capture);
    }
}

#[test]
fn old_session_policy_fails_an_empty_listing_without_a_fallback_search() {
    let _lock = SIGNAL.lock().unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    for missing in [false, true] {
        let r = request(None, false);
        let saved = Saved::new(r.clone(), Transport::Mcp);
        saved.legacy(missing);
        let initial = mcp::step(&saved.state, &[]).unwrap();
        assert_eq!(initial.probes.len(), 1);
        let volume = wire(&initial.probes[0]);
        assert_eq!(volume.kind, "volume-dataset");
        let output = saved.answer(&volume, vec![json!({"total":60_000})]);
        let recent = wire(
            output
                .probes
                .iter()
                .find(|p| p["kind"] == "fieldset")
                .unwrap(),
        );
        assert_ne!(recent.start, r.start);
        let output = saved.answer(&recent, vec![]);
        assert_eq!(output.status, "failed", "{:?}", output.diagnostics);
        assert_eq!(
            output.diagnostics[0].message,
            discovery::EMPTY_FIELD_LISTING
        );
        assert_eq!(mcp::resumable_info(&saved.state).unwrap()["attempts"], 2);
    }
    let saved = Saved::new(request(Some(2), false), Transport::Mcp);
    let mut changed = saved.read();
    changed["session"]["sparse_fieldset_fallback"] = json!(false);
    saved.save(&changed);
    assert!(mcp::inspect_state(&saved.state).is_err());
}

#[test]
fn legacy_native_and_format_two_replay_keep_their_original_empty_sample_failure() {
    let _lock = SIGNAL.lock().unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    for missing in [false, true] {
        let r = request(Some(2), false);
        let scenario = Scenario::default();
        let saved = Saved::new(r.clone(), Transport::Native);
        saved.legacy(missing);
        // The volume, then the empty recent fieldset.
        let mut answers = BTreeMap::new();
        for _ in 0..2 {
            for p in discovery::frontier(&r, &answers).unwrap() {
                answers.insert(
                    discovery::probe_id(&r.environment.view, &p),
                    scenario.rows(&r, &p),
                );
            }
        }
        let mut backend = Backend::new(answers);
        backend.cancel_after = Some(1);
        assert_eq!(
            mcp::run_native(&saved.state, &mut backend).unwrap().status,
            "paused"
        );
        network::CANCELLED.store(false, Ordering::Relaxed);
        backend.cancel_after = None;
        mcp::resume(&saved.state).unwrap();
        assert_eq!(
            mcp::run_native(&saved.state, &mut backend).unwrap().status,
            "failed"
        );
        assert_eq!(backend.calls.len(), 2);
        assert!(!saved.pack.exists());
    }
    let r = request(Some(2), false);
    let scenario = Scenario::default();
    let saved = Saved::new(r.clone(), Transport::Mcp);
    let legacy = saved.directory.join("format-two.json");
    let pack = saved.directory.join("format-two-pack.json");
    let receipt = saved.directory.join("format-two-receipt.json");
    let mut output = mcp::init(r.clone(), &legacy, &pack, &receipt).unwrap();
    while output.status == "needs-probes" {
        let mut answers = vec![];
        for p in output.probes.iter().map(wire) {
            let id = discovery::probe_id(&r.environment.view, &p);
            let file = saved.directory.join(format!("legacy-{id}.json"));
            fs::write(&file, json!({"result":scenario.rows(&r,&p)}).to_string()).unwrap();
            answers.push((id, file));
        }
        output = mcp::step(&legacy, &answers).unwrap();
    }
    assert_eq!(output.status, "failed");
    assert_eq!(output.answered, 2);
    assert!(output.probes.is_empty());
    assert!(!pack.exists());
    assert!(!receipt.exists());
}

/// A capped run with no explicit selection, whose listed `event.kind` holds two kinds.
fn stratified(repo: &str, start: &str) -> DiscoverRequest {
    let mut r = request(Some(1), false);
    r.population_fields.clear();
    r.sources[0].repo = Some(repo.into());
    r.start = start.into();
    r
}
fn kind_listings(probes: &[Probe]) -> Vec<&Probe> {
    probes
        .iter()
        .filter(|p| p.kind == "kind-fieldset")
        .collect()
}
/// Each field's evidence, whether it covers the whole request window, and the kind of search
/// that proves it.
fn field_evidence(pack: &Pack, r: &DiscoverRequest) -> Vec<Value> {
    let whole = format!("{}/{}", r.start, r.end);
    pack.data
        .fields
        .iter()
        .map(|f| {
            let proof = f["provenance_ids"][0].as_str().unwrap();
            json!({"path":f["path"],"is_tag":f["is_tag"],"evidence_kind":f["evidence_kind"],
                "coverage":f["coverage"],"whole_window":f["observation_window"] == whole.as_str(),
                "proof":proof.rsplit(':').nth(1)})
        })
        .collect()
}

#[test]
fn a_listing_of_the_whole_window_takes_no_rare_kind_listing() {
    let _lock = SIGNAL.lock().unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    // An empty recent listing falls back to the whole hour; a request of 15 minutes lists its
    // whole window at once. Either listing already names every field of every kind.
    let mut evidence = vec![];
    for (repo, start) in [
        ("sparse", "2026-01-01T00:00:00Z"),
        ("sparse", "2026-01-01T00:45:00Z"),
    ] {
        let r = stratified(repo, start);
        let (probes, answers) = Scenario::default().graph(&r);
        assert!(kind_listings(&probes).is_empty(), "{start}");
        let facets = probes
            .iter()
            .filter(|p| p.kind == "record-kind-facet")
            .map(|p| p.field.as_deref().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(facets, ["event.kind"], "{start}");
        let populations = probes
            .iter()
            .filter(|p| p.kind == "population")
            .collect::<Vec<_>>();
        assert_eq!(populations.len(), 1);
        assert_eq!(populations[0].fields, vec!["field.real"]);
        assert_eq!(populations[0].start, r.start);
        let mut backend = Backend::new(answers);
        let (pack, report) = discovery::execute(&r, &mut backend);
        assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
        assert_eq!(backend.calls.len(), probes.len());
        let pack = pack.unwrap();
        let hint = field(&pack, &r, 0, "hint.only", false);
        assert_eq!(hint["evidence_kind"], "documented");
        assert!(hint["coverage"]["observed"].is_null());
        assert!(hint["coverage"]["rate"].is_null());
        assert_eq!(
            pack.data.sources[0]["relationship"]["record_kinds"][1],
            json!({"field":"event.kind","values":["alpha","beta"],"truncated":false})
        );
        let fields = field_evidence(&pack, &r);
        assert!(
            fields.iter().all(|f| f["whole_window"] == true),
            "{fields:?}"
        );
        assert!(!fields.iter().any(|f| f["path"] == "rare.extra"));
        evidence.push(fields);
    }
    // The fallback run and the short run hold the same fields, coverage and kinds of proof.
    assert_eq!(evidence[0], evidence[1]);
}

#[test]
fn a_shorter_sample_listing_still_takes_rare_kind_listings() {
    let _lock = SIGNAL.lock().unwrap();
    network::CANCELLED.store(false, Ordering::Relaxed);
    let r = stratified("recent", "2026-01-01T00:00:00Z");
    let (probes, answers) = Scenario::default().graph(&r);
    let listings = kind_listings(&probes);
    assert_eq!(listings.len(), 2);
    for (listing, kind) in listings.iter().zip(["alpha", "beta"]) {
        assert_eq!(listing.field.as_deref(), Some("event.kind"));
        assert!(
            listing.query.ends_with(&format!(
                "event.kind = \"{kind}\" | fieldset() | head(20000)"
            )),
            "{}",
            listing.query
        );
        assert_eq!(listing.start, r.start);
    }
    let mut backend = Backend::new(answers);
    let (pack, report) = discovery::execute(&r, &mut backend);
    assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
    let pack = pack.unwrap();
    // A field only a rare kind lists is a hint over the whole window; the sampled hint keeps
    // the recent one.
    let rare = field(&pack, &r, 0, "rare.extra", false);
    assert_eq!(rare["evidence_kind"], "documented");
    assert!(rare["coverage"]["observed"].is_null());
    assert_eq!(rare["observation_window"], format!("{}/{}", r.start, r.end));
    assert_eq!(
        field(&pack, &r, 0, "hint.only", false)["observation_window"],
        format!("2026-01-01T00:45:00Z/{}", r.end)
    );
}
