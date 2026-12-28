//! Field value shapes: one bounded event sample per measured source, tags only in the pack.
#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::*,
    discovery::{self, DiscoverReport, DiscoverRequest, Probe},
    environment::Pack,
    mcp,
    network::SearchBackend,
    value_shapes,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

const VIEW: &str = "synthetic_view";
const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-01T01:00:00Z";

fn request(sources: &[&str], extra: Value) -> DiscoverRequest {
    let mut value = json!({
        "schema_version":1,
        "environment":{"cloud":"us1","tenant":"0".repeat(32),"view":VIEW},
        "start":START,"end":END,
        "sources":sources.iter().map(|name| json!({"repo":name})).collect::<Vec<_>>(),
        "max_queries":200,"max_seconds":900
    });
    for (key, field) in extra.as_object().unwrap() {
        value[key] = field.clone();
    }
    serde_json::from_value(value).unwrap()
}

/// A synthetic source: its listed fields, the event sample it returns and any requested facet.
#[derive(Clone, Default)]
struct Source {
    volume: u64,
    fields: Vec<String>,
    sample: Vec<Value>,
    facet: Vec<Value>,
}
impl Source {
    fn live(fields: &[&str], sample: Value) -> Self {
        Self {
            volume: 100,
            fields: fields.iter().map(|f| f.to_string()).collect(),
            sample: sample.as_array().unwrap().clone(),
            facet: vec![],
        }
    }
    fn rows(&self, p: &Probe) -> Vec<Value> {
        match p.kind.as_str() {
            "volume" => vec![json!({"events":self.volume})],
            "volume-dataset" => vec![json!({"total":self.volume})],
            "record-kind-facet" => match p.field.as_deref() {
                Some("event.action") => vec![json!({"event.action":"vpn.connect","events":50})],
                _ => vec![],
            },
            "fieldset" | "kind-fieldset" => {
                self.fields.iter().map(|f| json!({"field":f})).collect()
            }
            "tag-batch" | "population" => {
                let mut row = json!({"total":10});
                for index in 0..p.fields.len() {
                    row[format!("c{index}")] = json!(if p.kind == "population" { 5 } else { 0 });
                }
                vec![row]
            }
            "value-sample" => self.sample.clone(),
            "value-facet" => self.facet.clone(),
            other => panic!("unexpected probe {other}"),
        }
    }
}
struct World(BTreeMap<String, Source>);
impl World {
    fn of(sources: &[(&str, Source)]) -> Self {
        Self(
            sources
                .iter()
                .map(|(name, source)| (name.to_string(), source.clone()))
                .collect(),
        )
    }
    fn rows(&self, p: &Probe) -> Vec<Value> {
        self.0[p.source.repo.as_deref().unwrap()].rows(p)
    }
}

fn plan(r: &DiscoverRequest, world: &World) -> Vec<Probe> {
    let mut answers = BTreeMap::new();
    let mut probes = Vec::new();
    loop {
        let pending = discovery::frontier(r, &answers).unwrap();
        if pending.is_empty() {
            return probes;
        }
        for probe in pending {
            answers.insert(discovery::probe_id(VIEW, &probe), world.rows(&probe));
            probes.push(probe);
        }
    }
}

struct Backend<'a> {
    world: &'a World,
    probes: BTreeMap<String, Probe>,
    retrieved: &'static str,
}
impl SearchBackend for Backend<'_> {
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        let id = discovery::probe_id_for(view, query, start, end);
        assert!(self.probes.contains_key(&id), "unplanned search {query}");
        Ok(id)
    }
    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        let rows = self.world.rows(&self.probes[job]);
        Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":rows}))
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Ok(())
    }
    fn observed_at(&self, _: &str) -> Option<String> {
        Some(self.retrieved.into())
    }
}

/// Plan every search, then run them natively; the planned probes and the run's outcome.
fn run(r: &DiscoverRequest, world: &World) -> (Vec<Probe>, Option<Pack>, DiscoverReport) {
    run_retrieved(r, world, "2026-02-01T00:00:00Z")
}
fn run_retrieved(
    r: &DiscoverRequest,
    world: &World,
    retrieved: &'static str,
) -> (Vec<Probe>, Option<Pack>, DiscoverReport) {
    let planned = plan(r, world);
    let mut backend = Backend {
        world,
        probes: planned
            .iter()
            .map(|probe| (discovery::probe_id(VIEW, probe), probe.clone()))
            .collect(),
        retrieved,
    };
    let (pack, report) = discovery::execute(r, &mut backend);
    (planned, pack, report)
}

fn shapes(pack: &Pack, source: &str, path: &str) -> Option<Value> {
    let sid = discovery::source_id(&Scope {
        repo: Some(source.into()),
        ..Scope::default()
    });
    pack.data
        .fields
        .iter()
        .find(|field| field["source_id"] == sid && field["path"] == path)
        .unwrap_or_else(|| panic!("no field {source}/{path}"))
        .get("value_shapes")
        .cloned()
}

fn samples(probes: &[Probe]) -> Vec<&Probe> {
    probes.iter().filter(|p| p.kind == "value-sample").collect()
}

fn network() -> Source {
    Source::live(
        &[
            "destination.ip",
            "Vendor.destination",
            "client.address",
            "status",
        ],
        json!([
            {"destination.ip":"192.0.2.10","Vendor.destination":"192.0.2.10:443","client.address":"192.0.2.20"},
            {"destination.ip":"192.0.2.10","Vendor.destination":"192.0.2.10:8443","client.address":"[2001:db8::5]:443"},
            {"destination.ip":"2001:db8::1","Vendor.destination":"[2001:db8::1]:443","client.address":null}
        ]),
    )
}

#[test]
fn address_fields_show_whether_they_carry_ports() {
    let world = World::of(&[("synthetic-net", network())]);
    for extra in [json!({}), json!({"max_population_fields_per_source":20})] {
        let r = request(&["synthetic-net"], extra.clone());
        let (probes, pack, report) = run(&r, &world);
        let pack = pack.unwrap_or_else(|| panic!("{:?}", report.diagnostics));
        assert_eq!(
            shapes(&pack, "synthetic-net", "destination.ip"),
            Some(json!(["bare_ip"])),
            "{extra}"
        );
        assert_eq!(
            shapes(&pack, "synthetic-net", "Vendor.destination"),
            Some(json!(["ip_with_port"]))
        );
        // One field holding both forms shows both, sorted.
        assert_eq!(
            shapes(&pack, "synthetic-net", "client.address"),
            Some(json!(["bare_ip", "ip_with_port"]))
        );
        // A projected field with no value in the sample has no hints.
        assert_eq!(shapes(&pack, "synthetic-net", "status"), None);
        let sample = samples(&probes);
        assert_eq!(sample.len(), 1, "{extra}");
        assert_eq!(
            sample[0].fields,
            [
                "client.address",
                "destination.ip",
                "Vendor.destination",
                "status"
            ]
        );
        assert!(sample[0].field.is_none());
        // The sample follows population and precedes nothing else in its source.
        let kinds: Vec<_> = probes.iter().map(|p| p.kind.as_str()).collect();
        assert_eq!(kinds.last(), Some(&"value-sample"), "{kinds:?}");
        // Sampled values stay out of the pack; the sample's capture is not a field proof.
        assert!(pack.data.values.is_empty());
        let bytes = serde_json::to_string(&pack).unwrap();
        assert!(!bytes.contains("192.0.2.10") && !bytes.contains("2001:db8::"));
        let sample_index = report
            .captures
            .iter()
            .position(|c| c.probe.kind == "value-sample")
            .unwrap();
        for field in &pack.data.fields {
            for id in field["provenance_ids"].as_array().unwrap() {
                assert!(
                    !id.as_str().unwrap().ends_with(&format!(":{sample_index}")),
                    "{field}"
                );
            }
        }
        // The protected receipt keeps the exact sampled rows for replay.
        assert_eq!(
            report.captures[sample_index].receipt.events,
            network().sample
        );
    }
}

#[test]
fn account_fields_show_a_domain_qualifier_per_source() {
    let world = World::of(&[
        (
            "synthetic-auth",
            Source::live(
                &["user.name", "SourceUserName"],
                json!([{"user.name":"SYNTH\\analyst","SourceUserName":"analyst"},
                       {"user.name":"lab-01.synth\\svc_backup$","SourceUserName":"svc_backup"}]),
            ),
        ),
        ("synthetic-app", Source::live(&["user.name"], json!([]))),
    ]);
    let r = request(&["synthetic-auth", "synthetic-app"], json!({}));
    let (probes, pack, report) = run(&r, &world);
    let pack = pack.unwrap_or_else(|| panic!("{:?}", report.diagnostics));
    assert_eq!(
        shapes(&pack, "synthetic-auth", "user.name"),
        Some(json!(["domain_user"]))
    );
    assert_eq!(
        shapes(&pack, "synthetic-auth", "SourceUserName"),
        Some(json!(["text"]))
    );
    // The same path in another source does not inherit them; an empty sample adds nothing.
    assert_eq!(shapes(&pack, "synthetic-app", "user.name"), None);
    assert_eq!(samples(&probes).len(), 2);
    let bytes = serde_json::to_string(&pack).unwrap();
    assert!(!bytes.contains("analyst") && !bytes.contains("svc_backup"));
}

#[test]
fn people_and_event_names_are_not_labelled_as_hosts() {
    let world = World::of(&[(
        "synthetic-vpn",
        Source::live(
            &["event.action", "host.name", "user.name"],
            json!([
                {"event.action":"vpn.connect","host.name":"gw-1.example.com","user.name":"rosa.ruiz"},
                {"event.action":"user.session.start","host.name":"gw-2.corp.local","user.name":"carol.clark"}
            ]),
        ),
    )]);
    let (_, pack, report) = run(&request(&["synthetic-vpn"], json!({})), &world);
    let pack = pack.unwrap_or_else(|| panic!("{:?}", report.diagnostics));
    for (field, label) in [
        ("event.action", "text"),
        ("host.name", "hostname"),
        ("user.name", "text"),
    ] {
        assert_eq!(
            shapes(&pack, "synthetic-vpn", field),
            Some(json!([label])),
            "{field}"
        );
    }
}

/// Releases through 0.1.20 labelled every dotted name as a host. The same import still repeats.
#[test]
fn an_observation_with_the_earlier_host_label_replays_unchanged() {
    let result = json!({"result":[
        {"client.address":"gw-1.example.com","user.name":"rosa.ruiz","status":"cmd.exe"},
        {"client.address":"192.0.2.10","user.name":"analyst","status":"vpn.connect"}
    ]});
    let mut earlier = observe(&result, None).unwrap();
    let relabel = |saved: &mut cqlmatic::inventory::QueryObservation, labels: [&[&str]; 3]| {
        for (field, labels) in saved.fields.iter_mut().zip(labels) {
            field.value_shapes = labels.iter().map(|label| label.to_string()).collect();
        }
        saved.id.clear();
        saved.id = cqlmatic::sha256_hex(&serde_json::to_vec(&saved).unwrap());
        saved.validate().unwrap();
    };
    relabel(
        &mut earlier,
        [
            &["bare_ip", "hostname"],
            &["hostname", "text"],
            &["hostname", "text"],
        ],
    );
    assert_eq!(observe(&result, Some(&earlier)).unwrap(), earlier);
    // Any other difference is still refused.
    let mut altered = earlier.clone();
    relabel(
        &mut altered,
        [&["bare_ip"], &["hostname", "text"], &["hostname", "text"]],
    );
    assert!(observe(&result, Some(&altered)).is_err());
}

#[test]
fn the_sample_projects_at_most_twenty_prioritized_eligible_fields() {
    let mut fields: Vec<String> = (1..=25).map(|i| format!("p{i:04}")).collect();
    fields.extend(
        [
            "Vendor.destination",
            "destination.ip",
            "#Vendor",
            "@rawstring",
            "items[].id",
            "wild*card",
            "items[0].id",
            "@timestamp",
            "Cps.version",
        ]
        .map(String::from),
    );
    let names: Vec<&str> = fields.iter().map(String::as_str).collect();
    let mut source = Source::live(&names, json!([]));
    // Too many events for one listing of the whole window.
    source.volume = 100_000;
    let world = World::of(&[("synthetic-wide", source)]);
    let r = request(&["synthetic-wide"], json!({}));
    let probes = plan(&r, &world);
    let sample = samples(&probes);
    assert_eq!(sample.len(), 1);
    let mut expected = vec!["destination.ip", "Vendor.destination", "items[0].id"];
    let plain: Vec<String> = (1..=17).map(|i| format!("p{i:04}")).collect();
    expected.extend(plain.iter().map(String::as_str));
    assert_eq!(sample[0].fields, expected);
    let query = &sample[0].query;
    let head = query.find("head(10)").unwrap();
    let select = query.find("select([").unwrap();
    assert!(query.starts_with("#repo") && head < select, "{query}");
    for excluded in [
        "#Vendor",
        "@rawstring",
        "items[].id",
        "wild*card",
        "@timestamp",
    ] {
        assert!(!query.contains(excluded), "{excluded} in {query}");
    }
    // The sample covers the recent window and its identity is stable.
    assert_eq!(sample[0].start, "2026-01-01T00:45:00Z");
    assert_eq!(sample[0].end, END);
    assert_eq!(
        discovery::probe_id(VIEW, sample[0]),
        discovery::probe_id(VIEW, samples(&plan(&r, &world))[0])
    );

    // An explicit selection keeps its own order.
    let r = request(
        &["synthetic-wide"],
        json!({"population_fields":[{"source":{"repo":"synthetic-wide"},
            "fields":["p0003","#Vendor","p0001","destination.ip","@rawstring"]}]}),
    );
    let sample = plan(&r, &world)
        .into_iter()
        .filter(|p| p.kind == "value-sample")
        .collect::<Vec<_>>();
    assert_eq!(sample.len(), 1);
    assert_eq!(sample[0].fields, ["p0003", "p0001", "destination.ip"]);
}

#[test]
fn sources_without_an_eligible_measured_field_take_no_sample() {
    let world = World::of(&[
        (
            "synthetic-tags",
            Source::live(&["#Vendor", "@rawstring"], json!([])),
        ),
        ("synthetic-quiet", Source::default()),
        ("synthetic-live", Source::live(&["user"], json!([]))),
    ]);
    let r = request(
        &["synthetic-tags", "synthetic-quiet", "synthetic-live"],
        json!({}),
    );
    let (probes, pack, report) = run(&r, &world);
    assert!(pack.is_some(), "{:?}", report.diagnostics);
    let sample = samples(&probes);
    assert_eq!(sample.len(), 1);
    assert_eq!(sample[0].source.repo.as_deref(), Some("synthetic-live"));
    let r = request(
        &["synthetic-tags", "synthetic-live"],
        json!({"depth":"sources-only"}),
    );
    let (probes, pack, _) = run(&r, &world);
    assert!(pack.is_some());
    assert!(samples(&probes).is_empty());
    assert_eq!(probes.len(), 2);
}

#[test]
fn malformed_samples_activate_nothing() {
    let r = request(&["synthetic-net"], json!({}));
    let eleven: Vec<Value> = (0..11)
        .map(|i| json!({"destination.ip":format!("192.0.2.{i}")}))
        .collect();
    for (case, rows, code) in [
        (
            "unprojected key",
            json!([{"destination.ip":"192.0.2.1","other.field":"x"}]),
            "DISCOVERY_EVIDENCE",
        ),
        (
            "raw message",
            json!([{"destination.ip":"192.0.2.1","@rawstring":"x"}]),
            "DISCOVERY_EVIDENCE",
        ),
        (
            "contradictory selector",
            json!([{"destination.ip":"192.0.2.1","#repo":"elsewhere"}]),
            "DISCOVERY_EVIDENCE",
        ),
        // The search layer already refuses rows that are not objects.
        ("nonobject", json!(["192.0.2.1"]), "SEARCH_ROW_LIMIT"),
        ("eleven rows", Value::Array(eleven), "DISCOVERY_EVIDENCE"),
    ] {
        let mut source = network();
        source.sample = rows.as_array().unwrap().clone();
        let world = World::of(&[("synthetic-net", source)]);
        let (_, pack, report) = run(&r, &world);
        assert!(pack.is_none(), "{case}");
        assert_eq!(report.diagnostics[0].code, code, "{case}");
    }
    // Host metadata and the matching selector are accepted and never recorded.
    let mut source = network();
    source.sample = vec![json!({"destination.ip":"192.0.2.1","#repo":"synthetic-net",
        "@timestamp":1767225600000u64,"@id":"synthetic-id"})];
    let world = World::of(&[("synthetic-net", source)]);
    let (_, pack, report) = run(&r, &world);
    let pack = pack.unwrap_or_else(|| panic!("{:?}", report.diagnostics));
    assert_eq!(
        shapes(&pack, "synthetic-net", "destination.ip"),
        Some(json!(["bare_ip"]))
    );
    assert_eq!(shapes(&pack, "synthetic-net", "Vendor.destination"), None);
}

#[test]
fn the_pack_keeps_no_sampled_value() {
    let canary = Source::live(
        &["url.full", "event.payload", "user.name"],
        json!([{"url.full":"https://intranet.example/private/canary-path-7f3a",
            "event.payload":{"canary-key-91b2":"canary-value-44c1"},
            "user.name":"canary-user-0d9e"}]),
    );
    let world = World::of(&[("synthetic-privacy", canary.clone())]);
    let r = request(&["synthetic-privacy"], json!({}));
    assert!(r.value_fields.is_empty());
    let (_, pack, report) = run(&r, &world);
    let pack = pack.unwrap_or_else(|| panic!("{:?}", report.diagnostics));
    let bytes = serde_json::to_string(&pack).unwrap();
    assert!(!bytes.contains("canary"), "{bytes}");
    assert!(!bytes.contains("intranet"));
    assert!(pack.data.values.is_empty());
    assert_eq!(
        shapes(&pack, "synthetic-privacy", "url.full"),
        Some(json!(["url"]))
    );
    assert_eq!(
        shapes(&pack, "synthetic-privacy", "event.payload"),
        Some(json!(["object"]))
    );
    // The protected receipt retains the original evidence.
    let receipt = serde_json::to_string(&report.captures).unwrap();
    assert!(receipt.contains("canary-value-44c1"));

    // A requested value facet keeps only its positive literals; zero-count rows neither enter
    // `data.values` nor leak shapes back during `env inspect`.
    let mut requested = canary.clone();
    requested.facet = vec![
        json!({"user.name":"requested-literal-5e21","events":3}),
        json!({"user.name":"192.0.2.44","events":0}),
    ];
    let world = World::of(&[("synthetic-privacy", requested)]);
    let r = request(
        &["synthetic-privacy"],
        json!({"value_fields":["user.name"]}),
    );
    let (_, pack, report) = run(&r, &world);
    let pack = pack.unwrap_or_else(|| panic!("{:?}", report.diagnostics));
    let bytes = serde_json::to_string(&pack).unwrap();
    assert!(bytes.contains("requested-literal-5e21"));
    assert!(!bytes.contains("192.0.2.44"), "{bytes}");
    assert!(!bytes.contains("canary-user-0d9e"));
    assert_eq!(pack.data.values.len(), 1);
    assert_eq!(
        shapes(&pack, "synthetic-privacy", "user.name"),
        Some(json!(["text"]))
    );
    let dir = Dir::new();
    let pack_path = dir.0.join("requested-pack.json");
    fs::write(&pack_path, serde_json::to_vec(&pack).unwrap()).unwrap();
    let run_inspect = |args: &[&str]| -> Value {
        let output = cli_support::command_in(&dir.0)
            .arg("env")
            .arg("inspect")
            .arg(&pack_path)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let field_view = run_inspect(&["--field", "user.name"]);
    assert_eq!(field_view["fields"][0]["value_shapes"], json!(["text"]));
    let full_view = run_inspect(&["--full"]);
    assert!(full_view.get("enriched").is_none(), "{full_view}");
    assert_eq!(full_view["content_digest"], pack.content_digest);
    let inspected_user = full_view["data"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "user.name")
        .unwrap();
    assert_eq!(inspected_user["value_shapes"], json!(["text"]));

    // A value facet whose rows all have zero count stores no value sample and no extra shape.
    let mut zero_only = canary;
    zero_only.facet = vec![json!({"user.name":"192.0.2.44","events":0})];
    let world = World::of(&[("synthetic-privacy", zero_only)]);
    let (_, pack, report) = run(&r, &world);
    let pack = pack.unwrap_or_else(|| panic!("{:?}", report.diagnostics));
    assert!(pack.data.values.is_empty());
    assert_eq!(
        shapes(&pack, "synthetic-privacy", "user.name"),
        Some(json!(["text"]))
    );
    pack.validate().unwrap();
}

#[test]
fn a_field_keeps_the_same_eight_shapes_in_any_order() {
    let values = [
        json!(["a"]),
        json!("192.0.2.1"),
        json!(true),
        json!("192.0.2.0/24"),
        json!(1.5),
        json!("SYNTH\\analyst"),
        json!("analyst@corp.example"),
        json!(1_700_000_000_123u64),
        json!(1_700_000_000u64),
        json!("0123456789abcdef".repeat(2)),
    ];
    let expected = json!(value_shapes::VALUE_SHAPES[..8]);
    for rotation in [0, 3, 7] {
        let mut rows: Vec<Value> = values
            .iter()
            .map(|value| json!({"mixed.value":value}))
            .collect();
        rows.rotate_left(rotation);
        if rotation == 7 {
            rows.reverse();
        }
        let world = World::of(&[(
            "synthetic-mixed",
            Source::live(&["mixed.value"], Value::Array(rows)),
        )]);
        let (_, pack, report) = run(&request(&["synthetic-mixed"], json!({})), &world);
        let pack = pack.unwrap_or_else(|| panic!("{:?}", report.diagnostics));
        assert_eq!(
            shapes(&pack, "synthetic-mixed", "mixed.value"),
            Some(expected.clone())
        );
    }
}

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-shapes-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn answer(dir: &Dir, world: &World, probe: &Value, index: usize) -> (String, PathBuf) {
    let probe: Probe = Probe {
        kind: probe["kind"].as_str().unwrap().into(),
        source: serde_json::from_value(probe["source"].clone()).unwrap(),
        query: probe["mcp"]["arguments"]["query_string"]
            .as_str()
            .unwrap()
            .into(),
        start: probe["mcp"]["arguments"]["start"].as_str().unwrap().into(),
        end: probe["mcp"]["arguments"]["end"].as_str().unwrap().into(),
        fields: serde_json::from_value(probe["fields"].clone()).unwrap(),
        field: serde_json::from_value(probe["field"].clone()).unwrap(),
    };
    let path = dir.0.join(format!("answer-{index}.json"));
    fs::write(
        &path,
        serde_json::to_vec(&json!({"result":world.rows(&probe)})).unwrap(),
    )
    .unwrap();
    (discovery::probe_id(VIEW, &probe), path)
}

#[test]
fn relayed_mcp_runs_record_the_same_shapes() {
    let world = World::of(&[("synthetic-net", network())]);
    for resumable in [false, true] {
        let dir = Dir::new();
        let (state, pack, receipt) = (
            dir.0.join("state.json"),
            dir.0.join("pack.json"),
            dir.0.join("receipt.json"),
        );
        let r = request(&["synthetic-net"], json!({}));
        let mut output = if resumable {
            mcp::init_resumable(r, &state, &pack, &receipt, mcp::Transport::Mcp)
        } else {
            mcp::init(r, &state, &pack, &receipt)
        }
        .unwrap();
        let mut index = 0;
        while output.status == "needs-probes" {
            let probes = output
                .probes
                .iter()
                .take(if resumable { 1 } else { usize::MAX })
                .cloned()
                .collect::<Vec<_>>();
            let answers = probes
                .iter()
                .map(|probe| {
                    index += 1;
                    answer(&dir, &world, probe, index)
                })
                .collect::<Vec<_>>();
            if resumable {
                mcp::dispatch(&state, &answers[0].0).unwrap();
            }
            output = mcp::step(&state, &answers).unwrap();
        }
        assert_eq!(output.status, "complete", "{:?}", output.diagnostics);
        let written: Pack = serde_json::from_slice(&fs::read(&pack).unwrap()).unwrap();
        assert_eq!(
            shapes(&written, "synthetic-net", "destination.ip"),
            Some(json!(["bare_ip"]))
        );
        assert_eq!(
            shapes(&written, "synthetic-net", "Vendor.destination"),
            Some(json!(["ip_with_port"]))
        );
        assert!(!fs::read_to_string(&pack).unwrap().contains("192.0.2.10"));
    }
}

#[test]
fn shape_lists_in_packs_are_strict() {
    let environment: EnvironmentId =
        serde_json::from_value(json!({"cloud":"us1","tenant":"0".repeat(32),"view":VIEW})).unwrap();
    let world = World::of(&[("synthetic-net", network())]);
    let (_, pack, _) = run(&request(&["synthetic-net"], json!({})), &world);
    let pack = pack.unwrap();
    assert_eq!(pack.environment, environment);
    let index = pack
        .data
        .fields
        .iter()
        .position(|f| f["path"] == "destination.ip")
        .unwrap();
    let with = |shapes: Value| {
        let mut copy = pack.clone();
        copy.data.fields[index]["value_shapes"] = shapes;
        copy.content_digest = copy.digest().unwrap();
        copy.validate()
    };
    let nine = json!(value_shapes::VALUE_SHAPES[..9]);
    for (case, bad) in [
        ("unknown", json!(["ipv4"])),
        ("uppercase", json!(["BARE_IP"])),
        ("unsorted", json!(["ip_with_port", "bare_ip"])),
        ("duplicate", json!(["bare_ip", "bare_ip"])),
        ("nine", nine),
    ] {
        let error = with(bad).unwrap_err();
        assert_eq!(error.code, "PACK_INTEGRITY", "{case}");
        assert!(error.message.contains("value shapes"), "{case}");
    }
    for bad in [json!([1]), json!("bare_ip"), json!(null)] {
        assert_eq!(with(bad).unwrap_err().code, "PACK_RECORD");
    }
    with(json!([])).unwrap();
    with(json!(value_shapes::VALUE_SHAPES[..8])).unwrap();
    // A field without the property is valid, and writers omit empty sets.
    let status = pack
        .data
        .fields
        .iter()
        .find(|f| f["path"] == "status")
        .unwrap();
    assert!(status.get("value_shapes").is_none());
    pack.validate().unwrap();
}

fn observe(
    result: &Value,
    retained: Option<&cqlmatic::inventory::QueryObservation>,
) -> Result<cqlmatic::inventory::QueryObservation, Diagnostic> {
    let environment: EnvironmentId =
        serde_json::from_value(json!({"cloud":"us1","tenant":"0".repeat(32),"view":VIEW})).unwrap();
    cqlmatic::inventory::QueryObservation::from_result_or_replay(
        b"#type=synthetic | select([client.address, user.name, status])",
        result.to_string().as_bytes(),
        environment,
        Scope {
            type_: Some("synthetic".into()),
            ..Scope::default()
        },
        START.into(),
        END.into(),
        "2026-01-01T01:05:00Z".into(),
        cqlmatic::inventory::QueryResultAssertion::ExactQueryResultTargetWindow,
        std::env::temp_dir()
            .join("synthetic-value-shapes-audit.json")
            .to_string_lossy()
            .into_owned(),
        retained,
    )
}

#[test]
fn saved_observations_record_shapes_and_replay_exactly() {
    let result = json!({"result":[
        {"client.address":"192.0.2.10","user.name":"SYNTH\\analyst","status":0,"@timestamp":1},
        {"client.address":"192.0.2.10:443","user.name":"analyst","status":false,"#type":"synthetic"},
        {"client.address":"","user.name":null,"status":[]}
    ]});
    let fresh = observe(&result, None).unwrap();
    let fields = serde_json::to_value(&fresh.fields).unwrap();
    // Counts are unchanged; each positive value adds one shape and empty values none.
    assert_eq!(
        fields,
        json!([
            {"field":"client.address","positive_rows":2,"value_shapes":["bare_ip","ip_with_port"]},
            {"field":"status","positive_rows":2,"value_shapes":["boolean","integer"]},
            {"field":"user.name","positive_rows":2,"value_shapes":["domain_user","text"]}
        ])
    );
    assert!(
        !serde_json::to_string(&fresh)
            .unwrap()
            .contains("192.0.2.10")
    );
    // A record with shapes replays only when the whole recomputation matches.
    assert_eq!(observe(&result, Some(&fresh)).unwrap(), fresh);
    let mut wrong = fresh.clone();
    wrong.fields[1].value_shapes = vec!["integer".into()];
    assert!(observe(&result, Some(&wrong)).is_err());

    // A record saved before shapes existed replays without them, under its own ID.
    let mut legacy_value = serde_json::to_value(&fresh).unwrap();
    for field in legacy_value["fields"].as_array_mut().unwrap() {
        field.as_object_mut().unwrap().remove("value_shapes");
    }
    // The ID commits to the record in field order, as the earlier writer serialized it.
    let mut legacy: cqlmatic::inventory::QueryObservation =
        serde_json::from_value(legacy_value).unwrap();
    legacy.id.clear();
    legacy.id = cqlmatic::sha256_hex(&serde_json::to_vec(&legacy).unwrap());
    legacy.validate().unwrap();
    let bytes = serde_json::to_string(&legacy).unwrap();
    assert!(!bytes.contains("value_shapes"));
    let replayed = observe(&result, Some(&legacy)).unwrap();
    assert_eq!(replayed, legacy);
    assert_eq!(serde_json::to_string(&replayed).unwrap(), bytes);
    assert_ne!(replayed.id, fresh.id);

    // With a recomputed fingerprint, an invalid shape list is refused for its own reason.
    let nine: Vec<String> = value_shapes::VALUE_SHAPES[..9]
        .iter()
        .map(|t| t.to_string())
        .collect();
    for bad in [
        vec!["ipv4".to_string()],
        vec!["text".into(), "bare_ip".into()],
        vec!["text".into(), "text".into()],
        nine,
    ] {
        let mut invalid = fresh.clone();
        invalid.fields[0].value_shapes = bad.clone();
        invalid.id.clear();
        invalid.id = cqlmatic::sha256_hex(&serde_json::to_vec(&invalid).unwrap());
        let error = invalid.validate().unwrap_err();
        assert!(error.message.contains("value shapes"), "{bad:?}: {error:?}");
    }
    // Shapes alone never make a field positive.
    let mut shapes_only = fresh.clone();
    shapes_only.fields[0].positive_rows = 0;
    shapes_only.id.clear();
    shapes_only.id = cqlmatic::sha256_hex(&serde_json::to_vec(&shapes_only).unwrap());
    assert!(shapes_only.validate().is_err());
}

#[test]
fn refresh_and_import_keep_each_record_its_own_shapes() {
    use cqlmatic::environment;
    let r = request(&["synthetic-net", "synthetic-auth"], json!({}));
    let auth = Source::live(&["user.name"], json!([{"user.name":"SYNTH\\analyst"}]));
    let mut first = network();
    first.fields.push("legacy.only".into());
    first.sample[0]["legacy.only"] = json!("192.0.2.0/24");
    let world = World::of(&[("synthetic-net", first), ("synthetic-auth", auth.clone())]);
    let old = run(&r, &world).1.unwrap();
    assert_eq!(
        shapes(&old, "synthetic-net", "legacy.only"),
        Some(json!(["cidr"]))
    );

    // A fresh measurement replaces each field with its own new shapes, including none; an
    // unmeasured field keeps its historical ones beside the marker; the other source is kept.
    let mut second = network();
    second.sample = vec![json!({"destination.ip":"192.0.2.10:8080"})];
    let world = World::of(&[("synthetic-net", second), ("synthetic-auth", auth)]);
    // A later window, so the new measurements are ordered after the old ones.
    let mut r_net = request(&["synthetic-net"], json!({}));
    r_net.start = "2026-01-01T01:00:00Z".into();
    r_net.end = "2026-01-01T02:00:00Z".into();
    let new = run_retrieved(&r_net, &world, "2026-02-02T00:00:00Z")
        .1
        .unwrap();
    let merged = environment::merge(&old, &new).unwrap();
    assert_eq!(
        shapes(&merged, "synthetic-net", "destination.ip"),
        Some(json!(["ip_with_port"]))
    );
    assert_eq!(shapes(&merged, "synthetic-net", "Vendor.destination"), None);
    assert_eq!(
        shapes(&merged, "synthetic-net", "legacy.only"),
        Some(json!(["cidr"]))
    );
    let sid = discovery::source_id(&Scope {
        repo: Some("synthetic-net".into()),
        ..Scope::default()
    });
    let legacy = merged
        .data
        .fields
        .iter()
        .find(|f| f["source_id"] == sid && f["path"] == "legacy.only")
        .unwrap();
    // Outside the new measured batch the old record stays whole, its window and hints alike.
    let old_legacy = old
        .data
        .fields
        .iter()
        .find(|f| f["source_id"] == sid && f["path"] == "legacy.only")
        .unwrap();
    assert_eq!(legacy, old_legacy);
    assert_eq!(
        shapes(&merged, "synthetic-auth", "user.name"),
        Some(json!(["domain_user"]))
    );
    merged.validate().unwrap();

    // Appending identical history changes nothing; the same record ID with other shapes is a
    // conflict, not a union.
    let later = |data: cqlmatic::environment::PackData| {
        Pack::new(old.environment.clone(), discovery::timestamp(), data).unwrap()
    };
    let same = environment::import_history(&old, &later(old.data.clone())).unwrap();
    assert_eq!(same.data, old.data);
    let mut changed = old.data.clone();
    let index = changed
        .fields
        .iter()
        .position(|f| f["path"] == "destination.ip")
        .unwrap();
    changed.fields[index]["value_shapes"] = json!(["bare_ip", "ip_with_port"]);
    assert!(environment::import_history(&old, &later(changed)).is_err());
}
