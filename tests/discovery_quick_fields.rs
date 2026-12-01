use cqlmatic::{discovery::DiscoverRequest, environment::Pack, mcp, storage};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Command};

const TAGS: [&str; 8] = [
    "#Cps.version",
    "#Vendor",
    "#custom.a",
    "#custom.b",
    "#custom.c",
    "#custom.d",
    "#ecs.version",
    "#event.outcome",
];
const METADATA: [&str; 9] = [
    "@id",
    "@ingesttimestamp",
    "@rawstring",
    "@sourcetype",
    "@timestamp",
    "@timestamp.nanos",
    "@timezone",
    "@version",
    "Cps.version",
];
const VENDOR: [&str; 5] = [
    "Vendor.action",
    "Vendor.message",
    "Vendor.reason",
    "Vendor.source",
    "Vendor.zzkind",
];
const ANALYST: [&str; 15] = [
    "destination.ip",
    "destination.port",
    "dns.question.name",
    "event.action",
    "event.category",
    "host.name",
    "http.request.method",
    "network.direction",
    "network.protocol",
    "process.name",
    "source.ip",
    "source.port",
    "url.full",
    "user.id",
    "user.name",
];

struct Relay(PathBuf);

impl Relay {
    fn new(test: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("cqlmatic-quick-{test}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }

    fn run(&self, request: DiscoverRequest, sampled: &[&str], rare: &[&str]) -> (Vec<Value>, Pack) {
        let state = self.0.join("state.json");
        let pack = self.0.join("pack.json");
        let receipt = self.0.join("receipt.json");
        let answer = self.0.join("answer.json");
        let max_queries = request.max_queries as usize;
        let mut output =
            mcp::init_resumable(request, &state, &pack, &receipt, mcp::Transport::Mcp).unwrap();
        let mut searches = Vec::new();
        while output.status == "needs-probes" {
            assert!(searches.len() < max_queries);
            let probe = output.probes.remove(0);
            let id = probe["probe_id"].as_str().unwrap();
            mcp::dispatch(&state, id).unwrap();
            fs::write(
                &answer,
                json!({"result": rows(&probe, sampled, rare)}).to_string(),
            )
            .unwrap();
            output = mcp::step_resumable(&state, &[(id.into(), answer.clone())]).unwrap();
            searches.push(probe);
        }
        assert_eq!(output.status, "complete", "{:?}", output.diagnostics);
        assert_eq!(output.cost.searches.used as usize, searches.len());
        (searches, storage::read_pack(&pack).unwrap())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request() -> DiscoverRequest {
    let environment: Value =
        serde_json::from_str(include_str!("../examples/environment.json")).unwrap();
    serde_json::from_value(json!({
        "schema_version": 1,
        "environment": environment,
        "start": "2026-01-01T00:45:00Z",
        "end": "2026-01-01T01:00:00Z",
        "sources": [{"repo":"synthetic"}],
        "max_population_fields_per_source": 20,
        "max_queries": 40,
        "max_seconds": 3600
    }))
    .unwrap()
}

fn rows(probe: &Value, sampled: &[&str], rare: &[&str]) -> Vec<Value> {
    let listing = |fields: &[&str]| fields.iter().map(|name| json!({"field":name})).collect();
    match probe["kind"].as_str().unwrap() {
        "volume" => vec![json!({"events":100})],
        "dataset-facet" if rare.is_empty() => vec![],
        "dataset-facet" => vec![
            json!({"#event.dataset":"common", "events":99}),
            json!({"#event.dataset":"rare", "events":1}),
        ],
        "fieldset" => listing(sampled),
        "kind-fieldset" => listing(rare),
        "tag-batch" | "population" => {
            let mut row = json!({"total":100});
            for (index, field) in probe["fields"].as_array().unwrap().iter().enumerate() {
                let count = match (probe["kind"].as_str().unwrap(), field.as_str().unwrap()) {
                    ("tag-batch", "#Vendor") => 7,
                    ("tag-batch", _) => 0,
                    (_, _) => 25,
                };
                row[format!("c{index}")] = json!(count);
            }
            vec![row]
        }
        "record-kind-facet" | "value-facet" => {
            let field = probe["field"].as_str().unwrap();
            vec![json!({field:"sample", "events":75})]
        }
        // One projected event: a bare address for each projected address field.
        "value-sample" => {
            let mut row = json!({});
            for field in probe["fields"].as_array().unwrap() {
                let field = field.as_str().unwrap();
                if field.ends_with(".ip") {
                    row[field] = json!("192.0.2.10");
                }
            }
            vec![row]
        }
        kind => panic!("unexpected search {kind}"),
    }
}

fn measured(pack: &Pack) -> &Value {
    &pack.data.sources[0]["evidence"]["measured_fields"]
}

#[test]
fn quick_map_observes_analyst_fields_without_another_population_search() {
    let relay = Relay::new("wide");
    let sampled = [TAGS.as_slice(), &METADATA, &VENDOR, &ANALYST].concat();
    let mut r = request();
    r.kind_fields = vec!["Vendor.zzkind".into()];
    r.value_fields = vec!["@timezone".into()];
    let (searches, pack) = relay.run(r, &sampled, &[]);
    assert_eq!(
        searches
            .iter()
            .map(|probe| probe["kind"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "volume",
            "dataset-facet",
            "fieldset",
            "tag-batch",
            "record-kind-facet",
            "population",
            "value-sample",
            "value-facet"
        ]
    );

    let checked = Command::new(env!("CARGO_BIN_EXE_cqlmatic"))
        .env("LOCALAPPDATA", &relay.0)
        .args([
            "check",
            "source.ip=* | user.name=*",
            "--require-observed",
            "--json",
            "--pack",
        ])
        .arg(relay.0.join("pack.json"))
        .output()
        .unwrap();
    let result: Value = serde_json::from_slice(&checked.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&checked.stderr)));
    assert_eq!(
        result["outcome"],
        "ready",
        "{result}; measured {}",
        measured(&pack)
    );
    assert!(checked.status.success(), "{result}");

    let expected = [&["@timezone", "Vendor.zzkind"][..], &ANALYST, &VENDOR[..3]].concat();
    assert_eq!(searches[5]["fields"], json!(expected));
    let mut expected = expected;
    expected.sort_unstable();
    assert_eq!(measured(&pack), &json!(expected));
    // The value sample projects all twenty selected data fields: address, account and host
    // names first, then other lowercase names, other names and metadata.
    assert_eq!(
        searches[6]["fields"],
        json!([
            "destination.ip",
            "dns.question.name",
            "host.name",
            "process.name",
            "source.ip",
            "user.name",
            "destination.port",
            "event.action",
            "event.category",
            "http.request.method",
            "network.direction",
            "network.protocol",
            "source.port",
            "url.full",
            "user.id",
            "Vendor.action",
            "Vendor.message",
            "Vendor.reason",
            "Vendor.zzkind",
            "@timezone"
        ])
    );
    let query = searches[6]["mcp"]["arguments"]["query_string"]
        .as_str()
        .unwrap();
    assert!(
        query.starts_with(r#"#repo = "synthetic" | head(10) | select(["#),
        "{query}"
    );
    for path in ["source.ip", "destination.ip"] {
        let field = pack
            .data
            .fields
            .iter()
            .find(|field| field["path"] == path)
            .unwrap();
        assert_eq!(field["value_shapes"], json!(["bare_ip"]), "{path}");
    }

    let (_, report) = mcp::inspect_completed_report(&relay.0.join("state.json")).unwrap();
    let batch = &report.captures[3];
    for (tag, count) in [("#Vendor", 7), ("#ecs.version", 0)] {
        let index = batch
            .probe
            .fields
            .iter()
            .position(|field| field == tag)
            .unwrap();
        assert_eq!(batch.receipt.events[0][format!("c{index}")], count);
        assert_eq!(batch.receipt.events[0]["total"], 100);
        let field = pack
            .data
            .fields
            .iter()
            .find(|field| field["is_tag"] == true && field["path"] == tag[1..])
            .unwrap();
        assert_eq!(field["coverage"]["observed"], count > 0);
        assert!(field["coverage"]["rate"].is_null());
        let proof = pack
            .data
            .provenance
            .iter()
            .find(|p| p["id"] == field["provenance_ids"][0])
            .unwrap();
        assert!(proof["id"].as_str().unwrap().ends_with(":tag-batch:3"));
        assert_eq!(
            field["observation_window"],
            format!("{}/{}", batch.probe.start, batch.probe.end)
        );
    }
}

#[test]
fn at_the_cap_keeps_the_original_probe_bytes() {
    let mut r = request();
    r.max_population_fields_per_source = Some(5);
    r.value_fields = vec!["Cps.version".into()];
    let (searches, _) = Relay::new("fits").run(
        r,
        &[
            "@timestamp",
            "Cps.version",
            "source.ip",
            "Vendor.source",
            "#custom.a",
        ],
        &[],
    );
    let population = &searches[4];
    assert_eq!(population["kind"], "population");
    assert_eq!(
        population["mcp"]["arguments"]["query_string"],
        r##"#repo = "synthetic" | stats([count(as=total), count(field="Cps.version", as=c0), count(field="#custom.a", as=c1), count(field="@timestamp", as=c2), count(field="Vendor.source", as=c3), count(field="source.ip", as=c4)])"##
    );
}

#[test]
fn rare_fields_keep_precedence_and_tag_priority_uses_the_population_window() {
    let mut r = request();
    r.start = "2026-01-01T00:00:00Z".into();
    r.max_population_fields_per_source = Some(9);
    let sampled = [
        "#Cps.version",
        "#custom.a",
        "@timestamp",
        "Cps.version",
        "source.ip",
        "_mapped",
        "Vendor.source",
    ];
    let rare = [
        "#Vendor",
        "@timestamp.nanos",
        "Vendor.rare",
        "rare.normalized",
        "#custom.b",
    ];
    let (searches, pack) = Relay::new("rare").run(r.clone(), &sampled, &rare);
    let population = searches
        .iter()
        .filter(|probe| probe["kind"] == "population")
        .collect::<Vec<_>>();
    assert_eq!(population.len(), 2);
    assert_eq!(
        population[0]["mcp"]["arguments"]["start"],
        "2026-01-01T00:45:00Z"
    );
    assert_eq!(
        population[0]["fields"],
        json!(["_mapped", "source.ip", "Vendor.source", "#custom.a"])
    );
    assert_eq!(
        population[1]["mcp"]["arguments"]["start"],
        "2026-01-01T00:00:00Z"
    );
    assert_eq!(
        population[1]["fields"],
        json!([
            "#Vendor",
            "#custom.b",
            "@timestamp.nanos",
            "Vendor.rare",
            "rare.normalized"
        ])
    );
    assert_eq!(measured(&pack).as_array().unwrap().len(), 9);

    r.max_population_fields_per_source = Some(4);
    let (searches, pack) = Relay::new("rare-only").run(r, &sampled, &rare);
    let selected = json!(["#Vendor", "#custom.b", "Vendor.rare", "rare.normalized"]);
    assert_eq!(measured(&pack), &selected);
    let population = &searches[searches.len() - 2];
    assert_eq!(population["kind"], "population");
    assert_eq!(population["fields"], selected);
    // The sample follows, projecting the selected data fields over the recent window: fields
    // found only over the full window take no wider sample.
    let sample = searches.last().unwrap();
    assert_eq!(sample["kind"], "value-sample");
    assert_eq!(sample["fields"], json!(["rare.normalized", "Vendor.rare"]));
    assert_eq!(sample["mcp"]["arguments"]["start"], "2026-01-01T00:45:00Z");
    assert_eq!(
        population["mcp"]["arguments"]["start"],
        "2026-01-01T00:00:00Z"
    );
}
