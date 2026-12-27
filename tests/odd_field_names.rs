//! Field names that a parser took from the data itself: with a tab, an escape sequence, an
//! invisible character or no text. Such a name never costs the source its other names.
#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    app,
    contracts::*,
    discovery::{self, DiscoverReport, DiscoverRequest, Probe},
    environment::Pack,
    network::SearchBackend,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, time::Instant};

const VIEW: &str = "synthetic_view";
const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-01T01:00:00Z";
const LEFT_OUT: &str = "DISCOVERY_NAMES_NOT_APPLIED";

/// Names that a map cannot hold, each with the form that the report shows.
const UNUSABLE: [(&str, &str); 9] = [
    ("req\tid", r#""req\u0009id""#),
    ("line\nbreak", r#""line\u000Abreak""#),
    ("cr\r", r#""cr\u000D""#),
    ("\u{1b}[0mlevel", r#""\u001B[0mlevel""#),
    ("na\u{85}me", r#""na\u0085me""#),
    ("nul\0", r#""nul\u0000""#),
    ("", r#""""#),
    ("\u{a0}", r#""\u00A0""#),
    ("#", r##""#""##),
];
/// Names that are only hard to see.
const INVISIBLE: [&str; 5] = [
    "\u{feff}Timestamp",
    "Source\u{a0}IP",
    "zero\u{200b}width",
    "right\u{202e}left",
    "family\u{200d}name",
];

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

/// Each source lists its own names. `rare` gives a busy source a rare dataset with more names.
#[derive(Default)]
struct World {
    listed: BTreeMap<String, Vec<String>>,
    rare: Vec<String>,
}
impl World {
    fn of(sources: &[(&str, &[&str])]) -> Self {
        let own = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        Self {
            listed: sources
                .iter()
                .map(|(source, names)| (source.to_string(), own(names)))
                .collect(),
            rare: vec![],
        }
    }
    fn rows(&self, p: &Probe) -> Vec<Value> {
        let names = |names: &[String]| names.iter().map(|name| json!({"field":name})).collect();
        match p.kind.as_str() {
            "volume-dataset" if self.rare.is_empty() => vec![json!({"total":100})],
            "volume-dataset" => vec![
                json!({"#event.dataset":"common","events":59_999,"total":60_000}),
                json!({"#event.dataset":"rare","events":1,"total":60_000}),
            ],
            "fieldset" => names(&self.listed[p.source.repo.as_deref().unwrap()]),
            "kind-fieldset" => names(&self.rare),
            "tag-batch" | "population" => {
                let mut row = json!({"total":100});
                for index in 0..p.fields.len() {
                    row[format!("c{index}")] = json!(if p.kind == "population" { 50 } else { 0 });
                }
                vec![row]
            }
            "record-kind-facet" => vec![],
            "value-sample" => {
                let row = p.fields.iter().map(|name| (name.clone(), json!("v")));
                vec![Value::Object(row.collect())]
            }
            "value-facet" => vec![json!({p.field.as_deref().unwrap():"v","events":50})],
            other => panic!("unexpected search {other}"),
        }
    }
    fn plan(&self, r: &DiscoverRequest) -> Vec<Probe> {
        let mut answers = BTreeMap::new();
        let mut probes = Vec::new();
        loop {
            let pending = discovery::frontier(r, &answers)
                .unwrap_or_else(|error| panic!("the listing was refused: {error:?}"));
            if pending.is_empty() {
                return probes;
            }
            for probe in pending {
                answers.insert(discovery::probe_id(VIEW, &probe), self.rows(&probe));
                probes.push(probe);
            }
        }
    }
    fn run(&self, r: &DiscoverRequest) -> (Vec<Probe>, Pack, DiscoverReport) {
        let probes = self.plan(r);
        let mut backend = Backend {
            world: self,
            probes: probes
                .iter()
                .map(|probe| (discovery::probe_id(VIEW, probe), probe.clone()))
                .collect(),
        };
        let (pack, report) = discovery::execute(r, &mut backend);
        let pack = pack.unwrap_or_else(|| panic!("no map: {:?}", report.diagnostics));
        (probes, pack, report)
    }
}

struct Backend<'a> {
    world: &'a World,
    probes: BTreeMap<String, Probe>,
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
        Some("2026-02-01T00:00:00Z".into())
    }
}

fn names<'a>(pack: &'a Pack, source: &str) -> Vec<&'a str> {
    let id = discovery::source_id(&Scope {
        repo: Some(source.into()),
        ..Scope::default()
    });
    let fields = pack.data.fields.iter().filter(|f| f["source_id"] == id);
    fields.map(|f| f["path"].as_str().unwrap()).collect()
}

fn notices<'a>(report: &'a DiscoverReport, code: &str) -> Vec<&'a str> {
    let found = report.diagnostics.iter().filter(|d| d.code == code);
    found.map(|d| d.message.as_str()).collect()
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

#[test]
fn a_name_that_a_map_cannot_hold_costs_only_itself() {
    for extra in [
        json!({}),
        json!({"max_population_fields_per_source":20}),
        // Only a partial listing makes a run measure a field that it does not name.
        json!({"value_fields":["user","not.listed"]}),
    ] {
        let r = request(&["first", "odd", "last"], extra.clone());
        let plain = World::of(&[
            ("first", &["user"]),
            ("odd", &["host.name", "source.ip", "user"]),
            ("last", &["user"]),
        ]);
        let (plain_probes, expected, _) = plain.run(&r);
        for (name, shown) in UNUSABLE {
            let world = World::of(&[
                ("first", &["user"]),
                ("odd", &["host.name", name, "source.ip", "user"]),
                ("last", &["user"]),
            ]);
            let (probes, pack, report) = world.run(&r);
            // The same searches and the same map as without the name.
            assert_eq!(probes, plain_probes, "{name:?} {extra}");
            assert_eq!(pack.data, expected.data, "{name:?} {extra}");
            let left_out = notices(&report, LEFT_OUT);
            assert_eq!(left_out.len(), 1, "{name:?} {:?}", report.diagnostics);
            assert!(left_out[0].contains("1 field name"), "{}", left_out[0]);
            assert!(left_out[0].contains(shown), "{}", left_out[0]);
            assert!(!left_out[0].contains(char::is_control), "{}", left_out[0]);
            assert!(notices(&report, "DISCOVERY_PARTIAL_LISTING").is_empty());
        }
    }
}

#[test]
fn many_such_names_give_one_short_message() {
    let odd: Vec<String> = (0..500)
        .map(|n| format!("key{n:03}\t{}", "x".repeat(400)))
        .collect();
    let mut listed: Vec<&str> = odd.iter().map(String::as_str).collect();
    // A name that is listed twice counts once.
    listed.extend([odd[0].as_str(), "user"]);
    let world = World::of(&[("synthetic", &listed)]);
    let (_, pack, report) = world.run(&request(&["synthetic"], json!({})));
    assert!(names(&pack, "synthetic").contains(&"user"));
    let left_out = notices(&report, LEFT_OUT);
    assert_eq!(left_out.len(), 1);
    assert!(left_out[0].contains("500 field names"), "{}", left_out[0]);
    assert!(left_out[0].contains("key000\\u0009"), "{}", left_out[0]);
    assert!(left_out[0].len() < 2_000, "{} bytes", left_out[0].len());
}

#[test]
fn names_from_the_listing_of_a_rare_kind_follow_the_same_rule() {
    let mut world = World::of(&[("synthetic", &["user"])]);
    world.rare = ["rare.only", "rare\tname", "\u{feff}rare"]
        .map(String::from)
        .to_vec();
    let r = request(
        &["synthetic"],
        json!({"max_population_fields_per_source":20}),
    );
    let (probes, pack, report) = world.run(&r);
    assert!(probes.iter().any(|probe| probe.kind == "kind-fieldset"));
    let mapped = names(&pack, "synthetic");
    assert!(
        mapped.contains(&"rare.only") && mapped.contains(&"\u{feff}rare"),
        "{mapped:?}"
    );
    assert!(!mapped.contains(&"rare\tname"));
    assert_eq!(notices(&report, LEFT_OUT).len(), 1);
}

#[test]
fn a_name_with_an_invisible_character_is_searched_with_its_escape_and_mapped() {
    let mut listed = INVISIBLE.to_vec();
    listed.extend(["user", "caf\u{e9} e\u{301} \u{2764}\u{fe0f} \u{1f525}"]);
    let world = World::of(&[("synthetic", &listed)]);
    for extra in [json!({}), json!({"max_population_fields_per_source":20})] {
        let (probes, pack, report) = world.run(&request(&["synthetic"], extra));
        for probe in &probes {
            // The platform refuses these characters in the text of a query.
            assert!(
                !probe.query.contains(|c: char| INVISIBLE
                    .iter()
                    .any(|name| { !c.is_ascii() && name.contains(c) })),
                "{:?}",
                probe.query
            );
        }
        let measured = |name| {
            probes
                .iter()
                .any(|p| p.kind == "population" && p.fields.contains(&name))
        };
        for name in INVISIBLE {
            assert!(measured(name.to_string()), "{name:?}");
            assert!(names(&pack, "synthetic").contains(&name), "{name:?}");
        }
        let text: String = probes.iter().map(|probe| probe.query.as_str()).collect();
        assert!(text.contains(r#"count(field="\uFEFFTimestamp""#), "{text}");
        assert!(text.contains(r#""Source\u00A0IP""#), "{text}");
        // Printable text stays as earlier releases wrote it.
        assert!(
            text.contains("\"caf\u{e9} e\u{301} \u{2764}\u{fe0f} \u{1f525}\""),
            "{text}"
        );
        assert!(
            notices(&report, LEFT_OUT).is_empty(),
            "{:?}",
            report.diagnostics
        );
    }
}

#[test]
fn a_type_with_an_invisible_character_is_searched_with_its_escape() {
    let r = request(
        &[],
        json!({"sources":[{"type":"synthetic\u{a0}app"}],"depth":"sources-only"}),
    );
    let volume = &discovery::frontier(&r, &BTreeMap::new()).unwrap()[0];
    assert!(
        volume.query.starts_with(r#"#type = "synthetic\u00A0app""#),
        "{}",
        volume.query
    );
}

#[test]
fn a_query_with_such_a_name_is_not_called_a_misspelling() {
    let world = World::of(&[("synthetic", &["\u{feff}Timestamp", "req\tid", "user"])]);
    let (_, pack, _) = world.run(&request(&["synthetic"], json!({})));
    let codes = |query: &str| {
        let result = check(query, &pack);
        let codes: Vec<_> = result.diagnostics.iter().map(|d| d.code.clone()).collect();
        (result.outcome.clone(), codes, result)
    };
    // The map holds this one.
    let (outcome, found, _) = codes(r##"#repo="synthetic" "\uFEFFTimestamp"=* | count()"##);
    assert_eq!((outcome, found), (Outcome::Ready, vec![]));
    // The map cannot hold these, so their absence says nothing.
    for name in [r"req\u0009id", r"\u001B[0mlevel"] {
        let (outcome, found, result) =
            codes(&format!(r##"#repo="synthetic" "{name}"=* | count()"##));
        assert_eq!((outcome, found), (Outcome::Ready, vec![]), "{name}");
        let basis = serde_json::to_string(&result.grounding).unwrap();
        assert!(basis.contains("a map cannot hold"), "{basis}");
    }
    // The listing is complete for every other name.
    let (outcome, found, _) = codes(r##"#repo="synthetic" usre=* | count()"##);
    assert_eq!(outcome, Outcome::NeedsFix);
    assert!(found.contains(&"CQL_UNMAPPED_FIELD".into()), "{found:?}");
}

#[test]
fn a_new_request_for_such_a_name_is_refused_before_the_first_search() {
    let source = json!({"repo":"synthetic"});
    let contract = json!({"source":"synthetic","parser":"example-parser","declared_fields":["user","req\tid"],
        "fields_to_tag":[],"array_fields":[],"retrieved_at":END,"source_hash":"0".repeat(64)});
    for extra in [
        json!({"population_fields":[{"source":source,"fields":["user","req\tid"]}]}),
        json!({"value_fields":["req\tid"]}),
        json!({"kind_fields":["req\tid"]}),
        json!({"contracts":[{"source":source,"contract":contract}]}),
    ] {
        let r = request(&["synthetic"], extra.clone());
        let refused = discovery::admit(&r, None, "2026-02-01T00:00:00Z").unwrap_err();
        assert!(
            refused.message.contains(r#""req\u0009id""#),
            "{extra}: {refused:?}"
        );
    }
    let r = request(
        &["synthetic"],
        json!({"population_fields":[{"source":source,"fields":["user","\u{feff}Timestamp"]}]}),
    );
    discovery::admit(&r, None, "2026-02-01T00:00:00Z").unwrap();
}

#[test]
fn a_run_without_an_inventory_refuses_such_a_name_before_it_begins() {
    let profile = cli_support::IsolatedProfile::new("odd-names");
    let dir = profile.path();
    let source = json!({"repo":"synthetic"});
    let start = |extra: Value, mode: &[&str]| {
        let request = serde_json::to_vec(&request(&["synthetic"], extra)).unwrap();
        fs::write(dir.join("request.json"), request).unwrap();
        cli_support::command_in(dir)
            .current_dir(dir)
            .args(["env", "discover", "--request", "request.json"])
            .args(["--pack", "pack.json", "--receipt", "receipt.json"])
            .args(mode)
            .output()
            .unwrap()
    };
    let contract = json!({"source":"synthetic","parser":"example-parser","declared_fields":["req\tid"],
        "fields_to_tag":[],"array_fields":[],"retrieved_at":END,"source_hash":"0".repeat(64)});
    for extra in [
        json!({"population_fields":[{"source":source,"fields":["user","req\tid"]}]}),
        json!({"contracts":[{"source":source,"contract":contract}]}),
    ] {
        for mode in [
            &["--mcp", "--state", "state.json"][..],
            &["--execute", "--state", "state.json"],
            &["--execute"],
        ] {
            let refused = start(extra.clone(), mode);
            let message = String::from_utf8_lossy(&refused.stderr);
            assert_eq!(refused.status.code(), Some(2), "{mode:?}: {message}");
            // The message is inside JSON, so its quotes and backslashes are doubled.
            assert!(
                message.contains(r#"\"req\\u0009id\" (control character)"#),
                "{mode:?}: {message}"
            );
            for file in ["state.json", "receipt.json", "pack.json"] {
                assert!(!dir.join(file).exists(), "{mode:?} left {file}");
            }
        }
    }
    let held =
        json!({"population_fields":[{"source":source,"fields":["user","\u{feff}Timestamp"]}]});
    let begun = start(held, &["--mcp", "--state", "state.json"]);
    assert_eq!(begun.status.code(), Some(3), "{begun:?}");
}
