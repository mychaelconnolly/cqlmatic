//! When the newest event of a source was seen, from the census to every place that shows it.
#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/tenant.rs"]
mod tenant;

use cqlmatic::{
    discovery::{self, DiscoverRequest},
    environment::Pack,
    inventory::SCOUT_QUERY,
    sha256_hex,
};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Output};
use tenant::*;

/// The end of the census window of the source that fell silent.
const LATER: &str = "2026-01-03T00:00:00Z";
/// The census of releases that did not ask for the time.
const COUNT_CENSUS: &str =
    "groupBy([#repo, #type, @sourcetype], function=count(as=events), limit=max)";

struct Inventory(cli_support::IsolatedProfile);

impl Inventory {
    fn new() -> Self {
        Self(cli_support::IsolatedProfile::new("last-event"))
    }
    fn state(&self) -> PathBuf {
        self.0.path().join("workflow/state.json")
    }
    fn file(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.0.path().join(name);
        fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        path
    }
    fn run(&self, args: &[&str]) -> Output {
        let mut command = self.0.command();
        command.args(args).arg("--state").arg(self.state());
        let output = command.output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        output
    }
    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_slice(&self.run(args).stdout).unwrap()
    }
    fn text(&self, args: &[&str]) -> String {
        String::from_utf8(self.run(args).stdout).unwrap()
    }
    fn call(&self, action: Value) -> Value {
        let request = self.file("request.json", &json!({"schema_version":1,"action":action}));
        let request = request.to_str().unwrap();
        self.json(&["env", "inventory", "--json", "--request", request])
    }
    fn environment() -> Value {
        json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"})
    }
    /// Prepare a census of the window before `end`, answer it with `rows` and import the answer.
    fn scout(&self, start: &str, end: &str, rows: Value) -> Value {
        let action = json!({"kind":"prepare-scout","environment":Self::environment(),
            "start":start,"end":end});
        let prepared = self.call(action);
        self.answer(end, rows);
        prepared["action"]["arguments"].clone()
    }
    fn answer(&self, end: &str, rows: Value) {
        let file = self.file("scout.json", &json!({"result":rows}));
        self.call(json!({"kind":"import-scout","result_file":file,"retrieved_at":end}));
    }
    fn last_event(&self) -> Value {
        self.json(&["status", "--json"])["sources"][0]["last_event"].clone()
    }
}

/// Milliseconds since 1970 as text, as a census answers.
fn at(time: &str) -> String {
    let format = &time::format_description::well_known::Rfc3339;
    let time = time::OffsetDateTime::parse(time, format).unwrap();
    (time.unix_timestamp() * 1000 + 250).to_string()
}

fn row(sourcetype: &str, last: Option<&str>) -> Value {
    let mut row = json!({"#repo":REPO,"#type":TYPE,"@sourcetype":sourcetype,"events":"10"});
    if let Some(last) = last {
        row["last_event"] = json!(at(last));
    }
    row
}

fn silent() -> Value {
    json!({"at":"2026-01-01T18:00:00Z","window_end":LATER,"before_window_end":"30 hours"})
}

#[test]
fn a_scout_shows_when_a_silent_source_last_sent_an_event() {
    let inventory = Inventory::new();
    // The newest event of the source is the newest of its rows.
    let rows = json!([
        row("one", Some("2026-01-01T06:00:00Z")),
        row("two", Some("2026-01-01T18:00:00Z")),
    ]);
    let arguments = inventory.scout(START, LATER, rows);
    assert_eq!(arguments["query_string"], SCOUT_QUERY);
    assert_eq!(inventory.last_event(), silent());
    let summary = inventory.json(&["status", "--json", "--summary"]);
    assert_eq!(summary["sources"][0]["last_event"], silent());
    let text = inventory.text(&["status"]);
    assert!(
        text.contains(
            "  Last event 2026-01-01T18:00:00Z, 30 hours before the end of the census window (2026-01-03T00:00:00Z).\n"
        ),
        "{text}"
    );

    // An older census does not replace it, a newer one does.
    let older = json!([row("one", Some("2025-12-31T01:00:00Z"))]);
    inventory.scout("2025-12-30T00:00:00Z", "2025-12-31T02:00:00Z", older);
    assert_eq!(inventory.last_event(), silent());
    let newer = json!([row("one", Some("2026-01-03T23:59:30Z"))]);
    inventory.scout("2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z", newer);
    assert_eq!(
        inventory.last_event(),
        json!({"at":"2026-01-03T23:59:30Z","window_end":"2026-01-04T00:00:00Z",
            "before_window_end":"less than 1 minute"})
    );
}

#[test]
fn the_time_before_the_end_is_in_units_that_read_well() {
    for (last, before) in [
        ("2026-01-02T23:59:00Z", "1 minute"),
        ("2026-01-02T22:01:00Z", "119 minutes"),
        ("2026-01-02T22:00:00Z", "2 hours"),
        ("2026-01-01T00:00:00Z", "48 hours"),
        ("2025-12-31T00:00:00Z", "3 days"),
    ] {
        let inventory = Inventory::new();
        inventory.scout(
            "2025-12-30T00:00:00Z",
            LATER,
            json!([row("one", Some(last))]),
        );
        assert_eq!(inventory.last_event()["before_window_end"], before);
    }
}

#[test]
fn a_census_of_an_earlier_release_is_still_accepted() {
    // An earlier release prepared the scout and left before its answer came.
    let inventory = Inventory::new();
    inventory.call(
        json!({"kind":"prepare-scout","environment":Inventory::environment(),
        "start":START,"end":LATER}),
    );
    let mut state: Value = serde_json::from_slice(&fs::read(inventory.state()).unwrap()).unwrap();
    state["scout_plan"]["arguments"]["query_string"] = json!(COUNT_CENSUS);
    state["scout_plan"]["query_sha256"] = json!(sha256_hex(COUNT_CENSUS.as_bytes()));
    fs::write(inventory.state(), serde_json::to_vec(&state).unwrap()).unwrap();
    inventory.answer(LATER, json!([row("one", None)]));
    let status = inventory.json(&["status", "--json"]);
    assert_eq!(status["sources"][0]["scouted_events"], 10);
    assert!(status["sources"][0].get("last_event").is_none(), "{status}");
    assert!(!inventory.text(&["status"]).contains("Last event"));
    // The next census adds the time.
    let rows = json!([row("one", Some("2026-01-01T18:00:00Z"))]);
    inventory.scout(START, LATER, rows);
    assert_eq!(inventory.last_event(), silent());
}

/// Events until the end of the day in one source, and until 18:00 in the other.
fn quiet_evening() -> Tenant {
    let mut tenant = day(1, |_| vec![("source.ip", "192.0.2.10")]);
    let mut other = tenant.0.clone();
    other.truncate(18 * 60 + 1);
    for events in &mut other {
        events.fields.insert("#type".into(), "silent-parser".into());
    }
    tenant.0.extend(other);
    tenant
}

fn census() -> DiscoverRequest {
    let mut r = request(Some(20));
    r.census = true;
    r.sources = vec![];
    r
}

fn inspect(pack: &Pack, flags: &[&str]) -> Value {
    let profile = cli_support::IsolatedProfile::new("last-event");
    let file = profile.path().join("pack.json");
    fs::write(&file, serde_json::to_vec(pack).unwrap()).unwrap();
    let mut command = profile.command();
    command.args(["env", "inspect"]).arg(&file).args(flags);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn a_map_made_with_a_census_holds_the_last_event_of_each_source() {
    let (probes, pack, _) = quiet_evening().discover(&census());
    assert_eq!(probes[0].query, SCOUT_QUERY);
    let last = |view: &Value, type_: &str| {
        let sources = view["sources"].as_array().unwrap();
        let source = sources.iter().find(|s| s["selectors"]["type"] == type_);
        source.unwrap()["last_event"].clone()
    };
    for flags in [&["--summary"][..], &[]] {
        let view = inspect(&pack, flags);
        assert_eq!(
            last(&view, "silent-parser"),
            json!({"at":"2026-01-01T18:00:00Z","window_end":END,"before_window_end":"6 hours"})
        );
        assert_eq!(last(&view, TYPE)["before_window_end"], "1 minute");
    }
    let source = &inspect(&pack, &["--field", "source.ip", "--source", TYPE])["sources"][0];
    assert_eq!(source["last_event"]["at"], "2026-01-01T23:59:00Z");

    // Without a census a run does not know the time, and says nothing about it.
    let (_, pack, _) = quiet_evening().discover(&request(Some(20)));
    assert!(last(&inspect(&pack, &[]), TYPE).is_null());
}

#[test]
fn a_page_of_fields_shows_the_last_event_of_the_sources_that_have_them() {
    let mut tenant = quiet_evening();
    let quiet = |events: &&mut Events| events.fields["#type"] == "silent-parser";
    for events in tenant.0.iter_mut().filter(quiet) {
        events.fields.insert("backup.status".into(), "ok".into());
    }
    let (_, pack, _) = tenant.discover(&census());
    for flags in [
        &["--field", "backup"][..],
        &["--field", "backup", "--source", REPO],
    ] {
        let view = inspect(&pack, flags);
        let sources = view["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 1, "{flags:?} {sources:?}");
        assert_eq!(sources[0]["last_event"]["at"], "2026-01-01T18:00:00Z");
    }
    // A name that no field has still shows what its sources are.
    let view = inspect(&pack, &["--field", "absent", "--source", REPO]);
    assert_eq!(view["sources"].as_array().unwrap().len(), 2);
}

#[test]
fn status_and_env_inspect_give_the_same_time() {
    let inventory = Inventory::new();
    let (_, pack, _) = quiet_evening().discover(&census());
    let older = json!([row(TYPE, Some("2025-12-30T12:00:00Z"))]);
    inventory.scout("2025-12-30T00:00:00Z", "2025-12-31T00:00:00Z", older);
    inventory.call(
        json!({"kind":"confirm-target","environment":Inventory::environment(),
        "scope":"selected-sources","context":"Synthetic target","expected_sources":[source()]}),
    );
    let file = inventory.file("map.json", &json!(pack));
    inventory.call(json!({"kind":"import-pack","pack_file":file}));
    let shown = |command: &[&str]| {
        let view = inventory.json(command);
        let sources = view["sources"].as_array().unwrap().clone();
        let source = sources.iter().find(|s| s["selectors"]["type"] == TYPE);
        source.unwrap()["last_event"]["at"].clone()
    };
    // The census of the map is the newest first, and then the one of the inventory.
    for at in ["2026-01-01T23:59:00Z", "2026-01-02T12:00:00Z"] {
        for command in [&["status", "--json"][..], &["env", "inspect"]] {
            assert_eq!(shown(command), at, "{command:?}");
        }
        inventory.scout(END, LATER, json!([row(TYPE, Some("2026-01-02T12:00:00Z"))]));
    }
}

#[test]
fn a_time_that_the_census_did_not_cover_is_ignored() {
    let with = |time: &str| {
        let mut row = row("other", None);
        row["last_event"] = json!(time);
        row
    };
    for time in [
        &at("2027-01-01T00:00:00Z"),
        &at("2025-12-31T23:59:59Z"),
        "NaN",
        "inf",
        "-1",
    ] {
        let inventory = Inventory::new();
        inventory.scout(START, LATER, json!([with(time)]));
        assert_eq!(inventory.last_event(), Value::Null, "{time}");
        // The time of another row of the source still counts.
        let inventory = Inventory::new();
        let rows = json!([row("one", Some("2026-01-01T18:00:00Z")), with(time)]);
        inventory.scout(START, LATER, rows);
        assert_eq!(inventory.last_event(), silent(), "{time}");
    }
}

#[test]
fn a_census_answer_without_the_time_still_maps_its_sources() {
    let r = census();
    let tenant = quiet_evening();
    let mut answers = std::collections::BTreeMap::new();
    let census = discovery::frontier(&r, &answers).unwrap().remove(0);
    let mut rows = tenant.rows(&census);
    for row in &mut rows {
        row.as_object_mut().unwrap().remove("last_event");
    }
    answers.insert(discovery::probe_id(r.repository(), &census), rows);
    let next = discovery::frontier(&r, &answers).unwrap();
    assert_eq!(next.len(), 2);
}
