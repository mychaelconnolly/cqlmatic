//! `check` says when a mapped source last sent an event, and does not take the end of a search for it.
#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/tenant.rs"]
mod tenant;

use cqlmatic::environment::Pack;
use serde_json::{Value, json};
use std::{fs, path::PathBuf};
use tenant::*;

const QUERY: &str = "#repo=synthetic_repo #type=example-parser | count()";
const LINE: &str = "#repo=synthetic_repo #type=example-parser (last event 2026-01-01T18:00:00Z, 6 hours before the end of the search window)";

/// A source without events after 18:00.
fn silent() -> Tenant {
    let mut tenant = day(1, |_| vec![("source.ip", "192.0.2.10")]);
    tenant.0.truncate(18 * 60 + 1);
    tenant
}

struct Profile(cli_support::IsolatedProfile);

impl Profile {
    fn new() -> Self {
        Self(cli_support::IsolatedProfile::new("last-event-in-check"))
    }
    fn file(&self, name: &str, value: &impl serde::Serialize) -> PathBuf {
        let path = self.0.path().join(name);
        fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        path
    }
    /// The output and the diagnostics of a command that succeeds.
    fn run(&self, args: &[&str]) -> (String, String) {
        let output = self.0.command().args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (text(output.stdout), text(output.stderr))
    }
    /// The three forms of a check that uses `map`, and nothing else about it changes.
    fn assert_last_event(&self, map: &[&str]) {
        let check = |flags: &[&str]| self.run(&[&["check", QUERY], map, flags].concat());
        let shown = check(&[]).1;
        let dates = Vec::from_iter(shown.lines().filter(|line| line.starts_with("map ")));
        assert_eq!(dates, [format!("map dates: {LINE}")]);
        let json = |flags| serde_json::from_str::<Value>(&check(flags).0).unwrap();
        let full = json(&["--json"]);
        assert_eq!(full["outcome"], "ready");
        assert_eq!(
            full["grounding"]["mapped_sources"],
            json!([{
                "selector": "#repo=synthetic_repo #type=example-parser",
                "last_event": {"at":"2026-01-01T18:00:00Z","window_end":END,"before_window_end":"6 hours"},
                "searched_until": END
            }])
        );
        assert_eq!(json(&["--json", "--brief"])["grounding"]["map_dates"], LINE);
    }
}

fn discover(census: bool) -> Pack {
    let mut r = request(Some(20));
    r.census = census;
    silent().discover(&r).1
}

#[test]
fn a_check_with_a_map_from_a_census_shows_the_last_event() {
    let profile = Profile::new();
    let pack = profile.file("pack.json", &discover(true));
    profile.assert_last_event(&["--pack", pack.to_str().unwrap()]);

    // An unknown type of the same repository: the list of types dates them in the same way.
    let query = "#repo=synthetic_repo #type=new-parser | count()";
    let mut command = profile.0.command();
    let output = command
        .args(["check", query, "--json", "--pack"])
        .arg(&pack)
        .output()
        .unwrap();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let message = result["diagnostics"][0]["message"].as_str().unwrap();
    assert!(
        message.contains("example-parser (last event 2026-01-01T18:00:00Z, 6 hours before the end of the search window)"),
        "{message}"
    );
}

#[test]
fn a_check_with_an_inventory_shows_the_last_event_of_its_census() {
    let profile = Profile::new();
    let state = profile.0.path().join("workflow/state.json");
    let state = state.to_str().unwrap();
    let call = |action: Value| {
        let request = profile.file("request.json", &json!({"schema_version":1,"action":action}));
        let request = request.to_str().unwrap();
        profile.run(&[
            "env",
            "inventory",
            "--json",
            "--state",
            state,
            "--request",
            request,
        ])
    };
    let environment = json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"});
    call(json!({"kind":"prepare-scout","environment":environment,"start":START,"end":END}));
    // 2026-01-01T18:00:00Z in milliseconds.
    let row = json!({"#repo":REPO,"#type":TYPE,"events":"1081","last_event":"1767290400000"});
    let answer = profile.file("scout.json", &json!({"result":[row]}));
    call(json!({"kind":"import-scout","result_file":answer,"retrieved_at":END}));
    call(
        json!({"kind":"confirm-target","environment":environment,"scope":"selected-sources",
        "context":"Synthetic target","expected_sources":[source()]}),
    );
    // The map comes from a run without a census, which does not know the time.
    let pack = profile.file("pack.json", &discover(false));
    call(json!({"kind":"import-pack","pack_file":pack}));
    profile.assert_last_event(&["--inventory-state", state]);
}
