//! What status says about a map stays true: a check, a presence check, a failed run that was
//! repeated and a change of mode do not reopen finished work.
#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{contracts::Scope, discovery};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
};

const SERVER: &str = "synthetic-server";
const VIEW: &str = "search-all";

/// Events and field names per `#type` of `synthetic_repo`.
type World<'a> = &'a [(&'a str, u64, &'a [&'a str])];
const ALPHA: World = &[("alpha", 100, &["user", "action"])];
const NO_ALPHA: World = &[("alpha", 0, &[])];

fn describe(source_id: &Value) -> Value {
    json!({"kind":"review-source","source_id":source_id,"purpose":"Synthetic events.",
        "data_model":"One kind of record.","reviewed_at":day(20),"evidence":"Synthetic review"})
}

struct Map(PathBuf);

impl Map {
    /// An inventory of `types` in the given mode, without a census.
    fn new(mode: Value, types: &[&str]) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-map-state-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let map = Self(path);
        map.act(mode);
        map.confirm(types);
        map
    }

    /// A finished map of `alpha`: one run and its reconciliation.
    fn finished(mode: Value) -> Self {
        let map = Self::new(mode, &["alpha"]);
        assert_eq!(map.run(1, &["alpha"], ALPHA), "complete");
        map.review("alpha");
        map.reconcile();
        assert!(complete(&map.brief()), "{}", map.brief());
        map
    }

    fn state(&self) -> PathBuf {
        self.0.join("inventory").join("state.json")
    }

    fn saved(&self) -> Value {
        serde_json::from_slice(&fs::read(self.state()).unwrap()).unwrap()
    }

    fn file(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, value.to_string()).unwrap();
        path
    }

    fn send(&self, action: &Value) -> std::process::Output {
        self.send_with(action, &[])
    }

    fn send_with(&self, action: &Value, flags: &[&str]) -> std::process::Output {
        let request = self.file("request.json", &json!({"schema_version":1,"action":action}));
        cli_support::command_in(&self.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.state())
            .arg("--request")
            .arg(request)
            .args(flags)
            .output()
            .unwrap()
    }

    fn act(&self, action: Value) -> Value {
        let output = self.send(&action);
        assert!(output.status.success(), "{action}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn inspect(&self, args: &[&str]) -> Value {
        let output = cli_support::command_in(&self.0)
            .args(["env", "inspect"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// What three lists say about the first source: status, the inventory's map and its file.
    fn descriptions(&self) -> [Value; 3] {
        let state = self.state();
        let saved = self.saved();
        let file = saved["active_pack"]["path"].as_str().unwrap();
        [
            serde_json::from_str(&self.status_output(&["--json", "--summary"])).unwrap(),
            self.inspect(&["--summary", "--state", state.to_str().unwrap()]),
            self.inspect(&["--summary", file]),
        ]
        .map(|list| list["sources"][0]["description"].clone())
    }

    fn status_output(&self, flags: &[&str]) -> String {
        let output = cli_support::command_in(&self.0)
            .arg("status")
            .args(flags)
            .arg("--state")
            .arg(self.state())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn status(&self) -> Value {
        serde_json::from_str(&self.status_output(&["--json"])).unwrap()
    }

    fn brief(&self) -> Value {
        serde_json::from_str(&self.status_output(&["--json", "--brief"])).unwrap()
    }

    fn source(&self, type_: &str) -> Value {
        let status = self.status();
        let mut sources = status["sources"].as_array().unwrap().iter();
        sources
            .find(|source| source["source_id"] == id(type_))
            .unwrap()
            .clone()
    }

    fn check(&self, query: &str, flags: &[&str]) -> Value {
        let output = cli_support::command_in(&self.0)
            .args(["check", query, "--json", "--inventory-state"])
            .arg(self.state())
            .args(flags)
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
    }

    fn confirm(&self, types: &[&str]) {
        self.act(
            json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources",
            "context":"Synthetic map","expected_sources":types.iter()
                .map(|type_| scope(type_)).collect::<Vec<_>>()}),
        );
    }

    fn review(&self, type_: &str) {
        self.act(describe(&json!(id(type_))));
        self.act(
            json!({"kind":"parser-not-applicable","source_id":id(type_),"reviewed_at":day(20),
            "reason":"falcon-sensor-native","evidence":"Synthetic native source"}),
        );
    }

    /// Describes the measured sources of a Quick map that have no description, then reconciles.
    fn reconcile(&self) {
        let status = self.status();
        let mut actions: Vec<_> = status["sources"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|source| status["discovery_mode"] == "quick" && source["status"] == "done")
            .filter(|source| source["interpretation"] != "done")
            .map(|source| describe(&source["source_id"]))
            .collect();
        actions.push(json!({"kind":"reconcile","reviewed_at":day(20)}));
        self.act(json!({"kind":"batch","actions":actions}));
    }

    fn census(&self, window: (&str, &str), rows: &[(&str, u64)]) {
        let plan = self.act(
            json!({"kind":"prepare-scout","environment":environment(),"start":window.0,
            "end":window.1,"max_seconds":60}),
        );
        let rows: Vec<_> = rows
            .iter()
            .map(|(type_, events)| json!({"#repo":"synthetic_repo","#type":type_,"events":events}))
            .collect();
        let file = self.file("census.json", &json!({"result":rows}));
        self.act(
            json!({"kind":"import-scout","result_file":file,"retrieved_at":window.1,
            "arguments":plan["action"]["arguments"]}),
        );
    }

    /// One relayed run over the given day, answered to its end.
    fn run(&self, start: u32, types: &[&str], world: World) -> String {
        self.run_over((&day(start), &day(start + 1)), types, world, 300)
    }

    fn run_over(
        &self,
        window: (&str, &str),
        types: &[&str],
        world: World,
        max_queries: u32,
    ) -> String {
        self.act(
            json!({"kind":"prepare-discovery","start":window.0,"end":window.1,
            "max_queries":max_queries,"max_seconds":3600,
            "source_ids":types.iter().map(|type_| id(type_)).collect::<Vec<_>>()}),
        );
        self.relay(world)
    }

    fn relay(&self, world: World) -> String {
        let mut reply = self.act(json!({"kind":"next-probe"}));
        loop {
            let action = &reply["action"];
            if action["state"] != "probe" {
                return action["state"].as_str().unwrap().to_owned();
            }
            let probe = &action["probe"];
            let query = probe["arguments"]["query_string"].as_str().unwrap();
            let file = self.file("answer.json", &json!({"result":rows(query, world)}));
            reply = self.act(json!({"kind":"next-probe","run_index":action["run_index"],
                "answer":{"probe_id":probe["probe_id"],"result_file":file}}));
        }
    }

    /// A search that the agent made itself, as the capture hook receives it.
    fn capture(&self, query: &str, rows: Value) {
        let payload = json!({"hook_event_name":"PostToolUse",
            "tool_name":format!("mcp__{SERVER}__falcon_search_ngsiem"),
            "tool_input":{"repository":VIEW,"query_string":query,"start":day(1),"end":day(2)},
            "tool_response":json!({"result":rows}).to_string()});
        let mut child = cli_support::command_in(&self.0)
            .args(["env", "capture", "--client", "claude-code", "--server"])
            .args([SERVER, "--state"])
            .arg(self.state())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(payload.to_string().as_bytes()).unwrap();
        drop(input);
        assert!(child.wait().unwrap().success());
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn day(day: u32) -> String {
    format!("2026-01-{day:02}T00:00:00Z")
}

fn environment() -> Value {
    json!({"cloud":"us1","tenant":"0".repeat(32),"view":VIEW})
}

fn scope(type_: &str) -> Scope {
    Scope {
        repo: Some("synthetic_repo".into()),
        type_: Some(type_.into()),
        event: None,
    }
}

fn id(type_: &str) -> String {
    discovery::source_id(&scope(type_))
}

fn quick(depth: &str) -> Value {
    json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":depth})
}

fn full() -> Value {
    json!({"kind":"set-discovery-mode","mode":"full"})
}

/// The answer of a tenant that holds `world`.
fn rows(query: &str, world: World) -> Value {
    let (_, events, fields) = world
        .iter()
        .find(|(type_, _, _)| query.contains(&format!("#type = \"{type_}\"")))
        .unwrap_or_else(|| panic!("no source for {query}"));
    if let Some((_, rest)) = query.split_once("| fieldset()") {
        let limit = rest
            .trim()
            .strip_prefix("| head(")
            .map_or(usize::MAX, |n| n.trim_end_matches(')').parse().unwrap());
        let listed = fields.iter().take(limit);
        json!(
            listed
                .map(|field| json!({"field":field}))
                .collect::<Vec<_>>()
        )
    } else if query.contains("#event.dataset], function=[count(as=events)") {
        json!([{"total":events}])
    } else if query.contains("stats([count(as=total)") {
        let mut row = json!({"total":events});
        for (index, part) in query.split("count(field=").skip(1).enumerate() {
            let known = fields
                .iter()
                .any(|field| part.starts_with(field) || part.starts_with(&format!("\"{field}\"")));
            row[format!("c{index}")] = json!(if known { *events } else { 0 });
        }
        json!([row])
    } else if query.contains("| select([") {
        json!([])
    } else if query.contains("stats([count(as=events), collect([#repo.cid]") {
        json!([{"events":events}])
    } else {
        panic!("unexpected search {query}")
    }
}

fn complete(brief: &Value) -> bool {
    brief["quick_scope_complete"] == true || brief["selected_scope_complete"] == true
}

fn has(result: &Value, code: &str) -> bool {
    let mut diagnostics = result["diagnostics"].as_array().unwrap().iter();
    diagnostics.any(|d| d["code"] == code)
}

fn next_action(brief: &Value) -> &str {
    brief["completion_detail"]["next_action"].as_str().unwrap()
}

fn notices(brief: &Value) -> Vec<&str> {
    let notices = brief["notices"].as_array().unwrap().iter();
    notices.map(|n| n["code"].as_str().unwrap()).collect()
}

fn has_new_map(reply: &Value) -> bool {
    let notices = reply["action"]["notices"].as_array();
    notices.is_some_and(|all| all.iter().any(|n| n["code"] == "INVENTORY_NEW_MAP_FILE"))
}

/// What a check may not change. Only the number of suggestions can grow.
fn state_of(map: &Map) -> Value {
    let mut brief = map.brief();
    brief["counts"]["unverified_leads"] = json!(0);
    brief
}

const MISSPELLED: &[&str] = &[
    "#repo=synthetic_repo #type=alpah | usr=* | count()",
    "#type=alpah | count()",
    "#repo=synthetic_repo (#type=alpah or #type=beta) | count()",
    "// cqlmatic accept CQL_UNMAPPED_SOURCE: a new source\n#repo=other_repo #type=other | count()",
];

#[test]
fn a_check_does_not_change_what_a_finished_map_says() {
    for mode in [quick("sources-and-fields"), full()] {
        let map = Map::finished(mode);
        let before = state_of(&map);
        for query in MISSPELLED {
            for flags in [&[][..], &["--require-observed"]] {
                let result = map.check(query, flags);
                assert!(has(&result, "CQL_UNMAPPED_SOURCE"), "{result}");
                assert!(!has(&result, "CQL_INVENTORY_PENDING"), "{result}");
                assert_eq!(state_of(&map), before, "{query} {flags:?}");
            }
        }
        assert_eq!(map.saved()["pending_inventory"], json!([]));

        let request = map.file(
            "generate.json",
            &json!({"schema_version":1,"input":{"mode":"plan",
                "plan":{"source":{"repo":"synthetic_repo","type":"alpah"},"filters":[]}}}),
        );
        let output = cli_support::command_in(&map.0)
            .args(["generate", "--json", "--request"])
            .arg(request)
            .arg("--inventory-state")
            .arg(map.state())
            .output()
            .unwrap();
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(!has(&result, "CQL_INVENTORY_PENDING"), "{result}");
        assert_eq!(state_of(&map), before);
    }
}

#[test]
fn a_check_between_the_last_search_and_reconcile_adds_no_work() {
    let map = Map::new(quick("sources-and-fields"), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], ALPHA), "complete");
    for query in MISSPELLED {
        map.check(query, &[]);
    }
    assert_eq!(map.saved()["pending_inventory"], json!([]));
    map.reconcile();
    assert_eq!(map.brief()["quick_scope_complete"], true);
}

#[test]
fn a_check_keeps_a_map_whose_only_source_is_known_quiet() {
    let map = Map::new(quick("sources-and-fields"), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], NO_ALPHA), "failed");
    map.act(
        json!({"kind":"confirm-quiet-source","source_id":id("alpha"),
        "reason":"Switched off","reviewed_at":day(20)}),
    );
    map.reconcile();
    let before = state_of(&map);
    assert_eq!(before["complete_except_known_quiet"], true, "{before}");
    map.check("#repo=other_repo | count()", &[]);
    assert_eq!(state_of(&map), before);
}

#[test]
fn a_search_with_rows_adds_its_source_and_status_names_both_ways_on() {
    let query = "#repo=synthetic_repo #type=beta | select([user])";
    let open = |map: &Map| {
        map.check(query, &[]);
        map.capture(query, json!([{"user":"example"}]));
        let brief = map.brief();
        assert_eq!(brief["counts"]["pending_inventory"], 1, "{brief}");
        assert!(!complete(&brief), "{brief}");
        let step = next_action(&brief).to_owned();
        for word in ["confirm-target", "exclude-inventory-work", "spelling"] {
            assert!(step.contains(word), "{word}: {step}");
        }
        assert!(!step.contains("parser"), "{step}");
        let work = map.saved()["pending_inventory"][0].clone();
        assert_eq!(work["source"]["type"], "beta");
        work
    };

    // The source does not exist: its entry goes, and the map is complete as before.
    let map = Map::finished(quick("sources-and-fields"));
    let work = open(&map);
    map.act(
        json!({"kind":"exclude-inventory-work","reason":"A misspelled type",
        "reviewed_at":day(20),"work":[{"id":work["id"],"revision":work["revision"]}]}),
    );
    map.reconcile();
    let brief = map.brief();
    assert!(complete(&brief), "{brief}");
    assert_eq!(brief["settings_attention"], false, "{brief}");

    // The source exists: it is confirmed and measured like any other.
    let map = Map::finished(quick("sources-and-fields"));
    open(&map);
    map.confirm(&["alpha", "beta"]);
    assert_eq!(map.run(2, &["beta"], &[("beta", 5, &["user"])]), "complete");
    map.reconcile();
    let brief = map.brief();
    assert!(complete(&brief), "{brief}");
    assert_eq!(brief["settings_attention"], false, "{brief}");
}

#[test]
fn a_source_that_the_inventory_lists_is_not_called_a_misspelling() {
    let map = Map::finished(quick("sources-and-fields"));
    map.census((&day(1), &day(2)), &[("alpha", 100), ("beta", 5)]);
    let query = "#repo=synthetic_repo #type=beta | select([user])";
    map.capture(query, json!([{"user":"example"}]));
    let work = map.saved()["pending_inventory"][0].clone();
    assert_eq!(work["source"]["type"], "beta", "{work}");
    assert_eq!(work["new_source"], true, "{work}");
    assert!(map.source("beta").is_object());
    let status = map.status();
    assert!(!status.to_string().contains("does not list"), "{status}");
}

#[test]
fn a_search_that_counted_nothing_adds_no_source() {
    let map = Map::finished(quick("sources-and-fields"));
    // Brief status also counts the searches that the hook has seen.
    let state = || {
        let mut brief = state_of(&map);
        brief.as_object_mut().unwrap().remove("capture");
        brief
    };
    let before = state();
    let count = "#repo=synthetic_repo #type=alpah | count()";
    let either = "#repo=synthetic_repo (#type=alpah or #type=beta) | count()";
    for query in [count, either] {
        for row in [
            json!({"_count":"0"}),
            json!({"_count":0}),
            json!({"_count":"0","_max":null,"user":""}),
            json!({}),
        ] {
            map.capture(query, json!([row.clone()]));
            assert_eq!(state(), before, "{query} {row}");
        }
        assert_eq!(map.saved()["pending_inventory"], json!([]), "{query}");
    }
    map.capture(count, json!([{"_count":"0","_max":"7"}]));
    assert_eq!(
        map.saved()["pending_inventory"][0]["source"]["type"],
        "alpah"
    );
}

#[test]
fn a_pack_of_the_command_does_not_stand_in_for_the_map_of_the_inventory() {
    let other = Map::finished(quick("sources-and-fields"));
    let pack = other.saved()["discovery_runs"][0]["pack_path"].clone();
    let query = "#repo=synthetic_repo #type=beta | count()";
    let with_pack = ["--pack", pack.as_str().unwrap()];
    let map = Map::new(quick("sources-and-fields"), &["alpha"]);
    map.check(query, &with_pack);
    assert_eq!(
        map.saved()["pending_inventory"][0]["source"]["type"],
        "beta"
    );

    let finished = Map::finished(quick("sources-and-fields"));
    finished.check(query, &with_pack);
    assert_eq!(finished.saved()["pending_inventory"], json!([]));
}

#[test]
fn a_full_list_of_suggestions_still_takes_new_names_and_new_sources() {
    let map = Map::finished(quick("sources-and-fields"));
    let mut state = map.saved();
    state["unverified_leads"] = (0..1000)
        .map(|index| json!({"source":scope("alpha"),"field":format!("lead{index}")}))
        .collect();
    fs::write(map.state(), state.to_string()).unwrap();
    let names = |map: &Map| {
        let saved = map.saved();
        let leads = saved["unverified_leads"].as_array().unwrap().clone();
        let name = |lead: &Value| lead["field"].as_str().unwrap().to_owned();
        leads.iter().map(name).collect::<Vec<_>>()
    };

    let result = map.check("#type=alpha | one=* two=* | count()", &[]);
    assert!(!has(&result, "CQL_QUICK_LEAD_SAVE"), "{result}");
    assert!(has(&result, "CQL_QUICK_LEADS"), "{result}");
    let saved = names(&map);
    assert_eq!(saved.len(), 1000);
    assert_eq!(saved[0], "lead2");
    assert_eq!(saved[998..], ["one", "two"]);

    // A search returned rows for a source that the map lacks.
    map.capture(
        "#repo=synthetic_repo #type=beta | select([user])",
        json!([{"user":"example"}]),
    );
    let saved = names(&map);
    assert_eq!(saved.len(), 1000);
    assert_eq!(saved[0], "lead3");
    assert_eq!(saved[999], "user");
    let work = &map.saved()["pending_inventory"][0];
    assert_eq!(work["source"]["type"], "beta", "{work}");
}

#[test]
fn a_measured_map_names_reconcile_as_its_one_missing_step() {
    let map = Map::new(quick("sources-and-fields"), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], ALPHA), "complete");
    let step = next_action(&map.brief()).to_owned();
    assert!(step.starts_with("Describe each selected source"), "{step}");
    assert!(step.contains("as many as fit in 240 characters"), "{step}");
    map.act(describe(&json!(id("alpha"))));
    let brief = map.brief();
    assert_eq!(
        next_action(&brief),
        "Reconcile with reviewed_at to finish the Quick scope. It needs no parser review."
    );
    assert!(
        map.status_output(&[])
            .contains("Environment inventory: work remains")
    );
    map.reconcile();
    let text = map.status_output(&[]);
    assert!(
        text.contains("Environment inventory: selected sources complete for Quick"),
        "{text}"
    );

    // An open measurement comes first.
    map.confirm(&["alpha", "beta"]);
    let status = map.status();
    let steps: Vec<_> = status["next_actions"].as_array().unwrap().iter().collect();
    let reconcile = steps
        .iter()
        .position(|step| step.as_str().unwrap().contains("reconcile with"));
    assert!(reconcile.is_some_and(|index| index > 0), "{status}");
    assert!(
        steps[reconcile.unwrap()]
            .as_str()
            .unwrap()
            .starts_with("Then reconcile"),
        "{status}"
    );

    // Full discovery needs the reviews first, and then nothing else either.
    let map = Map::new(full(), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], ALPHA), "complete");
    let status = map.status();
    let mut steps = status["next_actions"].as_array().unwrap().iter();
    assert!(
        steps.any(|step| step.as_str().unwrap().contains("parser reviews")),
        "{status}"
    );
    map.review("alpha");
    let brief = map.brief();
    assert_eq!(
        next_action(&brief),
        "Reconcile with reviewed_at. No other step is left before it."
    );
    map.reconcile();
    let text = map.status_output(&[]);
    assert!(
        text.contains("Environment inventory: selected sources complete\n"),
        "{text}"
    );
}

fn failed_run_is_open(map: &Map, open: bool) {
    let brief = map.brief();
    assert_eq!(
        brief["counts"]["discovery_unfinished"],
        u64::from(open),
        "{brief}"
    );
    assert_eq!(
        notices(&brief).contains(&"DISCOVERY_UNFINISHED_RECORDED"),
        open,
        "{brief}"
    );
    assert_eq!(brief["failed_discovery"].is_object(), open, "{brief}");
    assert_eq!(
        brief["refresh"]["blocker"], "manual-refresh-available",
        "{brief}"
    );
}

#[test]
fn a_failed_run_is_unfinished_until_a_later_run_measures_its_sources() {
    let map = Map::new(quick("sources-and-fields"), &["alpha", "beta"]);
    let both: World = &[("alpha", 100, &["user"]), ("beta", 50, &["user"])];
    // Too few searches for two sources.
    let window = (day(1), day(2));
    let window = (window.0.as_str(), window.1.as_str());
    assert_eq!(map.run_over(window, &["alpha", "beta"], both, 6), "failed");
    failed_run_is_open(&map, true);
    let host = map.file(
        "host.json",
        &json!({"schema_version":1,"environment":environment(),"session_id":"synthetic",
            "verified_at":cqlmatic::discovery::timestamp(),
            "mechanism":"provider-enforced-search-lifetime","max_search_seconds":60,
            "capability_reference":"Synthetic","verification_evidence":"Synthetic"}),
    );
    assert_eq!(map.run(2, &["alpha"], both), "complete");
    failed_run_is_open(&map, true);
    assert_eq!(map.run(2, &["beta"], both), "complete");
    failed_run_is_open(&map, false);
    assert_eq!(map.brief()["counts"]["failures"], 1);

    // The words about a refresh follow the action itself.
    map.act(json!({"kind":"prepare-refresh","session_id":"synthetic","host_evidence_file":host}));
}

#[test]
fn a_failed_run_stays_unfinished_until_a_run_of_its_depth_counts_events() {
    // A completed run that counted zero for the source did not do the work.
    let map = Map::new(quick("sources-and-fields"), &["alpha", "beta"]);
    assert_eq!(map.run(1, &["alpha"], NO_ALPHA), "failed");
    let zero: World = &[("alpha", 0, &[]), ("beta", 8, &["user"])];
    assert_eq!(map.run(2, &["alpha", "beta"], zero), "complete");
    failed_run_is_open(&map, true);
    assert_eq!(map.run(3, &["alpha"], ALPHA), "complete");
    failed_run_is_open(&map, false);
    // That run says nothing about one that fails after it.
    assert_eq!(map.run(4, &["alpha"], NO_ALPHA), "failed");
    failed_run_is_open(&map, true);

    // A run that asked for less did not do the work either.
    let map = Map::new(quick("sources-and-fields"), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], &[("alpha", 9, &[])]), "failed");
    map.act(quick("sources-only"));
    assert_eq!(map.run(2, &["alpha"], ALPHA), "complete");
    failed_run_is_open(&map, true);
    map.act(quick("sources-and-fields"));
    assert_eq!(map.run(3, &["alpha"], ALPHA), "complete");
    failed_run_is_open(&map, false);

    // A run that only counts is settled by any later count.
    let map = Map::new(quick("sources-only"), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], NO_ALPHA), "failed");
    assert_eq!(map.run(2, &["alpha"], ALPHA), "complete");
    failed_run_is_open(&map, false);
}

#[test]
fn a_failed_run_of_quiet_sources_is_finished_once_they_are_recorded_as_quiet() {
    let map = Map::new(quick("sources-and-fields"), &["alpha", "beta"]);
    let world: World = &[("alpha", 100, &["user"]), ("beta", 0, &[])];
    assert_eq!(map.run(1, &["alpha", "beta"], world), "complete");
    assert_eq!(map.run(2, &["beta"], world), "failed");
    failed_run_is_open(&map, true);
    map.act(json!({"kind":"confirm-quiet-source","source_id":id("beta"),
        "reason":"Switched off","reviewed_at":day(20)}));
    map.reconcile();
    assert_eq!(map.brief()["complete_except_known_quiet"], true);
    failed_run_is_open(&map, false);
}

#[test]
fn a_failed_run_of_a_source_that_is_no_longer_selected_leaves_nothing_open() {
    let map = Map::new(quick("sources-and-fields"), &["alpha", "alpah"]);
    let world: World = &[("alpha", 100, &["user"]), ("alpah", 0, &[])];
    assert_eq!(map.run(1, &["alpha"], world), "complete");
    assert_eq!(map.run(1, &["alpah"], world), "failed");
    failed_run_is_open(&map, true);
    // The name was wrong, so no later run can measure it.
    map.confirm(&["alpha"]);
    map.reconcile();
    assert_eq!(map.brief()["quick_scope_complete"], true);
    failed_run_is_open(&map, false);
}

#[test]
fn a_failed_run_without_its_checkpoint_stays_open() {
    let map = Map::new(quick("sources-and-fields"), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], NO_ALPHA), "failed");
    assert_eq!(map.run(2, &["alpha"], ALPHA), "complete");
    failed_run_is_open(&map, false);
    let checkpoint = map.saved()["discovery_runs"][0]["state_path"].clone();
    fs::remove_file(checkpoint.as_str().unwrap()).unwrap();
    // Every new search is refused until somebody looks at this run.
    let brief = map.brief();
    assert_eq!(brief["counts"]["discovery_unfinished"], 1, "{brief}");
    assert_eq!(
        brief["refresh"]["blocker"], "recorded-discovery-recovery-required",
        "{brief}"
    );
    let notices = brief["notices"].to_string();
    assert!(!notices.contains("does not block a refresh"), "{notices}");
}

#[test]
fn a_run_that_can_still_go_on_blocks_a_refresh() {
    let map = Map::new(quick("sources-and-fields"), &["alpha"]);
    map.act(
        json!({"kind":"prepare-discovery","start":day(1),"end":day(2),"max_queries":60,
        "max_seconds":600}),
    );
    let brief = map.brief();
    assert_eq!(brief["counts"]["discovery_unfinished"], 1, "{brief}");
    assert_eq!(
        brief["refresh"]["blocker"], "recorded-discovery-unfinished",
        "{brief}"
    );
}

#[test]
fn a_source_with_earlier_events_is_told_which_window_had_them() {
    let map = Map::new(quick("sources-and-fields"), &["alpha", "beta"]);
    let week = (day(1), day(8));
    let week = (week.0.as_str(), week.1.as_str());
    map.census(week, &[("alpha", 100), ("beta", 9)]);
    let quiet_day: World = &[("alpha", 100, &["user"]), ("beta", 0, &[])];
    assert_eq!(map.run(7, &["alpha", "beta"], quiet_day), "complete");
    let step = map.source("beta")["next_actions"].to_string();
    assert!(!step.contains("events again"), "{step}");
    for part in [
        "a saved census over 2026-01-01T00:00:00Z/2026-01-08T00:00:00Z",
        "2026-01-07T00:00:00Z/2026-01-08T00:00:00Z",
        "prepare-discovery",
        "start 2026-01-01T00:00:00Z and end 2026-01-08T00:00:00Z",
    ] {
        assert!(step.contains(part), "{part}: {step}");
    }

    // The named window leads out.
    let busy_week: World = &[("beta", 9, &["user"])];
    assert_eq!(map.run_over(week, &["beta"], busy_week, 300), "complete");
    map.reconcile();
    assert!(complete(&map.brief()), "{}", map.brief());

    // The same window cannot show that events came back.
    assert_eq!(map.run(9, &["beta"], &[("beta", 0, &[])]), "failed");
    map.census((&day(9), &day(10)), &[("beta", 4)]);
    let step = map.source("beta")["next_actions"].to_string();
    assert!(!step.contains("events again"), "{step}");
    assert!(step.contains("a saved census over 2026-01-09"), "{step}");

    // Events after the zero are events again, with their evidence and window.
    assert_eq!(map.run(10, &["beta"], &[("beta", 0, &[])]), "failed");
    map.census((&day(11), &day(12)), &[("beta", 4)]);
    let step = map.source("beta")["next_actions"].to_string();
    assert!(step.contains("has events again"), "{step}");
    assert!(
        step.contains("a saved census over 2026-01-11T00:00:00Z/2026-01-12T00:00:00Z"),
        "{step}"
    );
}

#[test]
fn a_presence_check_leaves_the_field_work_as_it_was() {
    for mode in [quick("sources-and-fields"), full()] {
        let map = Map::finished(mode.clone());
        let before = map.source("alpha");
        assert_eq!(before["field_coverage"]["listing"], "complete");
        map.act(quick("sources-only"));
        assert_eq!(map.run(4, &["alpha"], ALPHA), "complete");
        map.act(mode.clone());
        map.reconcile();
        let brief = map.brief();
        assert!(complete(&brief), "{mode}: {brief}");
        let after = map.source("alpha");
        for key in ["measurements", "status", "field_coverage", "next_actions"] {
            assert_eq!(after[key], before[key], "{mode} {key}");
        }

        // A zero still makes the source quiet.
        map.act(quick("sources-only"));
        assert_eq!(map.run(6, &["alpha"], NO_ALPHA), "failed");
        map.act(mode.clone());
        map.reconcile();
        assert!(!complete(&map.brief()), "{mode}");
        assert!(map.source("alpha")["quiet"].is_object(), "{mode}");
    }
}

#[test]
fn a_retry_without_an_answer_leaves_a_quiet_source_quiet() {
    for mode in [quick("sources-and-fields"), full()] {
        let map = Map::finished(mode.clone());
        map.act(quick("sources-only"));
        assert_eq!(map.run(4, &["alpha"], NO_ALPHA), "failed");
        map.act(
            json!({"kind":"confirm-quiet-source","source_id":id("alpha"),
            "reason":"Switched off","reviewed_at":day(20)}),
        );
        let retry = |start, max_queries, max_seconds| {
            map.act(quick("sources-only"));
            map.act(json!({"kind":"prepare-discovery","start":day(start),
                "end":day(start + 1),"max_queries":max_queries,"max_seconds":max_seconds}));
        };
        // What status says once the map is back in its own mode.
        let quiet = |open: bool| {
            map.act(mode.clone());
            map.reconcile();
            let (source, brief) = (map.source("alpha"), map.brief());
            assert_eq!(source["quiet"]["start"], day(4), "{mode}: {source}");
            assert_eq!(source["known_quiet"]["active"], true, "{mode}: {source}");
            assert_eq!(source["measurements"], "pending", "{mode}: {source}");
            assert_eq!(brief["known_quiet_source_count"], 1, "{mode}: {brief}");
            assert_eq!(
                brief["complete_except_known_quiet"], !open,
                "{mode}: {brief}"
            );
            assert!(!complete(&brief), "{mode}: {brief}");
        };
        quiet(false);
        // This run ends before it counted anything: its only search timed out.
        retry(6, 1, 600);
        let probe = map.act(json!({"kind":"next-probe","run_index":2}));
        let timeout: Value =
            serde_json::from_str(include_str!("fixtures/mcp/hosted-timeout.json")).unwrap();
        map.act(json!({"kind":"next-probe","run_index":2,"answer":{
            "probe_id":probe["action"]["probe"]["probe_id"],
            "result_file":map.file("timeout.json", &timeout)}}));
        map.act(json!({"kind":"resume-discovery","run_index":2}));
        let ended = map.act(json!({"kind":"next-probe","run_index":2}));
        assert_eq!(ended["action"]["state"], "failed", "{ended}");
        quiet(false);
        // These can still count, so the measurement is open work.
        retry(7, 10, 1);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let late = map.act(json!({"kind":"next-probe","run_index":3}));
        assert_eq!(late["action"]["state"], "paused", "{late}");
        quiet(true);
        retry(8, 10, 600);
        quiet(true);
        map.act(json!({"kind":"pause-discovery","run_index":4}));
        quiet(true);

        // Events end it.
        map.act(quick("sources-only"));
        assert_eq!(map.run(10, &["alpha"], ALPHA), "complete");
        map.act(mode.clone());
        map.reconcile();
        let source = map.source("alpha");
        assert!(source["quiet"].is_null(), "{mode}: {source}");
        assert_eq!(source["known_quiet"]["active"], false, "{mode}: {source}");
    }
}

#[test]
fn a_presence_check_alone_does_not_count_as_field_work() {
    let map = Map::new(quick("sources-only"), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], ALPHA), "complete");
    map.reconcile();
    assert!(complete(&map.brief()));
    for mode in [quick("sources-and-fields"), full()] {
        map.act(mode);
        map.reconcile();
        let source = map.source("alpha");
        assert_eq!(source["measurements"], "pending", "{source}");
        assert_eq!(source["field_coverage"]["listing"], "unknown", "{source}");
        assert!(!complete(&map.brief()));
    }
}

#[test]
fn a_presence_check_does_not_complete_a_listing_that_stopped_early() {
    // Rows count, not names: an answer with as many rows as the limit stopped early.
    let wide: World = &[("alpha", 100, &["user"; 20_000])];
    let map = Map::new(quick("sources-and-fields"), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], wide), "complete");
    let before = map.source("alpha")["field_coverage"].clone();
    assert_eq!(before["listing"], "partial");
    map.act(quick("sources-only"));
    assert_eq!(map.run(2, &["alpha"], wide), "complete");
    map.act(quick("sources-and-fields"));
    let after = map.source("alpha");
    assert_eq!(after["measurements"], "done");
    assert_eq!(after["field_coverage"], before);
}

#[test]
fn a_full_run_also_satisfies_quick_discovery() {
    let map = Map::new(full(), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], ALPHA), "complete");
    for depth in ["sources-only", "sources-and-fields"] {
        map.act(quick(depth));
        map.reconcile();
        let brief = map.brief();
        assert_eq!(brief["quick_scope_complete"], true, "{depth}: {brief}");
    }
    // Full discovery still asks for its parser review.
    map.act(full());
    map.reconcile();
    let brief = map.brief();
    assert_eq!(brief["selected_scope_complete"], false, "{brief}");
    assert_eq!(
        brief["completion_detail"]["expected_sources_open"],
        json!({"interpretation_review":0,"measurements":0,"parser_review_or_binding":1})
    );
}

#[test]
fn a_complete_map_that_becomes_the_default_has_nothing_open() {
    for mode in [quick("sources-and-fields"), full()] {
        let map = Map::finished(mode);
        let action = map.act(json!({"kind":"make-default"}))["action"].clone();
        assert_eq!(action["changed"], true, "{action}");
        assert!(action.get("still_open").is_none(), "{action}");
        let message = action["message"].as_str().unwrap();
        assert!(!message.contains("not finished"), "{message}");
    }

    let map = Map::new(quick("sources-and-fields"), &["alpha", "beta"]);
    let world: World = &[("alpha", 100, &["user"]), ("beta", 0, &[])];
    assert_eq!(map.run(1, &["alpha", "beta"], world), "complete");
    map.act(json!({"kind":"confirm-quiet-source","source_id":id("beta"),
        "reason":"Switched off","reviewed_at":day(20)}));
    map.reconcile();
    let action = map.act(json!({"kind":"make-default"}))["action"].clone();
    assert!(action.get("still_open").is_none(), "{action}");
    let message = action["message"].as_str().unwrap();
    assert!(
        message.contains("complete except 1 known quiet source"),
        "{message}"
    );
}

const DESCRIBED: &str = "Synthetic events. One kind of record.";

#[test]
fn a_quick_map_needs_a_description_of_every_source_and_shows_it_in_every_list() {
    let map = Map::new(quick("sources-and-fields"), &["alpha"]);
    assert_eq!(map.run(1, &["alpha"], ALPHA), "complete");
    // A map that an earlier release finished: all of it still works.
    let reconcile = json!({"kind":"reconcile","reviewed_at":day(20)});
    map.act(reconcile.clone());
    let query = "#repo=synthetic_repo #type=alpha | user=* | count()";
    let checked = map.check(query, &["--require-observed"]);
    assert_eq!(checked["outcome"], "ready", "{checked}");
    let brief = map.brief();
    assert_eq!(brief["quick_scope_complete"], false, "{brief}");
    assert!(
        next_action(&brief).starts_with("Describe each selected source"),
        "{brief}"
    );
    assert_eq!(map.descriptions(), [Value::Null, Value::Null, Value::Null]);

    // The inventory shows the text at once, and the next reconcile writes it into the map.
    let alpha = json!(id("alpha"));
    map.act(describe(&alpha));
    let described = json!(DESCRIBED);
    assert_eq!(
        map.descriptions(),
        [described.clone(), described.clone(), Value::Null]
    );
    let packs = |map: &Map| map.saved()["packs"].as_array().unwrap().len();
    let before = packs(&map);
    for written in [true, false] {
        let reply = map.act(reconcile.clone());
        assert_eq!(has_new_map(&reply), written, "{reply}");
        assert_eq!(map.brief()["quick_scope_complete"], true);
        assert_eq!(map.descriptions(), [(); 3].map(|()| described.clone()));
        assert_eq!(packs(&map), before + 1);
    }

    let state = map.state();
    let page = ["--state", state.to_str().unwrap()];
    for detail in [
        &["--source", "synthetic_repo"][..],
        &["--field", "user"],
        &["--source", "synthetic_repo", "--full"],
        &[],
    ] {
        let view = map.inspect(&[&page, detail].concat());
        let sources = view.get("sources").unwrap_or(&view["data"]["sources"]);
        assert_eq!(sources[0]["description"], described, "{view}");
    }
    let checked = map.check(query, &["--require-observed"]);
    assert_eq!(checked["outcome"], "ready", "{checked}");
}

#[test]
fn a_new_run_keeps_the_description_and_a_new_text_replaces_it() {
    let map = Map::finished(quick("sources-and-fields"));
    assert_eq!(map.run(2, &["alpha"], ALPHA), "complete");
    assert_eq!(map.descriptions(), [(); 3].map(|()| json!(DESCRIBED)));

    // An unfinished run builds on the present map, so a reconcile leaves that map alone.
    map.act(
        json!({"kind":"prepare-discovery","start":day(3),"end":day(4),"max_queries":300,
        "max_seconds":3600}),
    );
    let mut review = describe(&json!(id("alpha")));
    review["purpose"] = json!("Sign-ins.");
    let active = map.saved()["active_pack"].clone();
    let both = |review: &Value| json!({"kind":"batch","actions":[review,{"kind":"reconcile","reviewed_at":day(20)}]});
    let reply = map.act(both(&review));
    assert!(!has_new_map(&reply), "{reply}");
    assert_eq!(map.saved()["active_pack"], active);
    let replaced = json!("Sign-ins. One kind of record.");
    assert_eq!(
        map.descriptions(),
        [replaced.clone(), replaced.clone(), json!(DESCRIBED)]
    );
    assert_eq!(map.relay(ALPHA), "complete");
    map.reconcile();
    assert_eq!(map.descriptions(), [(); 3].map(|()| replaced.clone()));
    assert!(complete(&map.brief()), "{}", map.brief());

    // Every form of the reply says that the map is in another file now.
    for flags in [&[][..], &["--summary"], &["--brief"]] {
        for batch in [false, true] {
            review["purpose"] = json!(format!("Sign-ins. {batch} {flags:?}"));
            let mut action = both(&review);
            if !batch {
                map.act(review.clone());
                action = action["actions"][1].take();
            }
            let output = map.send_with(&action, flags);
            let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(has_new_map(&reply), "{flags:?}: {reply}");
        }
    }
}

#[test]
fn a_new_description_is_short_and_a_longer_one_of_an_earlier_release_is_cut() {
    let map = Map::finished(quick("sources-and-fields"));
    let before = map.saved();
    let mut review = describe(&json!(id("alpha")));
    review["data_model"] = json!("é".repeat(241));
    for action in [
        review.clone(),
        json!({"kind":"batch","actions":[review.clone()]}),
    ] {
        let output = map.send(&action);
        let said = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        assert!(!output.status.success(), "{said}");
        assert!(
            said.contains("data_model has 241 characters. Use at most 240"),
            "{said}"
        );
        assert_eq!(map.saved()["sources"], before["sources"]);
    }
    review["data_model"] = json!("é".repeat(240));
    map.act(review);

    let mut saved = map.saved();
    saved["sources"][0]["review"]["purpose"] = json!("x".repeat(3_000));
    fs::write(map.state(), saved.to_string()).unwrap();
    let cut = format!("{}… {}", "x".repeat(240), "é".repeat(240));
    assert_eq!(map.descriptions()[0], cut);
    map.reconcile();
    assert_eq!(map.descriptions(), [(); 3].map(|()| json!(cut)));
}
