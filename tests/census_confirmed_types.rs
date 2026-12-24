#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Diagnostic, EnvironmentId, Scope},
    discovery::DiscoverRequest,
    environment::{Pack, PackData},
    inventory::InventoryState,
    mcp::{self, Transport},
    network::SearchBackend,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Output,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-02T00:00:00Z";
const AFTER: &str = "2026-01-02T00:00:01Z";
const REPO: &str = "synthetic_alerts";

fn environment() -> EnvironmentId {
    tenant('0')
}
fn tenant(digit: char) -> EnvironmentId {
    serde_json::from_value(json!({
        "cloud":"us1","tenant":digit.to_string().repeat(32),"view":"synthetic_view"
    }))
    .unwrap()
}
fn scope(type_: &str) -> Scope {
    Scope {
        repo: Some(REPO.into()),
        type_: Some(type_.into()),
        event: None,
    }
}
fn census(rows: &[(&str, &str, u64)]) -> Value {
    rows.iter()
        .map(|(repo, type_, events)| {
            json!({"#repo":repo,"#type":type_,"@sourcetype":"synthetic","events":events})
        })
        .collect()
}
fn write(path: &Path, value: &impl serde::Serialize) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}
fn success(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}
fn refusal(output: Output) -> (String, String) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let body: Value = serde_json::from_slice(&output.stderr).unwrap();
    (
        body["code"].as_str().unwrap().into(),
        body["message"].as_str().unwrap().into(),
    )
}

/// The answer a synthetic source with 10 events and one field gives to a discovery search.
fn answer(query: &str) -> Value {
    if query.contains("| fieldset()") {
        return json!([{"field":"user"}]);
    }
    if query.contains("groupBy([#event.dataset]") {
        return json!([{"total":10}]);
    }
    if query.contains("stats([count(as=total)") {
        let present = if query.contains("count(field=\"#event_simpleName\"") {
            0
        } else {
            10
        };
        let mut row = json!({"total":10});
        for index in 0..query.matches(", as=c").count() {
            row[format!("c{index}")] = json!(present);
        }
        return json!([row]);
    }
    if query.contains("| head(10) | select([") {
        return json!([{"user":"synthetic-user"}]);
    }
    if query == cqlmatic::inventory::SCOUT_QUERY {
        return census(&[(REPO, "none", 4200), (REPO, "alert", 10)]);
    }
    assert!(query.ends_with("count(as=events)"), "{query}");
    json!([{"events":10}])
}

#[derive(Default)]
struct Searches(BTreeMap<String, Value>);
impl SearchBackend for Searches {
    fn start(
        &mut self,
        _: &str,
        query: &str,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        let job = format!("job-{}", self.0.len());
        self.0.insert(job.clone(), answer(query));
        Ok(job)
    }
    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":self.0[job]}))
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Ok(())
    }
}

struct Inventory(PathBuf);
impl Drop for Inventory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Inventory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-census-types-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn state(&self) -> PathBuf {
        self.0.join("inventory").join("state.json")
    }
    fn run(&self, action: &Value) -> Output {
        let request = self.file("action.json");
        write(&request, &json!({"schema_version":1,"action":action}));
        cli_support::command_in(&self.0)
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.state())
            .arg("--request")
            .arg(request)
            .output()
            .unwrap()
    }
    fn call(&self, action: Value) -> Value {
        success(self.run(&action))
    }
    fn scout(&self, environment: &EnvironmentId, rows: &Value) {
        self.call(
            json!({"kind":"prepare-scout","environment":environment,"start":START,"end":END}),
        );
        let file = self.file("census.json");
        write(&file, &json!({"result":rows}));
        self.call(json!({"kind":"import-scout","result_file":file,"retrieved_at":AFTER}));
    }
    fn confirm(&self, environment: &EnvironmentId, expected: &[Scope]) {
        self.call(
            json!({"kind":"confirm-target","environment":environment,"scope":"selected-sources",
            "context":"Synthetic selected sources","expected_sources":expected}),
        );
    }
    fn prepare(&self) -> Output {
        self.run(
            &json!({"kind":"prepare-discovery","start":START,"end":END,"max_queries":60,"max_seconds":600}),
        )
    }
    /// `env discover` in its own folder. A run that passes the selector review ends at the
    /// missing credentials and leaves its checkpoint for the synthetic searches.
    fn discover(&self, args: &[&str], sources: &[Scope], with_inventory: bool) -> Output {
        write(&self.file("discover.json"), &request(sources));
        let mut command = cli_support::command_in(&self.0);
        command
            .current_dir(&self.0)
            .args(["env", "discover", "--request", "discover.json"])
            .args(["--pack", "result.json", "--receipt", "receipt.json"])
            .args(args);
        if with_inventory {
            command.arg("--inventory-state").arg(self.state());
        }
        command.output().unwrap()
    }
    fn discover_native(&self, sources: &[Scope]) -> Output {
        let output = self.discover(&["--execute", "--state", "run.json"], sources, true);
        let (code, message) = refusal(output);
        assert!(code.starts_with("AUTH_"), "{code}: {message}");
        let done = mcp::run_native(&self.file("run.json"), &mut Searches::default()).unwrap();
        assert_eq!(done.status, "complete");
        self.run(
            &json!({"kind":"import-pack","mode":"update","pack_file":self.file("result.json"),
            "native_proof_file":self.file("run.json")}),
        )
    }
    /// Answer every search of the prepared run through `--next-probe`.
    fn drive(&self) {
        let mut pending: Option<(String, PathBuf)> = None;
        for _ in 0..60 {
            let mut command = cli_support::command_in(&self.0);
            command
                .args(["env", "inventory", "--json", "--next-probe", "--state"])
                .arg(self.state());
            if let Some((id, file)) = &pending {
                command
                    .arg("--probe-id")
                    .arg(id)
                    .arg("--result-file")
                    .arg(file);
            }
            let reply = success(command.output().unwrap());
            let Some(probe) = reply["action"]["probe"].as_object() else {
                assert_eq!(reply["action"]["state"], "complete", "{reply}");
                return;
            };
            let file = self.file("answer.json");
            let query = probe["arguments"]["query_string"].as_str().unwrap();
            write(&file, &json!({"result":answer(query)}));
            pending = Some((probe["probe_id"].as_str().unwrap().into(), file));
        }
        panic!("Discovery did not finish");
    }
    fn check(&self, query: &str, strict: bool) -> Value {
        let mut command = cli_support::command_in(&self.0);
        command
            .args(["check", query, "--json", "--inventory-state"])
            .arg(self.state());
        if strict {
            command.arg("--require-observed");
        }
        let output = command.output().unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
    }
    /// Every check of the `none` source reads like the same check of the `alert` source.
    fn assert_checks_like_any_other_source(&self) {
        for (filter, strict, outcome) in [
            ("user=*", false, "ready"),
            ("user=*", true, "ready"),
            ("absent_field=*", false, "needs-fix"),
            ("absent_field=*", true, "needs-context"),
        ] {
            let query = |type_: &str| format!("#repo={REPO} #type={type_} | {filter}");
            let none = self.check(&query("none"), strict);
            assert_eq!(none["outcome"], outcome, "{none}");
            let codes = |reply: &Value| -> Vec<Value> {
                reply["diagnostics"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|d| d["code"].clone())
                    .collect()
            };
            let alert = self.check(&query("alert"), strict);
            assert_eq!(none["outcome"], alert["outcome"], "{filter} {strict}");
            assert_eq!(codes(&none), codes(&alert), "{filter} {strict}");
            assert_eq!(
                none["grounding"]["status"], alert["grounding"]["status"],
                "{filter} {strict}"
            );
        }
    }
}

fn request(sources: &[Scope]) -> DiscoverRequest {
    serde_json::from_value(json!({
        "schema_version":1,"environment":environment(),"start":START,"end":END,
        "sources":sources,"max_queries":60,"max_seconds":600
    }))
    .unwrap()
}
/// A pack written by hand: one declared source with these selectors.
fn hand_written(selectors: &Value) -> Pack {
    Pack::new(
        environment(),
        AFTER.into(),
        PackData {
            sources: vec![json!({"id":"env:source:hand-written","kind":"source",
                "name":"Synthetic source","inventory_status":"declared-only","selectors":selectors,
                "provenance_ids":["prov:hand"]})],
            provenance: vec![json!({"id":"prov:hand","source_type":"manual-curation",
                "canonical_source":"Synthetic declaration","retrieved_at":AFTER,"redaction_status":"none",
                "coverage_status":"declared-only"})],
            ..PackData::default()
        },
    )
    .unwrap()
}

#[test]
fn a_type_the_census_counted_needs_no_confirmation_for_native_discovery_and_import() {
    let dir = Inventory::new();
    let sources = [scope("none"), scope("alert")];
    dir.scout(
        &environment(),
        &census(&[(REPO, "none", 4200), (REPO, "alert", 10)]),
    );
    dir.confirm(&environment(), &sources);
    let imported = success(dir.discover_native(&sources));
    assert_eq!(
        imported["action"]["native_proof_added"], true,
        "{imported:?}"
    );
    dir.assert_checks_like_any_other_source();

    // Neither another import nor another run asks again.
    let input = dir.file("other.json");
    write(
        &input,
        &hand_written(&json!({"repo":"synthetic_other","type":"event"})),
    );
    dir.call(json!({"kind":"import-pack","pack_file":input}));
    dir.assert_checks_like_any_other_source();
    success(dir.prepare());
}

#[test]
fn a_type_the_census_counted_needs_no_confirmation_through_the_relay() {
    let dir = Inventory::new();
    let sources = [scope("none"), scope("alert")];
    dir.scout(
        &environment(),
        &census(&[(REPO, "none", 4200), (REPO, "alert", 10)]),
    );
    dir.confirm(&environment(), &sources);
    success(dir.prepare());
    dir.drive();
    dir.assert_checks_like_any_other_source();
    success(dir.prepare());
}

fn native_scout(dir: &Inventory) {
    dir.confirm(&environment(), &[scope("none")]);
    let prepared = dir.call(
        json!({"kind":"prepare-native-scout","environment":environment(),
        "start":START,"end":END,"max_seconds":60}),
    );
    let request = serde_json::from_value(prepared["action"]["request"].clone()).unwrap();
    let proof = dir.file("scout-run.json");
    mcp::init_resumable(
        request,
        &proof,
        &dir.file("scout-pack.json"),
        &dir.file("scout-receipt.json"),
        Transport::Native,
    )
    .unwrap();
    mcp::run_native(&proof, &mut Searches::default()).unwrap();
    dir.call(json!({"kind":"import-native-scout","proof_file":proof}));
}

fn refresh(dir: &Inventory) {
    const NOW: &str = "2026-01-03T00:00:00Z";
    const LATER: &str = "2026-01-03T00:00:01Z";
    dir.confirm(&environment(), &[scope("none")]);
    let mut state: InventoryState =
        serde_json::from_slice(&fs::read(dir.state()).unwrap()).unwrap();
    let host = json!({"schema_version":1,"environment":environment(),"session_id":"synthetic-session",
        "verified_at":NOW,"mechanism":"provider-enforced-search-lifetime","max_search_seconds":60,
        "capability_reference":"synthetic provider capability document",
        "verification_evidence":"Synthetic host verified a provider search lifetime, independently of client wait time"});
    let id = state
        .prepare_refresh(
            "synthetic-session".into(),
            &serde_json::to_vec(&host).unwrap(),
            false,
            NOW,
        )
        .unwrap();
    state
        .dispatch_refresh(&id, "synthetic-session", NOW)
        .unwrap();
    let raw = serde_json::to_vec(&json!({"result":census(&[(REPO, "none", 1)])})).unwrap();
    let attempt = state.refresh_attempts.iter().find(|a| a.id == id).unwrap();
    let report = json!({"schema_version":1,"attempt_id":id,"environment":environment(),
        "session_id":"synthetic-session","arguments":attempt.arguments,"termination":"completed",
        "recorded_at":LATER,"search_started_at":attempt.dispatched_at,
        "result_sha256":cqlmatic::sha256_hex(&raw),
        "evidence":"Synthetic exact-attempt host termination evidence"});
    state
        .settle_refresh(&id, &serde_json::to_vec(&report).unwrap(), LATER)
        .unwrap();
    state.import_refresh(&id, &raw, LATER).unwrap();
    write(&dir.state(), &state);
}

#[test]
fn every_imported_census_confirms_its_types() {
    for (name, import) in [
        (
            "import-scout",
            (|dir| {
                dir.scout(&environment(), &census(&[(REPO, "none", 1)]));
                dir.confirm(&environment(), &[scope("none")]);
            }) as fn(&Inventory),
        ),
        ("import-native-scout", native_scout),
        ("imported refresh", refresh),
    ] {
        let dir = Inventory::new();
        import(&dir);
        let input = dir.file("input.json");
        write(&input, &hand_written(&json!(scope("none"))));
        let action = json!({"kind":"import-pack","pack_file":input});
        assert!(dir.run(&action).status.success(), "{name}");
        assert!(dir.prepare().status.success(), "{name}");
    }
}

/// An inventory that cannot confirm the wanted source, and what it says about it.
struct Refused {
    name: &'static str,
    wanted: Scope,
    /// The environment and the census that the inventory imported.
    census: Option<(EnvironmentId, Value)>,
    confirmed: bool,
    code: &'static str,
    says: &'static str,
}

#[test]
fn only_the_exact_counted_source_of_the_confirmed_target_is_confirmed() {
    const REVIEW: &str = "PACK_SELECTOR_REVIEW";
    const NO_EVENTS: &str = "No imported census in this inventory has events for \
        #repo=\"synthetic_alerts\" #type=\"none\".";
    let refused =
        |name: &'static str, rows: Option<Value>, wanted: &str, says: &'static str| Refused {
            name,
            wanted: scope(wanted),
            census: rows.map(|rows| (environment(), rows)),
            confirmed: true,
            code: REVIEW,
            says,
        };
    let cases = [
        refused("no census", None, "none", NO_EVENTS),
        refused(
            "zero events",
            Some(census(&[(REPO, "none", 0), (REPO, "alert", 5)])),
            "none",
            NO_EVENTS,
        ),
        refused(
            "another repository",
            Some(census(&[("synthetic_other", "none", 5)])),
            "none",
            NO_EVENTS,
        ),
        refused(
            "another spelling",
            Some(census(&[(REPO, "None", 5), (REPO, "none ", 5)])),
            "none",
            NO_EVENTS,
        ),
        refused(
            "events without a type",
            Some(json!([
                {"#repo":REPO,"events":5},
                {"#repo":REPO,"#type":null,"events":5},
                {"#repo":REPO,"#type":"","events":5}
            ])),
            "none",
            NO_EVENTS,
        ),
        refused(
            "events without a type, asked for as null",
            Some(json!([
                {"#repo":REPO,"events":5},
                {"#repo":REPO,"#type":null,"events":5}
            ])),
            "null",
            "No imported census in this inventory has events for \
             #repo=\"synthetic_alerts\" #type=\"null\".",
        ),
        Refused {
            confirmed: false,
            ..refused(
                "a census without a confirmed target",
                Some(census(&[(REPO, "none", 5)])),
                "none",
                "This inventory has no confirmed target",
            )
        },
        Refused {
            census: Some((tenant('1'), census(&[(REPO, "none", 5)]))),
            code: "CLI_INPUT",
            ..refused(
                "another tenant",
                None,
                "none",
                "Selector review inventory belongs to a different environment.",
            )
        },
        Refused {
            code: "PACK_SELECTOR_INVALID",
            ..refused(
                "an invalid value that the census counted",
                Some(census(&[(REPO, "no\tne", 5)])),
                "no\tne",
                "Supply a nonblank selector without control characters",
            )
        },
    ];
    for case in cases {
        let name = case.name;
        let dir = Inventory::new();
        let sources = [case.wanted.clone()];
        let own = case.census.as_ref().map_or(environment(), |c| c.0.clone());
        if let Some((environment, rows)) = &case.census {
            dir.scout(environment, rows);
        }
        if case.confirmed {
            dir.confirm(&own, &sources);
        }
        let routes: [&[&str]; 3] = [
            &["--execute"],
            &["--execute", "--state", "run.json"],
            &["--mcp", "--state", "run.json"],
        ];
        for args in routes {
            let (code, message) = refusal(dir.discover(args, &sources, true));
            assert_eq!(code, case.code, "{name}: {message}");
            assert!(message.contains(case.says), "{name}: {message}");

            // Without an inventory the text names the one that can confirm the source.
            let (code, message) = refusal(dir.discover(args, &sources, false));
            let invalid = case.code == "PACK_SELECTOR_INVALID";
            assert_eq!(code, if invalid { case.code } else { REVIEW }, "{name}");
            assert_eq!(
                message.contains("Pass --inventory-state FILE of the inventory that imported"),
                !invalid,
                "{name}: {message}"
            );
            assert!(!dir.file("run.json").exists(), "{name}");
        }
        if own != environment() || !case.confirmed {
            continue;
        }
        let saved = fs::read(dir.state()).unwrap();
        let (code, message) = refusal(dir.prepare());
        assert_eq!(code, case.code, "{name}: {message}");
        assert!(message.contains(case.says), "{name}: {message}");
        let input = dir.file("input.json");
        write(&input, &hand_written(&json!(case.wanted)));
        let action = json!({"kind":"import-pack","pack_file":input});
        assert_eq!(refusal(dir.run(&action)).0, case.code, "{name}");
        assert_eq!(fs::read(dir.state()).unwrap(), saved, "{name}");
    }
}

#[test]
fn the_census_does_not_confirm_other_selectors_of_the_source() {
    let dir = Inventory::new();
    dir.scout(&environment(), &census(&[(REPO, "none", 5)]));
    dir.confirm(&environment(), &[scope("none")]);
    let input = dir.file("input.json");
    let import = |selectors: Value| {
        write(&input, &hand_written(&selectors));
        dir.run(&json!({"kind":"import-pack","pack_file":input}))
    };
    for key in ["sourcetype", "event_family"] {
        let (code, message) = refusal(import(json!({"repo":REPO,"type":"none",key:"tbd"})));
        assert_eq!(code, "PACK_SELECTOR_REVIEW", "{key}: {message}");
    }
    success(import(
        json!({"repo":REPO,"type":"none","sourcetype":"synthetic"}),
    ));
}
