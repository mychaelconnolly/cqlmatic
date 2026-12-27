//! A zero from a finished native run is evidence, and a user can record a source as known quiet.
#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/earlier_release.rs"]
mod earlier_release;

use cqlmatic::{
    contracts::{Diagnostic, Scope},
    discovery::{self, DiscoverRequest},
    environment::{Pack, PackData},
    mcp,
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

const VIEW: &str = "synthetic-view";

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-known-quiet-{}-{}",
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
    fn state(&self) -> PathBuf {
        self.0.join("workflow").join("state.json")
    }
    fn bytes(&self) -> Vec<u8> {
        fs::read(self.state()).unwrap()
    }
    fn saved(&self) -> Value {
        serde_json::from_slice(&self.bytes()).unwrap()
    }
    fn send(&self, action: &Value) -> Output {
        let request = self.0.join("request.json");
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
        let output = self.send(&action);
        assert!(
            output.status.success(),
            "{action}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    /// The refusal's message, after checking that the saved state is untouched.
    fn refused(&self, action: Value) -> String {
        let before = self.bytes();
        let files = files(&self.0.join("workflow"));
        let output = self.send(&action);
        assert_eq!(output.status.code(), Some(2), "{action}: {output:?}");
        assert_eq!(self.bytes(), before, "{action}");
        assert_eq!(files_changed(&self.0.join("workflow"), &files), [""; 0]);
        let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
        diagnostic["message"].as_str().unwrap().to_owned()
    }
    fn status_output(&self, flags: &[&str]) -> Vec<u8> {
        let output = cli_support::command_in(&self.0)
            .arg("status")
            .args(flags)
            .arg("--state")
            .arg(self.state())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        output.stdout
    }
    fn status(&self, flags: &[&str]) -> Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(flags);
        serde_json::from_slice(&self.status_output(&all)).unwrap()
    }
    fn text(&self) -> String {
        String::from_utf8(self.status_output(&[])).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn files(directory: &Path) -> Vec<String> {
    let mut found = vec![];
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        }
        found.push(path.to_string_lossy().into_owned());
    }
    found.sort();
    found
}
/// Paths that appeared, other than lock files, which a refused action may leave behind.
fn files_changed(directory: &Path, before: &[String]) -> Vec<String> {
    files(directory)
        .into_iter()
        .filter(|path| !before.contains(path) && !path.ends_with(".lock"))
        .collect()
}
fn write(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}
fn day(day: u32) -> String {
    format!("2026-01-{day:02}T00:00:00Z")
}
fn environment(tenant: char, view: &str) -> Value {
    json!({"cloud":"us1","tenant":tenant.to_string().repeat(32),"view":view})
}
fn scope(name: &str) -> Scope {
    Scope {
        repo: Some(format!("{name}_repo")),
        type_: Some(format!("{name}_type")),
        event: None,
    }
}
fn id(name: &str) -> String {
    discovery::source_id(&scope(name))
}
fn source(status: &Value, name: &str) -> Value {
    status["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["source_id"] == id(name))
        .cloned()
        .unwrap_or_else(|| panic!("no {name} in {status}"))
}
fn advice(value: &Value) -> String {
    value["next_actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|action| action.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Synthetic volumes. A source with events lists one field, `user`, unless `listless`.
#[derive(Clone)]
struct World {
    volumes: BTreeMap<String, u64>,
    listless: bool,
}
impl World {
    fn new(volumes: &[(&str, u64)]) -> Self {
        Self {
            volumes: volumes.iter().map(|(n, e)| (n.to_string(), *e)).collect(),
            listless: false,
        }
    }
    fn rows(&self, query: &str) -> Value {
        let name = self
            .volumes
            .keys()
            .find(|name| query.contains(&format!("{name}_repo")))
            .unwrap_or_else(|| panic!("unknown source in {query}"));
        let counts = |value: u64| {
            let mut row = json!({"total":10});
            for index in 0..query.matches(", as=c").count() {
                row[format!("c{index}")] = json!(value);
            }
            json!([row])
        };
        if query.contains("| fieldset()") {
            if self.listless {
                json!([])
            } else {
                json!([{"field":"user"}])
            }
        } else if query.contains("#event.dataset], function=count(as=events)") {
            json!([{"total":self.volumes[name]}])
        } else if query.contains("count(field=\"#event_simpleName\"") {
            counts(0)
        } else if query.contains("stats([count(as=total)") {
            counts(10)
        } else if query.contains("| head(10) | select([") {
            json!([{"user":format!("{name}-user")}])
        } else if query.contains("stats([count(as=events), groupBy([#repo.cid]") {
            json!([{"events":self.volumes[name]}])
        } else {
            panic!("unexpected probe {query}")
        }
    }
}

/// What goes wrong with the search for one source.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    Rejected,
    Partial,
    Unconfirmed,
}
struct Api {
    world: World,
    fault: Fault,
    query: String,
}
impl Api {
    fn faulty(&self) -> bool {
        self.query.contains("faulty_repo")
    }
}
impl SearchBackend for Api {
    fn start(
        &mut self,
        _: &str,
        query: &str,
        _: &str,
        _: &str,
        _: Instant,
    ) -> Result<String, Diagnostic> {
        self.query = query.into();
        if self.fault == Fault::Rejected && self.faulty() {
            return Err(Diagnostic::error(
                "HTTP_START_REJECTED",
                "The search was refused.",
            ));
        }
        Ok("synthetic-job".into())
    }
    fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
        let mut answer = json!({"done":true,"cancelled":false,"metaData":{},
            "events":self.world.rows(&self.query)});
        if self.fault == Fault::Partial && self.faulty() {
            answer["cancelled"] = json!(true);
        }
        Ok(answer)
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        if self.fault == Fault::Unconfirmed && self.faulty() {
            return Err(Diagnostic::error(
                "HTTP_STATUS",
                "Cleanup did not complete.",
            ));
        }
        Ok(())
    }
}

/// One standalone native run over `[start, end]`, as `env discover --execute --state` saves it.
fn native_run(
    dir: &Temp,
    label: &str,
    environment: Value,
    window: (u32, u32),
    volumes: &[(&str, u64)],
    fault: Fault,
) -> (PathBuf, String) {
    let request = json!({
        "schema_version":1,"environment":environment,"start":day(window.0),"end":day(window.1),
        "sources":volumes.iter().map(|(name, _)| scope(name)).collect::<Vec<_>>(),
        "max_queries":60,"max_seconds":300
    });
    execute(dir, label, request, volumes, fault)
}
fn execute(
    dir: &Temp,
    label: &str,
    request: Value,
    volumes: &[(&str, u64)],
    fault: Fault,
) -> (PathBuf, String) {
    let request: DiscoverRequest = serde_json::from_value(request).unwrap();
    let directory = dir.0.join(label);
    fs::create_dir(&directory).unwrap();
    let checkpoint = directory.join("state.json");
    mcp::init_resumable(
        request,
        &checkpoint,
        &directory.join("pack.json"),
        &directory.join("receipt.json"),
        mcp::Transport::Native,
    )
    .unwrap();
    let mut api = Api {
        world: World::new(volumes),
        fault,
        query: String::new(),
    };
    let output = mcp::run_native(&checkpoint, &mut api).unwrap();
    (checkpoint, output.status.to_owned())
}
fn quiet_run(dir: &Temp, label: &str, window: (u32, u32), names: &[&str]) -> PathBuf {
    let volumes: Vec<_> = names.iter().map(|name| (*name, 0)).collect();
    let (checkpoint, status) = native_run(
        dir,
        label,
        environment('0', VIEW),
        window,
        &volumes,
        Fault::None,
    );
    assert_eq!(status, "failed");
    checkpoint
}
fn import_quiet(checkpoint: &Path) -> Value {
    json!({"kind":"import-quiet-run","proof_file":checkpoint})
}
fn mark(name: &str) -> Value {
    json!({"kind":"confirm-quiet-source","source_id":id(name),
        "reason":"The synthetic device is switched off until spring","reviewed_at":day(20)})
}
fn reconcile() -> Value {
    json!({"kind":"reconcile","reviewed_at":day(20)})
}

fn confirm(dir: &Temp, scope_name: &str, names: &[&str]) {
    dir.call(
        json!({"kind":"confirm-target","environment":environment('0', VIEW),"scope":scope_name,
        "context":"Synthetic quiet sources",
        "expected_sources":names.iter().map(|name| scope(name)).collect::<Vec<_>>()}),
    );
}
fn review(dir: &Temp, name: &str) {
    dir.call(
        json!({"kind":"review-source","source_id":id(name),"purpose":"Synthetic events",
        "data_model":"Synthetic model","reviewed_at":day(2),"evidence":"Synthetic review"}),
    );
    dir.call(json!({"kind":"parser-not-applicable","source_id":id(name),
        "reason":"falcon-sensor-native","reviewed_at":day(2),"evidence":"Synthetic native source"}));
}
fn census(dir: &Temp, window: (u32, u32), rows: &[(&str, u64)]) -> Value {
    let plan = dir.call(
        json!({"kind":"prepare-scout","environment":environment('0', VIEW),
        "start":day(window.0),"end":day(window.1)}),
    );
    let file = dir.0.join("census.json");
    let rows: Vec<_> = rows
        .iter()
        .map(|(name, events)| {
            json!({"#repo":format!("{name}_repo"),"#type":format!("{name}_type"),"events":events})
        })
        .collect();
    write(&file, &json!({"result":rows}));
    dir.call(json!({"kind":"import-scout","result_file":file,
        "arguments":plan["action"]["arguments"],"retrieved_at":day(window.1)}))
}
fn prepare(dir: &Temp, window: (u32, u32), names: &[&str]) -> Value {
    dir.call(json!({"kind":"prepare-discovery","start":day(window.0),
        "end":day(window.1),"max_queries":60,"max_seconds":300,
        "source_ids":names.iter().map(|name| id(name)).collect::<Vec<_>>()}))
}
/// Answer the next search of the latest run that the inventory owns.
fn answer(dir: &Temp, progress: &Value, world: &World) -> Value {
    let probe = &progress["action"]["relay"]["probes"][0];
    let probe_id = probe["probe_id"].clone();
    let file = dir.0.join("answer.json");
    let query = probe["mcp"]["arguments"]["query_string"].as_str().unwrap();
    write(&file, &json!({"result":world.rows(query)}));
    dir.call(json!({"kind":"dispatch-discovery","probe_id":probe_id}));
    dir.call(json!({"kind":"discovery-step",
        "answers":[{"probe_id":probe_id,"result_file":file}]}))
}
/// Answer every remaining search of that run.
fn finish(dir: &Temp, mut progress: Value, world: &World) -> String {
    for _ in 0..60 {
        let relay = &progress["action"]["relay"];
        if relay["probes"].as_array().is_none_or(Vec::is_empty) {
            return relay["status"]
                .as_str()
                .unwrap_or_else(|| panic!("{progress}"))
                .to_owned();
        }
        progress = answer(dir, &progress, world);
    }
    panic!("the run did not finish: {progress}")
}
/// One run that the inventory owns, answered through the relay to its end.
fn relay_run(dir: &Temp, window: (u32, u32), volumes: &[(&str, u64)]) -> String {
    let names: Vec<_> = volumes.iter().map(|(name, _)| *name).collect();
    let progress = prepare(dir, window, &names);
    finish(dir, progress, &World::new(volumes))
}
/// Import the pack of a finished native run, with its checkpoint as proof.
fn import_measured(dir: &Temp, label: &str, window: (u32, u32), volumes: &[(&str, u64)]) -> Value {
    let checkpoint = measured_run(dir, label, window, volumes);
    dir.call(with_pack(&checkpoint))
}
fn measured_run(dir: &Temp, label: &str, window: (u32, u32), volumes: &[(&str, u64)]) -> PathBuf {
    let environment = environment('0', VIEW);
    let (checkpoint, status) = native_run(dir, label, environment, window, volumes, Fault::None);
    assert_eq!(status, "complete");
    checkpoint
}
fn with_pack(checkpoint: &Path) -> Value {
    json!({"kind":"import-pack","mode":"update","native_proof_file":checkpoint,
        "pack_file":checkpoint.with_file_name("pack.json")})
}
/// Import a pack, without a run, that says whether a source had events in a window.
fn import_record(dir: &Temp, name: &str, window: (u32, u32), observed: bool) {
    let evidence = json!({"observed":observed,"observation_window":span(window)});
    let proof = json!({"source_type":"mcp-observation","retrieved_at":day(window.1),
        "observation_window":span(window)});
    import_pack(dir, name, "update", evidence, vec![proof]);
}
fn span(window: (u32, u32)) -> String {
    format!("{}/{}", day(window.0), day(window.1))
}
fn import_pack(dir: &Temp, name: &str, mode: &str, evidence: Value, proofs: Vec<Value>) {
    import_fields(dir, name, mode, evidence, proofs, vec![]);
}
/// The same with fields of that source. Each field names its proofs.
fn import_fields(
    dir: &Temp,
    name: &str,
    mode: &str,
    evidence: Value,
    mut proofs: Vec<Value>,
    fields: Vec<Value>,
) {
    let retrieved = proofs[0]["retrieved_at"].as_str().unwrap();
    let created = format!("{}T23:59:59Z", &retrieved[..10]);
    for proof in &mut proofs {
        let proof_id = format!(
            "prov:mcp:record-{}",
            proof["retrieved_at"].as_str().unwrap()
        );
        for (key, value) in [
            ("id", proof_id.as_str()),
            ("canonical_source", "synthetic-record"),
            ("redaction_status", "none"),
            ("coverage_status", "observed-only"),
        ] {
            if proof[key].is_null() {
                proof[key] = json!(value);
            }
        }
    }
    let declared = evidence["declared"] == true;
    let proof_ids: Vec<_> = proofs.iter().map(|proof| proof["id"].clone()).collect();
    let data = PackData {
        sources: vec![
            json!({"id":id(name),"kind":"source","name":"Synthetic source",
            "inventory_status":if declared {"inventoried"} else {"observed-only"},
            "selectors":{"repo":format!("{name}_repo"),
            "type":format!("{name}_type")},"provenance_ids":proof_ids,"evidence":evidence}),
        ],
        fields,
        values: vec![],
        provenance: proofs,
        annotations: vec![],
    };
    let environment = serde_json::from_value(environment('0', VIEW)).unwrap();
    let file = dir.0.join("record.json");
    let pack = Pack::new(environment, created, data).unwrap();
    write(&file, &serde_json::to_value(pack).unwrap());
    let reply = dir.call(json!({"kind":"import-pack","mode":mode,"pack_file":file}));
    assert_eq!(reply["action"]["pack_updated"], true, "{reply}");
}
fn known_quiet(dir: &Temp, name: &str) -> Value {
    source(&dir.status(&[]), name)["known_quiet"].clone()
}
/// A full-environment map in which only `idle`, which has no measurement, is still open.
fn otherwise_complete(dir: &Temp) {
    confirm(dir, "full-environment", &["live", "idle"]);
    census(dir, (1, 2), &[("live", 10)]);
    review(dir, "live");
    review(dir, "idle");
    let catalog = dir.0.join("catalog.json");
    write(
        &catalog,
        &json!({"resources":[],"meta":{"pagination":{"total":0,"offset":0}}}),
    );
    dir.call(
        json!({"kind":"import-parsers","retrieved_at":day(2),"details":[],
        "pages":[{"offset":0,"limit":100,"result_file":catalog}]}),
    );
    assert_eq!(relay_run(dir, (1, 2), &[("live", 10)]), "complete");
}

#[test]
fn an_all_quiet_run_becomes_a_known_quiet_source_until_it_has_events_again() {
    let dir = Temp::new();
    otherwise_complete(&dir);
    let open = dir.status(&[]);
    assert_eq!(source(&open, "live")["status"], "done", "{open}");
    assert_eq!(source(&open, "idle")["measurements"], "unknown");
    assert_eq!(open["complete_except_known_quiet"], false);

    // The run ends without a pack, and its report says where the zero belongs.
    let checkpoint = quiet_run(&dir, "idle-run", (2, 3), &["idle"]);
    let proof = fs::read(&checkpoint).unwrap();
    let report = cli_support::command_in(&dir.0)
        .args(["env", "discover", "--execute", "--state"])
        .arg(&checkpoint)
        .output()
        .unwrap();
    assert_eq!(report.status.code(), Some(2), "{report:?}");
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(report["diagnostics"][0]["code"], "DISCOVERY_EVIDENCE");
    assert!(
        report["next_action"]
            .as_str()
            .is_some_and(|text| text.contains("import-quiet-run") && text.contains("proof_file")),
        "{report}"
    );

    let imported = dir.call(import_quiet(&checkpoint));
    assert_eq!(imported["action"]["already_imported"], false, "{imported}");
    assert_eq!(imported["action"]["executes_searches"], false);
    assert_eq!(imported["action"]["quiet_source_ids"], json!([id("idle")]));
    let retained = PathBuf::from(dir.saved()["native_runs"][0]["path"].as_str().unwrap());
    assert_eq!(fs::read(&retained).unwrap(), proof);
    let once = dir.bytes();
    let again = dir.call(import_quiet(&checkpoint));
    assert_eq!(again["action"]["already_imported"], true, "{again}");
    assert_eq!(dir.bytes(), once);

    fs::remove_dir_all(checkpoint.parent().unwrap()).unwrap();
    let status = dir.status(&[]);
    let idle = source(&status, "idle");
    for (key, value) in [
        ("events", json!(0)),
        ("start", json!(day(2))),
        ("end", json!(day(3))),
        ("view", json!(VIEW)),
        (
            "native_run_id",
            dir.saved()["native_runs"][0]["run_id"].clone(),
        ),
    ] {
        assert_eq!(idle["quiet"][key], value, "{key}: {idle}");
    }
    assert_eq!(idle["measurements"], "pending");
    assert_eq!(idle["observation"], "pending");
    assert!(advice(&idle).contains("confirm-quiet-source"), "{idle}");
    assert_eq!(status["complete_except_known_quiet"], false);
    assert_eq!(status["known_quiet_source_count"], 0);

    dir.call(mark("idle"));
    let reconciled = dir.call(reconcile());
    let status = &reconciled["status"];
    assert_eq!(status["full_map_complete"], false, "{status}");
    assert_eq!(status["complete_except_known_quiet"], true, "{status}");
    assert_eq!(status["known_quiet_source_count"], 1);
    let step = reconciled["action"]["next_action"].as_str().unwrap();
    assert!(step.contains("complete_except_known_quiet"), "{step}");
    for flags in [&[][..], &["--summary"]] {
        let status = dir.status(flags);
        assert_eq!(status["full_map_complete"], false);
        assert_eq!(status["complete_except_known_quiet"], true, "{status}");
        assert_eq!(status["known_quiet_source_count"], 1);
        let message = status["message"].as_str().unwrap();
        assert!(
            message.starts_with("Complete except 1 known quiet source."),
            "{message}"
        );
        assert_eq!(
            status["completion_detail"]["expected_sources_open"]["measurements"],
            0
        );
        let idle = source(&status, "idle");
        assert_ne!(idle["status"], "done", "{idle}");
        assert_ne!(idle["measurements"], "done", "{idle}");
        for (key, value) in [
            ("active", json!(true)),
            ("events", json!(0)),
            ("start", json!(day(2))),
            ("end", json!(day(3))),
            ("view", json!(VIEW)),
            ("reviewed_at", json!(day(20))),
            (
                "reason",
                json!("The synthetic device is switched off until spring"),
            ),
            (
                "native_run_id",
                dir.saved()["native_runs"][0]["run_id"].clone(),
            ),
        ] {
            assert_eq!(idle["known_quiet"][key], value, "{key}: {idle}");
        }
        assert!(!advice(&idle).contains("Complete a finite"), "{idle}");
        assert!(!advice(&status).contains("need measurements"), "{status}");
    }
    let brief = dir.status(&["--brief"]);
    assert_eq!(brief["full_map_complete"], false);
    assert_eq!(brief["complete_except_known_quiet"], true, "{brief}");
    assert_eq!(brief["known_quiet_source_count"], 1);
    assert_eq!(brief["known_quiet_sources"][0]["source_id"], id("idle"));
    assert_eq!(brief["known_quiet_sources"][0]["start"], day(2));
    assert_eq!(brief["known_quiet_sources"][0]["end"], day(3));
    let text = dir.text();
    for expected in [
        "Environment inventory: complete except 1 known quiet source",
        "Known quiet: zero events in 2026-01-02T00:00:00Z/2026-01-03T00:00:00Z on view \"synthetic-view\"",
        "The synthetic device is switched off until spring",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains("map complete"), "{text}");

    // A later census counts events for the source, so the mark no longer applies.
    let counted = census(&dir, (3, 4), &[("live", 10), ("idle", 4)]);
    let status = &counted["status"];
    assert_eq!(status["complete_except_known_quiet"], false, "{status}");
    assert_eq!(status["known_quiet_source_count"], 0);
    let idle = source(status, "idle");
    assert_eq!(idle["known_quiet"]["active"], false, "{idle}");
    let since = &idle["known_quiet"]["events_since"];
    assert_eq!(since["evidence"], "census", "{idle}");
    assert_eq!(since["events"], 4);
    assert_eq!(since["end"], day(4));
    let next = advice(&idle);
    assert!(next.contains("has events again"), "{next}");
    assert!(next.contains("prepare-discovery"), "{next}");
    dir.call(reconcile());
    assert_eq!(dir.status(&[])["complete_except_known_quiet"], false);
    assert!(dir.text().contains("Environment inventory: work remains"));
}

#[test]
fn an_all_quiet_import_refuses_every_other_run_and_changes_nothing() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle", "faulty"]);

    let (foreign, _) = native_run(
        &dir,
        "foreign",
        environment('1', VIEW),
        (2, 3),
        &[("idle", 0)],
        Fault::None,
    );
    let message = dir.refused(import_quiet(&foreign));
    assert!(message.contains("different environment"), "{message}");
    let (view, _) = native_run(
        &dir,
        "view",
        environment('0', "another-view"),
        (2, 3),
        &[("idle", 0)],
        Fault::None,
    );
    let message = dir.refused(import_quiet(&view));
    assert!(message.contains("different environment"), "{message}");

    for (label, fault, expected) in [
        ("rejected", Fault::Rejected, "failed"),
        ("partial", Fault::Partial, "paused"),
        ("unconfirmed", Fault::Unconfirmed, "cleanup-pending"),
    ] {
        let (checkpoint, status) = native_run(
            &dir,
            label,
            environment('0', VIEW),
            (2, 3),
            &[("idle", 0), ("faulty", 0)],
            fault,
        );
        assert_eq!(status, expected, "{label}");
        let message = dir.refused(import_quiet(&checkpoint));
        assert!(
            message.contains("every selected source"),
            "{label}: {message}"
        );
    }

    // A run with a pack keeps its own import.
    let (complete, status) = native_run(
        &dir,
        "complete",
        environment('0', VIEW),
        (2, 3),
        &[("idle", 5)],
        Fault::None,
    );
    assert_eq!(status, "complete");
    let message = dir.refused(import_quiet(&complete));
    assert!(message.contains("import-pack"), "{message}");

    // A source the inventory does not list may be misspelled, and that also counts zero.
    let unknown = quiet_run(&dir, "unknown", (2, 3), &["misspelled"]);
    let message = dir.refused(import_quiet(&unknown));
    assert!(message.contains("confirm-target"), "{message}");

    // An altered checkpoint is not evidence.
    let genuine = quiet_run(&dir, "genuine", (2, 3), &["idle"]);
    let saved: Value = serde_json::from_slice(&fs::read(&genuine).unwrap()).unwrap();
    let capture = saved["session"]["captures"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    let altered = dir.0.join("altered.json");
    for (pointer, value) in [
        (
            format!("/session/captures/{capture}/receipt/cleanup"),
            json!("unconfirmed"),
        ),
        (
            format!("/session/captures/{capture}/receipt/events"),
            json!([{"total":3}]),
        ),
        (
            "/session/attempts/0/outcome".into(),
            json!("cleanup-pending"),
        ),
        ("/producer_version".into(), json!("0.1.2")),
    ] {
        let mut copy = saved.clone();
        *copy
            .pointer_mut(&pointer)
            .unwrap_or_else(|| panic!("{pointer}")) = value;
        write(&altered, &copy);
        dir.refused(import_quiet(&altered));
    }
    let message =
        dir.refused(json!({"kind":"import-quiet-run","proof_file":dir.0.join("request.json")}));
    assert!(!message.is_empty());

    // The control: the genuine checkpoint is accepted by the same inventory.
    dir.call(import_quiet(&genuine));
}

/// Rewrite a checkpoint as an earlier release saved it.
fn as_release(checkpoint: &Path, producer: &str, plan: &str) {
    // The earlier query counted events without grouping by owner.
    let bytes = fs::read_to_string(checkpoint).unwrap().replace(
        "stats([count(as=events), groupBy([#repo.cid], function=count(as=owned), limit=max)])",
        "count(as=events)",
    );
    let mut saved: Value = serde_json::from_str(&bytes).unwrap();
    let captures = saved["session"]["captures"].as_object_mut().unwrap();
    let capture: discovery::Capture =
        serde_json::from_value(captures.values().next().unwrap().clone()).unwrap();
    let id = discovery::probe_id(VIEW, &capture.probe);
    let digest = cqlmatic::sha256_hex(&serde_json::to_vec(&capture).unwrap());
    captures.clear();
    captures.insert(id.clone(), json!(capture));
    saved["session"]["capture_sha256"] = json!({id: digest});
    earlier_release::relabel(&mut saved, producer, plan);
    if plan < "bounded-discovery-v6" {
        // Releases before 0.1.17 did not save how far a dispatch got.
        for attempt in saved["session"]["attempts"].as_array_mut().unwrap() {
            attempt.as_object_mut().unwrap().remove("dispatch_phase");
        }
    }
    write(checkpoint, &saved);
    mcp::inspect_state(checkpoint).unwrap();
}

#[test]
fn a_quiet_run_of_an_older_release_is_imported_when_its_plan_is_supported() {
    for (producer, plan, supported) in [
        ("0.1.19", "bounded-discovery-v6", true),
        ("0.1.16", "bounded-discovery-v5", true),
        ("0.1.15", "bounded-discovery-v4", false),
    ] {
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle"]);
        let request = json!({"schema_version":1,"environment":environment('0', VIEW),
            "start":day(2),"end":day(3),"sources":[scope("idle")],"depth":"sources-only",
            "max_queries":60,"max_seconds":300});
        let (checkpoint, status) = execute(&dir, "old", request, &[("idle", 0)], Fault::None);
        assert_eq!(status, "failed");
        as_release(&checkpoint, producer, plan);
        let report = cli_support::command_in(&dir.0)
            .args([
                "env",
                "discover",
                "--execute",
                "--cleanup-status",
                "--state",
            ])
            .arg(&checkpoint)
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&report.stdout).unwrap();
        let next = report["next_action"].as_str().unwrap();
        assert_eq!(
            next.contains("import-quiet-run"),
            supported,
            "{producer}: {next}"
        );
        if supported {
            dir.call(import_quiet(&checkpoint));
            let idle = source(&dir.status(&[]), "idle");
            assert_eq!(idle["quiet"]["end"], day(3), "{producer}: {idle}");
        } else {
            let message = dir.refused(import_quiet(&checkpoint));
            assert!(message.contains("0.1.15 or older"), "{producer}: {message}");
        }
    }
}

#[test]
fn a_mark_needs_a_recorded_zero_that_no_newer_events_contradict() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle", "live"]);
    let message = dir.refused(mark("idle"));
    assert!(message.contains("no zero"), "{message}");
    let mut unknown = mark("idle");
    unknown["source_id"] = json!(id("missing"));
    dir.refused(unknown);

    dir.call(import_quiet(&quiet_run(&dir, "first", (2, 3), &["idle"])));
    for (key, value) in [("reason", ""), ("reviewed_at", "yesterday")] {
        let mut invalid = mark("idle");
        invalid[key] = json!(value);
        dir.refused(invalid);
    }

    // Events in a later window: the zero is history, whichever was imported first.
    census(&dir, (4, 5), &[("idle", 3)]);
    let message = dir.refused(mark("idle"));
    assert!(message.contains("events"), "{message}");
    assert!(message.contains(&day(5)), "{message}");
    let older = quiet_run(&dir, "older", (3, 4), &["idle"]);
    let message = dir.refused(import_quiet(&older));
    assert!(message.contains("events"), "{message}");
    assert!(message.contains(&day(5)), "{message}");

    // A newer zero supports a mark again.
    dir.call(import_quiet(&quiet_run(&dir, "newer", (6, 7), &["idle"])));
    dir.call(mark("idle"));
    let idle = source(&dir.status(&[]), "idle");
    assert_eq!(idle["known_quiet"]["active"], true, "{idle}");
    assert_eq!(idle["known_quiet"]["end"], day(7), "{idle}");

    // An older census that arrives now says nothing about the time after it.
    census(&dir, (1, 2), &[("idle", 8)]);
    let idle = source(&dir.status(&[]), "idle");
    assert_eq!(idle["known_quiet"]["active"], true, "{idle}");
}

#[test]
fn every_kind_of_later_evidence_with_events_ends_the_mark() {
    for kind in ["relay", "native", "pack", "refresh"] {
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle"]);
        dir.call(import_quiet(&quiet_run(&dir, "quiet", (2, 3), &["idle"])));
        dir.call(mark("idle"));
        assert_eq!(
            source(&dir.status(&[]), "idle")["known_quiet"]["active"],
            true
        );
        match kind {
            "relay" => {
                assert_eq!(relay_run(&dir, (4, 5), &[("idle", 6)]), "complete");
                // A complete run needs no list of its sources with events.
                assert!(dir.saved()["discovery_runs"][0]["events_source_ids"].is_null());
            }
            "native" | "pack" => {
                let (checkpoint, status) = native_run(
                    &dir,
                    "later",
                    environment('0', VIEW),
                    (4, 5),
                    &[("idle", 6)],
                    Fault::None,
                );
                assert_eq!(status, "complete");
                let mut import = json!({"kind":"import-pack","mode":"update",
                    "pack_file":checkpoint.with_file_name("pack.json")});
                if kind == "native" {
                    import["native_proof_file"] = json!(checkpoint);
                }
                dir.call(import);
            }
            _ => refresh(&dir, &[("idle", 6)]),
        }
        let status = dir.status(&[]);
        let idle = source(&status, "idle");
        assert_eq!(idle["known_quiet"]["active"], false, "{kind}: {idle}");
        let since = &idle["known_quiet"]["events_since"];
        assert!(since.is_object(), "{kind}");
        let note = idle["known_quiet"]["note"].as_str().unwrap();
        assert!(
            note.contains(since["end"].as_str().unwrap()),
            "{kind}: {idle}"
        );
        // A run that measured the source again leaves nothing to run for it.
        let measured = matches!(kind, "relay" | "native");
        assert_eq!(idle["measurements"] == "done", measured, "{kind}: {idle}");
        assert_eq!(
            advice(&idle).contains("has events again"),
            !measured,
            "{kind}: {idle}"
        );
        assert_eq!(status["known_quiet_source_count"], 0, "{kind}");
        assert_eq!(status["complete_except_known_quiet"], false, "{kind}");
    }
}

/// A manual refresh that counted events for the named sources in the last day.
fn refresh(dir: &Temp, rows: &[(&str, u64)]) {
    let session = "synthetic-session";
    let host = protected(
        dir,
        "host.json",
        &json!({"schema_version":1,"environment":environment('0', VIEW),"session_id":session,
        "verified_at":day(1),"mechanism":"provider-enforced-search-lifetime","max_search_seconds":60,
        "capability_reference":"Synthetic provider search capability",
        "verification_evidence":"Synthetic host verification of provider search lifetime"}),
    );
    let prepared = dir.call(json!({"kind":"prepare-refresh","session_id":session,
        "host_evidence_file":host,"automatic":false}));
    let attempt = prepared["action"]["attempt_id"].clone();
    let dispatched =
        dir.call(json!({"kind":"dispatch-refresh","attempt_id":attempt,"session_id":session}));
    let rows: Vec<_> = rows
        .iter()
        .map(|(name, events)| {
            json!({"#repo":format!("{name}_repo"),"#type":format!("{name}_type"),
                "@sourcetype":"synthetic-label","events":events})
        })
        .collect();
    let result = protected(dir, "refresh.json", &json!({"result":rows}));
    let settlement = protected(
        dir,
        "settlement.json",
        &json!({"schema_version":1,"attempt_id":attempt,"environment":environment('0', VIEW),
        "session_id":session,"arguments":dispatched["action"]["arguments"],
        "termination":"completed","recorded_at":discovery::timestamp(),
        "result_sha256":cqlmatic::sha256_hex(&fs::read(&result).unwrap()),
        "evidence":"Synthetic exact-attempt completion evidence"}),
    );
    dir.call(json!({"kind":"settle-refresh","attempt_id":attempt,"evidence_file":settlement}));
    dir.call(
        json!({"kind":"import-refresh","attempt_id":attempt,"result_file":result,
        "retrieved_at":discovery::timestamp()}),
    );
}
fn protected(dir: &Temp, name: &str, value: &Value) -> PathBuf {
    let path = dir.0.join(name);
    write(&path, value);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

#[test]
fn a_zero_from_an_inventory_run_or_beside_a_pack_can_be_marked_too() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["live", "idle"]);
    assert_eq!(
        relay_run(&dir, (2, 3), &[("live", 5), ("idle", 0)]),
        "complete"
    );
    let idle = source(&dir.status(&[]), "idle");
    assert_eq!(idle["quiet"]["run_index"], 0, "{idle}");
    dir.call(mark("idle"));
    review(&dir, "live");
    review(&dir, "idle");
    let status = dir.call(reconcile())["status"].clone();
    assert_eq!(status["selected_scope_complete"], false, "{status}");
    assert_eq!(status["complete_except_known_quiet"], true, "{status}");
    let idle = source(&status, "idle");
    assert_eq!(idle["known_quiet"]["run_index"], 0, "{idle}");
    assert_eq!(idle["known_quiet"]["end"], day(3));

    // A finished native run with a pack also counted zero for one source.
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["live", "idle"]);
    let (checkpoint, status) = native_run(
        &dir,
        "mixed",
        environment('0', VIEW),
        (2, 3),
        &[("live", 5), ("idle", 0)],
        Fault::None,
    );
    assert_eq!(status, "complete");
    let import = json!({"kind":"import-pack","mode":"update",
        "pack_file":checkpoint.with_file_name("pack.json"),"native_proof_file":checkpoint});
    dir.call(import.clone());
    let once = dir.bytes();
    let status = dir.status(&[]);
    assert_eq!(source(&status, "live")["measurements"], "done", "{status}");
    let idle = source(&status, "idle");
    assert_eq!(idle["quiet"]["events"], 0, "{idle}");
    assert_eq!(idle["quiet"]["end"], day(3));
    assert_eq!(idle["measurements"], "pending");
    dir.call(import);
    assert_eq!(dir.bytes(), once);
    dir.call(mark("idle"));
}

#[test]
fn a_run_can_hold_quiet_sources_that_the_inventory_cannot_use() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle", "awake"]);
    census(&dir, (4, 5), &[("awake", 3)]);
    let checkpoint = quiet_run(&dir, "three", (2, 3), &["idle", "awake", "misspelled"]);
    let imported = dir.call(import_quiet(&checkpoint));
    assert_eq!(imported["action"]["quiet_source_ids"], json!([id("idle")]));
    let left_out: BTreeMap<_, _> = imported["action"]["left_out"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["source_id"].as_str().unwrap().to_owned(),
                entry["reason"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(left_out.len(), 2, "{imported}");
    assert!(left_out[&id("awake")].contains("events"), "{imported}");
    assert!(
        left_out[&id("misspelled")].contains("confirm-target"),
        "{imported}"
    );
    let status = dir.status(&[]);
    assert!(source(&status, "awake")["quiet"].is_null(), "{status}");
    assert_eq!(status["sources"].as_array().unwrap().len(), 2);
}

#[test]
fn reconcile_prune_batch_and_a_damaged_copy_treat_the_new_evidence_like_the_old() {
    let dir = Temp::new();
    otherwise_complete(&dir);
    let before = dir.saved();
    for key in ["known_quiet_sources", "native_runs"] {
        assert!(before.get(key).is_none(), "{key} is written only when used");
    }
    dir.call(reconcile());
    assert_eq!(dir.status(&[])["reconciliation"], "done");
    let checkpoint = quiet_run(&dir, "idle-run", (2, 3), &["idle"]);
    dir.call(import_quiet(&checkpoint));
    assert_eq!(dir.status(&[])["reconciliation"], "pending");

    // A batch records the mark and the review together, or neither.
    let state = dir.bytes();
    let mut invalid = mark("idle");
    invalid["reason"] = json!("");
    let refused = dir.send(&json!({"kind":"batch","actions":[mark("idle"),invalid]}));
    assert!(!refused.status.success(), "{refused:?}");
    assert_eq!(dir.bytes(), state);
    let batch = dir.call(json!({"kind":"batch","actions":[mark("idle"),reconcile()]}));
    assert_eq!(batch["action"]["commit"], "committed", "{batch}");
    assert_eq!(batch["status"]["complete_except_known_quiet"], true);

    let known = source(&dir.status(&[]), "idle")["known_quiet"].clone();
    dir.call(json!({"kind":"prune","dry_run":false,"keep_last":0,"include_failed":true}));
    let status = dir.status(&[]);
    assert_eq!(source(&status, "idle")["known_quiet"], known);
    assert_eq!(status["complete_except_known_quiet"], true, "{status}");
    assert_eq!(status["reconciliation"], "done");

    let retained = PathBuf::from(dir.saved()["native_runs"][0]["path"].as_str().unwrap());
    fs::write(retained, b"{}").unwrap();
    let damaged = cli_support::command_in(&dir.0)
        .args(["status", "--json", "--state"])
        .arg(dir.state())
        .output()
        .unwrap();
    assert_eq!(damaged.status.code(), Some(2), "{damaged:?}");
}

#[test]
fn a_mark_on_a_pruned_inventory_run_keeps_its_evidence() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["live", "idle"]);
    assert_eq!(relay_run(&dir, (1, 2), &[("live", 5)]), "complete");
    assert_eq!(relay_run(&dir, (2, 3), &[("idle", 0)]), "failed");
    assert_eq!(relay_run(&dir, (3, 4), &[("live", 5)]), "complete");
    dir.call(mark("idle"));
    let known = source(&dir.status(&[]), "idle")["known_quiet"].clone();
    assert_eq!(known["run_index"], 1, "{known}");
    dir.call(json!({"kind":"prune","dry_run":false,"keep_last":0,"include_failed":true}));
    assert!(dir.saved()["discovery_runs"][1]["pruned_at"].is_string());
    let status = dir.status(&[]);
    assert_eq!(source(&status, "idle")["known_quiet"], known);
}

#[test]
fn a_later_run_on_an_earlier_window_with_events_completes_the_source() {
    // A run that the inventory owns.
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    assert_eq!(relay_run(&dir, (4, 5), &[("idle", 0)]), "failed");
    assert_eq!(source(&dir.status(&[]), "idle")["quiet"]["end"], day(5));
    assert_eq!(relay_run(&dir, (1, 2), &[("idle", 6)]), "complete");
    let idle = source(&dir.status(&[]), "idle");
    assert!(idle["quiet"].is_null(), "{idle}");
    assert_eq!(idle["measurements"], "done", "{idle}");

    // Imported runs: the one that was answered last decides, not the one imported last.
    for zero_first in [true, false] {
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle"]);
        let zero = quiet_run(&dir, "zero", (4, 5), &["idle"]);
        let events = measured_run(&dir, "events", (1, 2), &[("idle", 6)]);
        for step in [zero_first, !zero_first] {
            dir.call(if step {
                import_quiet(&zero)
            } else {
                with_pack(&events)
            });
        }
        let idle = source(&dir.status(&[]), "idle");
        assert!(idle["quiet"].is_null(), "zero first {zero_first}: {idle}");
        assert_eq!(
            idle["measurements"], "done",
            "zero first {zero_first}: {idle}"
        );
        dir.refused(mark("idle"));
    }

    // The map keeps an even later window, so the last run adds no field. It still decides.
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    import_measured(&dir, "first", (3, 4), &[("idle", 6)]);
    dir.call(import_quiet(&quiet_run(&dir, "zero", (4, 5), &["idle"])));
    assert_eq!(source(&dir.status(&[]), "idle")["measurements"], "pending");
    import_measured(&dir, "last", (1, 2), &[("idle", 6)]);
    let idle = source(&dir.status(&[]), "idle");
    assert!(idle["quiet"].is_null(), "{idle}");
    assert_eq!(idle["measurements"], "done", "{idle}");
}

#[test]
fn events_count_when_their_window_ends_at_or_after_the_zero() {
    for (window, contradicts) in [
        ((1, 2), false),
        ((2, 3), true),
        ((1, 3), true),
        ((3, 4), true),
    ] {
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle"]);
        dir.call(import_quiet(&zero_in(&dir)));
        dir.call(mark("idle"));
        census(&dir, window, &[("idle", 4)]);
        let known = known_quiet(&dir, "idle");
        assert_eq!(known["active"], !contradicts, "{window:?}: {known}");

        // The order of arrival makes no difference.
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle"]);
        census(&dir, window, &[("idle", 4)]);
        if contradicts {
            let message = dir.refused(import_quiet(&zero_in(&dir)));
            assert!(message.contains(&day(window.1)), "{window:?}: {message}");
        } else {
            dir.call(import_quiet(&zero_in(&dir)));
            dir.call(mark("idle"));
        }
    }

    // A record of an earlier window stays earlier, whenever it was answered.
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    dir.call(import_quiet(&zero_in(&dir)));
    dir.call(mark("idle"));
    let earlier = measured_run(&dir, "earlier", (1, 2), &[("idle", 6)]);
    dir.call(json!({"kind":"import-pack","mode":"update",
        "pack_file":earlier.with_file_name("pack.json")}));
    assert_eq!(known_quiet(&dir, "idle")["active"], true);
}

#[test]
fn a_later_observation_of_one_field_counts_as_events_of_its_source() {
    let observed = json!({"observed":true,"rate":0.5});
    for (label, field, window, coverage, contradicts) in [
        ("later", "observed", (3, 4), observed.clone(), true),
        ("same end", "observed", (1, 3), observed.clone(), true),
        ("earlier", "observed", (1, 2), observed.clone(), false),
        (
            "zero count",
            "observed",
            (3, 4),
            json!({"observed":false,"rate":0.0}),
            false,
        ),
        (
            "declared",
            "declared",
            (3, 4),
            json!({"declared":true}),
            false,
        ),
        ("listed", "documented", (3, 4), json!({}), false),
    ] {
        let import = |dir: &Temp| {
            let proof = |id: &str, window: (u32, u32)| {
                json!({"id":format!("prov:mcp:{id}"),"source_type":"mcp-observation",
                    "retrieved_at":day(window.1),"observation_window":span(window)})
            };
            let user = json!({"id":format!("env:field:{}:user", id("idle")),"source_id":id("idle"),
                "path":"user","data_type":"string","is_tag":false,"evidence_kind":field,
                "coverage":coverage,"observation_window":span(window),
                "provenance_ids":["prov:mcp:field"]});
            // The source record itself is older than the zero.
            let evidence = json!({"observed":true,"observation_window":span((1, 2))});
            // The latest proof comes first, because it dates the pack.
            let proofs = vec![proof("field", window), proof("source", (1, 2))];
            import_fields(dir, "idle", "update", evidence, proofs, vec![user]);
        };
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle"]);
        dir.call(import_quiet(&zero_in(&dir)));
        dir.call(mark("idle"));
        import(&dir);
        dir.call(reconcile());
        let status = dir.status(&[]);
        let known = &source(&status, "idle")["known_quiet"];
        assert_eq!(known["active"], !contradicts, "{label}: {known}");
        assert_eq!(status["known_quiet_source_count"], u32::from(!contradicts));
        if contradicts {
            assert_eq!(known["events_since"]["end"], day(window.1), "{label}");
        }

        // The order of arrival makes no difference.
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle"]);
        import(&dir);
        if contradicts {
            let message = dir.refused(import_quiet(&zero_in(&dir)));
            assert!(message.contains(&day(window.1)), "{label}: {message}");
        } else {
            dir.call(import_quiet(&zero_in(&dir)));
            dir.call(mark("idle"));
        }
    }
}
fn zero_in(dir: &Temp) -> PathBuf {
    quiet_run(dir, "zero", (2, 3), &["idle"])
}

#[test]
fn a_positive_count_ends_the_mark_even_when_its_run_fails_and_is_pruned() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    review(&dir, "idle");
    dir.call(import_quiet(&zero_in(&dir)));
    dir.call(mark("idle"));
    let world = World {
        listless: true,
        ..World::new(&[("idle", 10)])
    };
    let progress = prepare(&dir, (4, 5), &["idle"]);
    let progress = answer(&dir, &progress, &world);
    let ended = known_quiet(&dir, "idle");
    assert_eq!(ended["active"], false, "{ended}");
    assert_eq!(ended["events_since"]["evidence"], "discovery-run");
    assert_eq!(ended["events_since"]["end"], day(5));
    assert_eq!(finish(&dir, progress, &world), "failed");
    dir.call(json!({"kind":"prune","dry_run":false,"keep_last":0,"include_failed":true}));
    dir.call(reconcile());
    assert_eq!(known_quiet(&dir, "idle"), ended);
    assert_eq!(dir.status(&[])["complete_except_known_quiet"], false);

    // Without any zero the count is recorded too. It refuses an older zero after a prune.
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    let older = zero_in(&dir);
    let progress = prepare(&dir, (4, 5), &["idle"]);
    assert_eq!(finish(&dir, progress, &world), "failed");
    let run = |index: usize| dir.saved()["discovery_runs"][index].clone();
    assert_eq!(run(0)["events_source_ids"], json!([id("idle")]));
    dir.call(json!({"kind":"prune","dry_run":false,"keep_last":0,"include_failed":true}));
    assert!(run(0)["pruned_at"].is_string());
    let message = dir.refused(import_quiet(&older));
    assert!(message.contains(&day(5)), "{message}");
    assert_eq!(relay_run(&dir, (2, 3), &[("idle", 0)]), "failed");
    let step = advice(&source(&dir.status(&[]), "idle"));
    assert!(step.contains("has events again"), "{step}");
    let message = dir.refused(mark("idle"));
    assert!(message.contains(&day(5)), "{message}");

    // A run of an earlier release has no such list. The review of the evidence stays valid, and
    // status does not offer a step that is then refused.
    dir.call(reconcile());
    let mut saved = dir.saved();
    let first = saved["discovery_runs"][0].as_object_mut().unwrap();
    assert!(first.remove("events_source_ids").is_some());
    write(&dir.state(), &saved);
    let status = dir.status(&[]);
    assert_eq!(status["reconciliation"], "done");
    assert!(advice(&source(&status, "idle")).contains("confirm-quiet-source"));
    dir.call(mark("idle"));
}

/// The run's checkpoint is written before the inventory. A crash between the two loses the second.
#[test]
fn a_count_that_the_inventory_did_not_save_still_ends_the_mark() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    dir.call(import_quiet(&zero_in(&dir)));
    dir.call(mark("idle"));
    let progress = prepare(&dir, (4, 5), &["idle"]);
    let first = progress["action"]["relay"]["probes"][0]["probe_id"].clone();
    let prepared = dir.bytes();
    let world = World {
        listless: true,
        ..World::new(&[("idle", 10)])
    };
    let progress = answer(&dir, &progress, &world);
    let ended = known_quiet(&dir, "idle");
    assert_eq!(ended["active"], false, "{ended}");
    let lost = |action: &Value| {
        fs::write(dir.state(), &prepared).unwrap();
        assert_eq!(known_quiet(&dir, "idle")["active"], true);
        dir.call(action.clone());
        let run = dir.saved()["discovery_runs"][0].clone();
        assert_eq!(run["events_source_ids"], json!([id("idle")]), "{run}");
        assert_eq!(known_quiet(&dir, "idle"), ended);
    };
    let again = json!({"kind":"discovery-step","answers":[{"probe_id":first,
        "result_file":dir.0.join("answer.json")}]});
    lost(&again);
    assert_eq!(finish(&dir, progress, &world), "failed");
    lost(&again);
    lost(&json!({"kind":"resume-discovery"}));
}

#[test]
fn an_ended_mark_stays_ended_when_its_evidence_is_replaced() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    review(&dir, "idle");
    dir.call(import_quiet(&zero_in(&dir)));
    dir.call(mark("idle"));
    import_record(&dir, "idle", (4, 5), true);
    let ended = known_quiet(&dir, "idle");
    assert_eq!(ended["active"], false, "{ended}");
    assert_eq!(ended["events_since"]["evidence"], "pack");
    import_record(&dir, "idle", (6, 7), false);
    dir.call(json!({"kind":"prune","dry_run":false,"keep_last":0,"include_failed":true}));
    dir.call(reconcile());
    assert_eq!(known_quiet(&dir, "idle"), ended);
    assert_eq!(dir.status(&[])["complete_except_known_quiet"], false);
    let message = dir.refused(mark("idle"));
    assert!(message.contains(&day(5)), "{message}");

    dir.call(import_quiet(&quiet_run(&dir, "newer", (8, 9), &["idle"])));
    assert_eq!(known_quiet(&dir, "idle"), ended);
    dir.call(mark("idle"));
    assert_eq!(known_quiet(&dir, "idle")["active"], true);
}

#[test]
fn an_unfinished_run_for_a_known_quiet_source_is_open_work() {
    let dir = Temp::new();
    otherwise_complete(&dir);
    dir.call(import_quiet(&zero_in(&dir)));
    dir.call(mark("idle"));
    let settled = |expected: bool, stage: &str| {
        let status = dir.call(reconcile())["status"].clone();
        assert_eq!(
            status["complete_except_known_quiet"], expected,
            "{stage}: {status}"
        );
        assert_eq!(status["full_map_complete"], false, "{stage}");
        assert_eq!(
            status["completion_detail"]["expected_sources_open"]["measurements"],
            u32::from(!expected),
            "{stage}"
        );
        assert_eq!(
            source(&status, "idle")["known_quiet"]["active"],
            true,
            "{stage}"
        );
    };
    settled(true, "before");
    let progress = prepare(&dir, (4, 5), &["idle"]);
    settled(false, "prepared");
    // The zero stands until this run counts the source, so it can be recorded again.
    dir.call(mark("idle"));
    settled(false, "recorded again");
    dir.call(json!({"kind":"dispatch-discovery",
        "probe_id":progress["action"]["relay"]["probes"][0]["probe_id"]}));
    settled(false, "dispatched");
    let file = dir.0.join("zero.json");
    write(&file, &json!({"result":[{"total":0}]}));
    dir.call(
        json!({"kind":"discovery-step","answers":[{"result_file":file,
        "probe_id":progress["action"]["relay"]["probes"][0]["probe_id"]}]}),
    );
    settled(true, "another zero");

    // A newer imported zero does not hide a run that is still open.
    let progress = prepare(&dir, (4, 5), &["idle"]);
    dir.call(import_quiet(&quiet_run(&dir, "newer", (5, 6), &["idle"])));
    let idle = source(&dir.status(&[]), "idle");
    assert!(idle["quiet"]["native_run_id"].is_string(), "{idle}");
    settled(false, "prepared, newer zero");
    dir.call(json!({"kind":"pause-discovery"}));
    settled(false, "paused, newer zero");
    dir.call(json!({"kind":"resume-discovery"}));
    dir.call(json!({"kind":"dispatch-discovery",
        "probe_id":progress["action"]["relay"]["probes"][0]["probe_id"]}));
    settled(false, "dispatched, newer zero");
    dir.call(
        json!({"kind":"discovery-step","answers":[{"result_file":file,
        "probe_id":progress["action"]["relay"]["probes"][0]["probe_id"]}]}),
    );
    settled(true, "every run ended");

    // This run ends because `live` lists no field. Its zero does not excuse the source.
    let progress = prepare(&dir, (6, 7), &["live", "idle"]);
    let world = World {
        listless: true,
        ..World::new(&[("live", 10), ("idle", 0)])
    };
    assert_eq!(finish(&dir, progress, &world), "failed");
    let open = |end: u32| {
        let status = dir.status(&[]);
        assert_eq!(source(&status, "idle")["quiet"]["end"], day(end));
        status["completion_detail"]["expected_sources_open"]["measurements"].clone()
    };
    assert_eq!(open(7), 2);
    // A later zero replaces it for `idle`, as a later measured run would.
    dir.call(import_quiet(&quiet_run(&dir, "last", (7, 8), &["idle"])));
    assert_eq!(open(8), 1);
}

#[test]
fn events_of_one_type_count_for_its_repository() {
    let repository = Scope {
        type_: None,
        ..scope("idle")
    };
    let whole = discovery::source_id(&repository);
    for kind in ["query-result", "discovery-run", "native-run"] {
        let dir = Temp::new();
        dir.call(
            json!({"kind":"confirm-target","environment":environment('0', VIEW),
            "scope":"selected-sources","context":"Synthetic quiet repository",
            "expected_sources":[repository, scope("idle"), scope("live")]}),
        );
        let request = json!({"schema_version":1,"environment":environment('0', VIEW),
            "start":day(2),"end":day(3),"sources":[repository],"max_queries":60,"max_seconds":300});
        let (zero, _) = execute(&dir, "zero", request, &[("idle", 0)], Fault::None);
        dir.call(import_quiet(&zero));
        let mut whole_mark = mark("idle");
        whole_mark["source_id"] = json!(whole);
        dir.call(whole_mark);
        if kind == "query-result" {
            let query = dir.0.join("query.cql");
            fs::write(
                &query,
                r##"#repo="idle_repo" #type="idle_type" | select([user])"##,
            )
            .unwrap();
            let result = dir.0.join("result.json");
            write(&result, &json!({"result":[{"user":"synthetic-user"}]}));
            dir.call(
                json!({"kind":"import-query-observations","query_file":query,
                "result_file":result,"environment":environment('0', VIEW),"source":scope("idle"),
                "start":day(4),"end":day(5),"retrieved_at":day(5),
                "caller_assertion":"exact-query-result-target-window"}),
            );
        } else if kind == "discovery-run" {
            assert_eq!(relay_run(&dir, (4, 5), &[("idle", 6)]), "complete");
        } else {
            // The map already has a later window for the type, so the run earns no credit for it.
            import_record(&dir, "idle", (6, 7), false);
            let volumes = [("idle", 10), ("live", 7)];
            let request = json!({"schema_version":1,"environment":environment('0', VIEW),
                "start":day(4),"end":day(5),"depth":"sources-only","max_queries":60,
                "sources":[scope("idle"), scope("live")],"max_seconds":300});
            let (run, _) = execute(&dir, "types", request, &volumes, Fault::None);
            let reply = dir.call(with_pack(&run));
            assert_eq!(reply["action"]["native_sources"], json!([id("live")]));
        }
        let status = dir.status(&[]);
        let known = status["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["source_id"] == whole)
            .unwrap()["known_quiet"]
            .clone();
        assert_eq!(known["active"], false, "{kind}: {known}");
        assert_eq!(known["events_since"]["evidence"], kind);
    }
}

#[test]
fn importing_a_run_again_adds_the_zeros_that_the_inventory_can_use_now() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    let zeros = quiet_run(&dir, "zeros", (2, 3), &["idle", "late"]);
    let first = dir.call(import_quiet(&zeros));
    let reason = first["action"]["left_out"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("import the run again"), "{reason}");
    confirm(&dir, "selected-sources", &["idle", "late"]);
    let added = dir.call(import_quiet(&zeros));
    assert_eq!(added["action"]["already_imported"], false, "{added}");
    let recorded = added["action"]["quiet_source_ids"].as_array().unwrap();
    assert!(recorded.contains(&json!(id("late"))), "{added}");
    let steps = added["action"]["next_actions"].as_object().unwrap();
    assert_eq!(steps.len(), 2, "{added}");
    dir.call(mark("late"));
    let once = dir.bytes();
    let again = dir.call(import_quiet(&zeros));
    assert_eq!(again["action"]["already_imported"], true, "{again}");
    assert_eq!(dir.bytes(), once);
    assert_eq!(dir.saved()["native_runs"].as_array().unwrap().len(), 1);

    // The same for a run with a pack.
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["live"]);
    let mixed = measured_run(&dir, "mixed", (2, 3), &[("live", 5), ("late", 0)]);
    dir.call(with_pack(&mixed));
    confirm(&dir, "selected-sources", &["live", "late"]);
    dir.refused(mark("late"));
    let added = dir.call(with_pack(&mixed));
    assert_eq!(
        added["action"]["native_quiet_source_ids"],
        json!([id("late")])
    );
    assert_eq!(added["action"]["native_proof_added"], true, "{added}");
    let once = dir.bytes();
    let again = dir.call(with_pack(&mixed));
    assert_eq!(again["action"]["native_proof_added"], false, "{again}");
    assert_eq!(dir.bytes(), once);
    dir.call(mark("late"));
}

#[test]
fn brief_status_keeps_open_work_when_it_has_no_room_for_every_quiet_source() {
    let dir = Temp::new();
    let names = ["idle", "q1", "q2", "q3", "q4", "q5"];
    confirm(&dir, "selected-sources", &names);
    dir.call(import_quiet(&quiet_run(&dir, "zeros", (2, 3), &names)));
    for name in names {
        dir.call(mark(name));
    }
    let progress = prepare(&dir, (4, 5), &["idle"]);
    dir.call(json!({"kind":"dispatch-discovery",
        "probe_id":progress["action"]["relay"]["probes"][0]["probe_id"]}));
    let hints: Vec<_> = (0..12)
        .map(|index| json!({"source":{"repo":format!("new_{index}")}}))
        .collect();
    dir.call(
        json!({"kind":"record-inventory-hints","environment":environment('0', VIEW),
        "hints":hints}),
    );
    let bytes = dir.status_output(&["--json", "--brief"]);
    assert!(bytes.len() <= 4096);
    let brief: Value = serde_json::from_slice(&bytes).unwrap();
    let references = brief["references"].as_array().unwrap();
    assert_eq!(references.len(), 5, "{brief}");
    assert_eq!(references[0]["kind"], "discovery", "{brief}");
    assert_eq!(brief["known_quiet_source_count"], 6);
}

#[test]
fn the_next_step_follows_the_latest_zero_and_the_events_after_it() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    dir.call(import_quiet(&zero_in(&dir)));
    census(&dir, (3, 4), &[("idle", 4)]);
    let step = advice(&source(&dir.status(&[]), "idle"));
    assert!(step.contains("has events again"), "{step}");
    assert!(!step.contains("confirm-quiet-source"), "{step}");

    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    dir.call(import_quiet(&zero_in(&dir)));
    dir.call(mark("idle"));
    census(&dir, (3, 4), &[("idle", 4)]);
    dir.call(import_quiet(&quiet_run(&dir, "newer", (4, 5), &["idle"])));
    let step = advice(&source(&dir.status(&[]), "idle"));
    assert!(step.contains("confirm-quiet-source"), "{step}");
    assert!(!step.contains("has events again"), "{step}");
    dir.call(mark("idle"));
    let step = advice(&source(&dir.status(&[]), "idle"));
    assert!(!step.contains("events"), "{step}");
}

#[test]
fn an_import_gives_the_same_next_step_as_status() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle", "other"]);
    let zero = zero_in(&dir);
    let step = |reply: Value| reply["action"]["next_actions"][id("idle")].clone();
    let in_status = |step: &Value| {
        let advice = source(&dir.status(&[]), "idle")["next_actions"].clone();
        advice.as_array().unwrap().contains(step)
    };
    let confirm_or_measure = step(dir.call(import_quiet(&zero)));
    assert!(in_status(&confirm_or_measure), "{confirm_or_measure}");
    dir.call(mark("idle"));
    assert!(step(dir.call(import_quiet(&zero))).is_null());
    census(&dir, (3, 4), &[("idle", 4)]);
    let measure = step(dir.call(import_quiet(&zero)));
    assert!(measure.as_str().unwrap().contains("has events again"));
    assert!(in_status(&measure), "{measure}");

    // What ended the record is dated, so it stays true beside a newer zero.
    let newer = quiet_run(&dir, "newer", (6, 7), &["idle"]);
    assert_eq!(step(dir.call(import_quiet(&newer))), confirm_or_measure);
    let known = known_quiet(&dir, "idle");
    let note = known["note"].as_str().unwrap();
    assert!(note.contains("a saved census over"), "{note}");
    assert!(note.contains(&span((3, 4))), "{note}");
    let text = dir.text();
    assert!(text.contains(note), "{text}");
    assert!(!text.contains("has events again"), "{text}");

    // A reply speaks of its own run only. `idle` still waits for a decision.
    let other = quiet_run(&dir, "other", (6, 7), &["other"]);
    let reply = dir.call(import_quiet(&other));
    let expected = json!({id("other"): confirm_or_measure});
    assert_eq!(reply["action"]["next_actions"], expected, "{reply}");
    let measure = |window| {
        import_record(&dir, "other", window, true);
        let steps = dir.call(import_quiet(&other))["action"]["next_actions"].clone();
        assert_eq!(steps.as_object().unwrap().len(), 1, "{steps}");
        let step = steps[id("other")].as_str().unwrap().to_owned();
        let seen = format!("has events again: a pack over {} ", span(window));
        assert!(step.contains(&seen), "{step}");
        step
    };
    let step = measure((8, 9));
    let window = format!("start {} and end {}", day(8), day(9));
    assert!(step.contains(&window), "{step}");
    // One run covers at most seven days, so a longer window is not the one to measure.
    let step = measure((8, 20));
    assert!(step.contains("at most seven days"), "{step}");
    assert!(!step.contains(&format!("start {}", day(8))), "{step}");
}

#[test]
fn the_order_of_the_imports_does_not_change_the_result() {
    let dir = Temp::new();
    let first = measured_run(&dir, "first", (3, 4), &[("idle", 6)]);
    let zero = quiet_run(&dir, "zero", (4, 5), &["idle"]);
    let last = measured_run(&dir, "last", (1, 2), &[("idle", 6), ("live", 6)]);
    let runs = [with_pack(&first), import_quiet(&zero), with_pack(&last)];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle", "live"]);
        review(&dir, "idle");
        review(&dir, "live");
        for index in order {
            dir.call(runs[index].clone());
        }
        let status = dir.call(reconcile())["status"].clone();
        let idle = source(&status, "idle");
        assert!(idle["quiet"].is_null(), "{order:?}: {idle}");
        assert_eq!(idle["measurements"], "done", "{order:?}: {idle}");
        assert_eq!(status["selected_scope_complete"], true, "{order:?}");

        // Everything is recorded, so importing the runs again changes nothing.
        let once = dir.bytes();
        for run in &runs {
            let again = dir.call(run.clone());
            assert_ne!(again["action"]["native_proof_added"], true, "{order:?}");
        }
        assert_eq!(dir.bytes(), once, "{order:?}");
    }
}

#[test]
fn a_zero_beside_other_imported_runs_counts_only_when_nothing_newer_shows_events() {
    // The first run is answered first. The second one adds `live`, so the user keeps both.
    for (measured, zero, counts) in [
        // The first window is the later one, or both end together.
        ((4, 5), (2, 3), false),
        ((1, 3), (2, 3), false),
        ((3, 4), (4, 5), true),
    ] {
        let runs = Temp::new();
        let first = measured_run(&runs, "first", measured, &[("idle", 6)]);
        let second = measured_run(&runs, "second", zero, &[("idle", 0), ("live", 9)]);
        for order in [[&first, &second], [&second, &first]] {
            let dir = Temp::new();
            confirm(&dir, "selected-sources", &["idle", "live"]);
            review(&dir, "idle");
            review(&dir, "live");
            for run in order {
                dir.call(with_pack(run));
            }
            let status = dir.call(reconcile())["status"].clone();
            let idle = source(&status, "idle");
            let case = format!(
                "{measured:?} {zero:?}, zero first {}: {idle}",
                order[0] == &second
            );
            assert_eq!(idle["quiet"]["events"] == 0, counts, "{case}");
            assert_eq!(idle["measurements"] == "pending", counts, "{case}");
            assert_eq!(advice(&idle).contains("zero events"), counts, "{case}");
            assert_eq!(status["selected_scope_complete"], !counts, "{case}");
            if counts {
                dir.call(mark("idle"));
            } else {
                dir.refused(mark("idle"));
            }
        }
    }
}

#[test]
fn an_answer_that_earns_no_credit_is_recorded_without_giving_any() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    import_record(&dir, "idle", (6, 7), false);
    let run = measured_run(&dir, "older", (4, 5), &[("idle", 6)]);
    let mut without_proof = with_pack(&run);
    without_proof
        .as_object_mut()
        .unwrap()
        .remove("native_proof_file");
    dir.call(without_proof);
    let before = source(&dir.status(&[]), "idle");
    let reply = dir.call(with_pack(&run));
    assert_eq!(reply["action"]["native_proof_added"], true, "{reply}");
    assert_eq!(reply["action"]["native_sources"], json!([]));
    assert!(reply["action"]["note"].is_string(), "{reply}");
    let saved = dir.saved()["native_runs"][0].clone();
    assert_eq!(saved["sources"], json!({}), "{saved}");
    let volume = &saved["volumes"][id("idle")];
    assert_eq!(volume["events"], 6, "{saved}");
    assert_eq!(volume["end"], day(5), "{saved}");
    assert_eq!(source(&dir.status(&[]), "idle"), before);
    let once = dir.bytes();
    let again = dir.call(with_pack(&run));
    assert_eq!(again["action"]["native_proof_added"], false, "{again}");
    assert_eq!(dir.bytes(), once);

    // A credited answer is saved once, in the form that earlier releases read.
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle"]);
    import_measured(&dir, "credited", (4, 5), &[("idle", 6)]);
    let saved = dir.saved()["native_runs"][0].clone();
    assert!(saved["sources"][id("idle")].is_object(), "{saved}");
    assert!(saved.get("volumes").is_none(), "{saved}");
}

#[test]
fn a_pack_record_counts_with_its_own_window_or_else_its_retrieval() {
    let record = |mode: &str, evidence: Value, source_type: &str| {
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle"]);
        dir.call(import_quiet(&zero_in(&dir)));
        dir.call(mark("idle"));
        let proof = |at| json!({"source_type":source_type,"retrieved_at":day(at)});
        import_pack(&dir, "idle", mode, evidence, vec![proof(6), proof(1)]);
        known_quiet(&dir, "idle")
    };
    for mode in ["append", "update"] {
        for source_type in ["console-export", "ngsiem-api", "mcp-observation"] {
            let known = record(mode, json!({"observed":true}), source_type);
            assert_eq!(known["active"], false, "{mode} {source_type}: {known}");
            let since = &known["events_since"];
            assert_eq!(since["evidence"], "pack", "{mode} {source_type}");
            assert!(since["start"].is_null(), "{mode} {source_type}: {known}");
            assert_eq!(since["end"], day(6), "{mode} {source_type}");

            // Its own window decides, not the later retrieval.
            for (window, active) in [((1, 2), true), ((4, 5), false)] {
                let evidence = json!({"observed":true,"observation_window":span(window)});
                let known = record("append", evidence, source_type);
                assert_eq!(known["active"], active, "{source_type} {window:?}: {known}");
                if !active {
                    assert_eq!(known["events_since"]["start"], day(4), "{known}");
                    assert_eq!(known["events_since"]["end"], day(5), "{known}");
                }
            }
        }
    }
}

#[test]
fn a_retrieval_date_without_a_time_counts_as_the_end_of_that_day() {
    let noon = "2026-01-03T12:00:00Z";
    for (retrieved, end, active) in [
        ("2026-01-02", noon, true),
        ("2026-01-03", noon, false),
        ("2026-01-03", "2026-01-03T23:59:59Z", false),
        // A time counts as it is, also with a space after it.
        ("2026-01-03T01:00:00Z ", noon, true),
        ("2026-01-03T13:00:00Z ", noon, false),
    ] {
        let dir = Temp::new();
        confirm(&dir, "selected-sources", &["idle"]);
        let request = json!({"schema_version":1,"environment":environment('0', VIEW),
            "start":day(2),"end":end,"sources":[scope("idle")],
            "max_queries":60,"max_seconds":300});
        let (zero, _) = execute(&dir, "zero", request, &[("idle", 0)], Fault::None);
        dir.call(import_quiet(&zero));
        dir.call(mark("idle"));
        let proof = |at: &str| json!({"source_type":"console-export","retrieved_at":at});
        let proofs = vec![proof(retrieved), proof(&day(1))];
        import_pack(&dir, "idle", "append", json!({"observed":true}), proofs);
        let known = known_quiet(&dir, "idle");
        assert_eq!(known["active"], active, "{retrieved} {end}: {known}");
        if !active {
            // The record keeps the date as the pack gives it, also through the next save.
            assert_eq!(known["events_since"]["end"], retrieved, "{known}");
            let note = known["note"].as_str().unwrap();
            assert!(note.contains("a pack retrieved 2026-01-03"), "{note}");
            dir.call(reconcile());
            assert_eq!(known_quiet(&dir, "idle"), known);
            let message = dir.refused(mark("idle"));
            assert!(message.contains(retrieved), "{message}");
        }
    }
}

#[test]
fn only_an_observation_of_the_environment_is_evidence_of_events() {
    let (never, windowed, always) = ([false, false], [false, true], [true, true]);
    for (source_type, coverage, observed, ends_without_or_with_a_window) in [
        ("manual-curation", "declared-only", None, never),
        ("manual-curation", "declared-only", Some(true), never),
        ("official-docs", "complete", Some(true), never),
        ("console-export", "declared-only", Some(true), never),
        ("console-export", "error", Some(true), never),
        // An observation that is stale by now still saw events in its window.
        ("console-export", "stale", None, windowed),
        // A partial export counts for a source that it says it observed.
        ("console-export", "partial", None, never),
        ("console-export", "partial", Some(true), always),
        ("console-export", "partial", Some(false), never),
    ] {
        let windows = [None, Some(span((4, 5)))];
        for (window, ends) in windows.iter().zip(ends_without_or_with_a_window) {
            let dir = Temp::new();
            confirm(&dir, "selected-sources", &["idle"]);
            dir.call(import_quiet(&zero_in(&dir)));
            dir.call(mark("idle"));
            let mut evidence = json!({"declared":true});
            if let Some(observed) = observed {
                evidence["observed"] = json!(observed);
            }
            if let Some(window) = window {
                evidence["observation_window"] = json!(window);
            }
            let proof = json!({"source_type":source_type,"coverage_status":coverage,
                "retrieved_at":day(6)});
            import_pack(&dir, "idle", "append", evidence, vec![proof]);
            let known = known_quiet(&dir, "idle");
            let case = format!("{source_type} {coverage} {observed:?} {window:?}: {known}");
            assert_eq!(known["active"], !ends, "{case}");
        }
    }
}

#[test]
fn an_ended_mark_stays_ended_beside_an_active_one() {
    let dir = Temp::new();
    confirm(&dir, "selected-sources", &["idle", "other"]);
    let zeros = quiet_run(&dir, "zeros", (2, 3), &["idle", "other"]);
    dir.call(import_quiet(&zeros));
    dir.call(mark("idle"));
    let step = |name| advice(&source(&dir.status(&[]), name));
    assert!(!step("idle").contains("confirm-quiet-source"));
    assert!(step("other").contains("confirm-quiet-source"));
    dir.call(mark("other"));
    import_record(&dir, "idle", (4, 5), true);
    let ended = known_quiet(&dir, "idle");
    assert_eq!(ended["active"], false, "{ended}");
    import_record(&dir, "idle", (6, 7), false);
    assert_eq!(known_quiet(&dir, "idle"), ended);
    assert_eq!(known_quiet(&dir, "other")["active"], true);
}
