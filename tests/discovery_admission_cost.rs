#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::*,
    discovery::{self, DiscoverRequest, ExpectedSearches, Probe},
    environment::{self, Pack},
    inventory::InventoryState,
    mcp,
    network::SearchBackend,
    sha256_hex, storage,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Output,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

const VIEW: &str = "synthetic_view";
const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-02T00:00:00Z";
const SHORT_START: &str = "2026-01-01T23:45:00Z";
const TAGS: [&str; 9] = [
    "#event_simpleName",
    "#event.dataset",
    "#event.module",
    "#event.outcome",
    "#ecs.version",
    "#Cps.version",
    "#Vendor",
    "#type",
    "#event.kind",
];

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-admission-{}-{}",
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
    fn state(&self) -> PathBuf {
        self.0.join("workflow").join("state.json")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn write(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}
fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}
fn environment_value() -> Value {
    json!({"cloud":"us1","tenant":"00000000000000000000000000000000","view":VIEW})
}

// ---------------------------------------------------------------------------------------------
// Inventory command line
// ---------------------------------------------------------------------------------------------

fn inventory(dir: &Temp, action: &Value, flags: &[&str]) -> Output {
    let request = dir.path("request.json");
    write(&request, &json!({"schema_version":1,"action":action}));
    cli_support::command_in(&dir.0)
        .args(["env", "inventory", "--json"])
        .args(flags)
        .arg("--state")
        .arg(dir.state())
        .arg("--request")
        .arg(request)
        .output()
        .unwrap()
}
fn call_with(dir: &Temp, action: Value, flags: &[&str]) -> Value {
    let output = inventory(dir, &action, flags);
    assert!(
        output.status.success() || output.status.code() == Some(3),
        "{action}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn call(dir: &Temp, action: Value) -> Value {
    call_with(dir, action, &[])
}
fn refused_with(dir: &Temp, action: &Value, flags: &[&str]) -> Value {
    let output = inventory(dir, action, flags);
    assert_eq!(output.status.code(), Some(2), "{action}: {output:?}");
    serde_json::from_slice(&output.stderr).unwrap()
}
fn status(dir: &Temp) {
    let output = cli_support::command_in(&dir.0)
        .args(["status", "--json", "--state"])
        .arg(dir.state())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn next_probe(dir: &Temp, answer: Option<(&Value, &Path)>, brief: bool) -> Value {
    let action = match answer {
        Some((probe_id, file)) => {
            json!({"kind":"next-probe","answer":{"probe_id":probe_id,"result_file":file}})
        }
        None => json!({"kind":"next-probe"}),
    };
    call_with(dir, action, if brief { &["--brief"] } else { &[] })["action"].clone()
}
fn confirm(dir: &Temp, depth: &str, sources: &[Value]) {
    call(
        dir,
        if depth == "full" {
            json!({"kind":"set-discovery-mode","mode":"full"})
        } else {
            json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":depth})
        },
    );
    call(
        dir,
        json!({"kind":"confirm-target","environment":environment_value(),"scope":"selected-sources",
            "context":"Synthetic admission target","expected_sources":sources}),
    );
}
fn source_ids(dir: &Temp) -> Vec<String> {
    read(&dir.state())["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|source| source["id"].as_str().unwrap().to_string())
        .collect()
}
fn prepare_action(ids: &[&str], start: &str, end: &str, max_queries: u32) -> Value {
    json!({"kind":"prepare-discovery","start":start,"end":end,"source_ids":ids,
        "max_queries":max_queries,"max_seconds":600})
}
fn checkpoint(dir: &Temp, index: usize) -> PathBuf {
    PathBuf::from(
        read(&dir.state())["discovery_runs"][index]["state_path"]
            .as_str()
            .unwrap(),
    )
}
/// Every entry under the inventory folder, so a leaked run folder or staged file shows.
fn entries(dir: &Temp) -> BTreeSet<PathBuf> {
    fn walk(path: &Path, into: &mut BTreeSet<PathBuf>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, into);
            }
            into.insert(path);
        }
    }
    let mut found = BTreeSet::new();
    walk(&dir.0.join("workflow"), &mut found);
    found
}
/// The session binding as a reader recomputes it.
fn binding(checkpoint: &Value) -> String {
    let session = &checkpoint["session"];
    let mut bytes = serde_json::to_vec(&(
        &checkpoint["request_sha256"],
        &checkpoint["created_at"],
        &checkpoint["pack"],
        &checkpoint["receipt"],
        &session["transport"],
        &session["predecessor_sha256"],
    ))
    .unwrap();
    if session["sparse_fieldset_fallback"] == true {
        bytes.extend_from_slice(b"\0sparse-fieldset-fallback-v1");
    }
    if let Some(owner) = session.get("inventory_owner") {
        bytes.extend_from_slice(b"\0inventory-owner-v1\0");
        bytes.extend_from_slice(&serde_json::to_vec(owner).unwrap());
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v8" {
        bytes.extend_from_slice(b"\0bounded-discovery-v8");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v6" {
        bytes.extend_from_slice(b"\0bounded-discovery-v6");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v5" {
        bytes.extend_from_slice(b"\0bounded-discovery-v5");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v4" {
        bytes.extend_from_slice(b"\0bounded-discovery-v4");
    }
    if checkpoint["discovery_algorithm"] == "bounded-discovery-v3" {
        bytes.extend_from_slice(b"\0bounded-discovery-v3");
    }
    sha256_hex(&bytes)
}
fn save_checkpoint(path: &Path, checkpoint: &mut Value) {
    checkpoint["session"]["binding_sha256"] = json!(binding(checkpoint));
    write(path, checkpoint);
    mcp::inspect_state(path).unwrap();
}
/// Leave a paused run for `ids` with no inventory owner, as a checkpoint written before the
/// inventory associated it.
fn unowned_paused_run(dir: &Temp, ids: &[&str], max_queries: u32) -> (Value, PathBuf) {
    let action = prepare_action(ids, START, END, max_queries);
    call(dir, action.clone());
    let index = read(&dir.state())["discovery_runs"]
        .as_array()
        .unwrap()
        .len()
        - 1;
    let reserved = next_probe(dir, None, false);
    let file = dir.path("unusable.json");
    write(&file, &json!({"result":[{"field":"shape-mismatch"}]}));
    let paused = next_probe(dir, Some((&reserved["probe"]["probe_id"], &file)), false);
    assert_eq!(paused["state"], "paused", "{paused}");
    let path = checkpoint(dir, index);
    let mut saved = read(&path);
    saved["session"]
        .as_object_mut()
        .unwrap()
        .remove("inventory_owner");
    save_checkpoint(&path, &mut saved);
    (action, path)
}

/// The files and folders a refused preparation must leave as they were.
struct Untouched {
    state: Vec<u8>,
    sibling: Vec<u8>,
    entries: BTreeSet<PathBuf>,
}
impl Untouched {
    fn new(dir: &Temp, sibling: &Path) -> Self {
        Self {
            state: fs::read(dir.state()).unwrap(),
            sibling: fs::read(sibling).unwrap(),
            entries: entries(dir),
        }
    }
    fn check(&self, dir: &Temp, sibling: &Path, label: &str) {
        assert!(
            fs::read(dir.state()).unwrap() == self.state,
            "{label}: state"
        );
        assert!(
            fs::read(sibling).unwrap() == self.sibling,
            "{label}: sibling"
        );
        assert_eq!(entries(dir), self.entries, "{label}: entries");
    }
}
/// A refused preparation names its reason in full output, keeps fixed brief text and writes
/// nothing, beside an unowned paused sibling.
fn assert_refused(dir: &Temp, sibling: &Path, action: &Value, full: &str, brief: &str) -> Value {
    let before = Untouched::new(dir, sibling);
    let refusal = refused_with(dir, action, &[]);
    assert!(
        refusal["message"].as_str().unwrap().contains(full),
        "{action}: {refusal}"
    );
    before.check(dir, sibling, full);
    let short = refused_with(dir, action, &["--brief"]);
    assert_eq!(short["code"], refusal["code"], "{short}");
    assert_eq!(short["message"], brief, "{action}: {short}");
    before.check(dir, sibling, brief);
    refusal
}
fn answer_file(dir: &Temp, rows: Value) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let file = dir.path(&format!(
        "answer-{}.json",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    write(&file, &json!({"result":rows}));
    file
}

const FULL_OUTPUT: &str = "Read the full command output.";

#[test]
fn admission_is_read_only() {
    let dir = Temp::new();
    let sources: Vec<Value> = (0..101)
        .map(|index| json!({"type":format!("synthetic-{index:03}")}))
        .collect();
    confirm(&dir, "sources-only", &sources);
    let ids = source_ids(&dir);
    let (paused, sibling) = unowned_paused_run(&dir, &[&ids[0]], 2);
    status(&dir);

    // A window that ends after the current time.
    let future = prepare_action(
        &[&ids[1]],
        "2098-01-01T00:00:00Z",
        "2098-01-02T00:00:00Z",
        1,
    );
    let refusal = assert_refused(
        &dir,
        &sibling,
        &future,
        "The discovery window ends at 2098-01-02T00:00:00Z, after the current time ",
        &format!("The discovery window ends after the current time. {FULL_OUTPUT}"),
    );
    assert_eq!(refusal["code"], "DISCOVERY_EVIDENCE");
    // A query limit below one volume search for each selected source.
    assert_refused(
        &dir,
        &sibling,
        &prepare_action(&[&ids[1], &ids[2]], START, END, 1),
        "The query limit 1 is below the 2 searches needed when every selected source has events. Set max_queries to at least 2.",
        &format!(
            "The query limit is below the searches needed when every selected source has events. {FULL_OUTPUT}"
        ),
    );
    // More than 100 sources.
    assert_refused(
        &dir,
        &sibling,
        &json!({"kind":"prepare-discovery","start":START,"end":END,"max_queries":1000,"max_seconds":600}),
        "More than 100 sources require an explicitly narrowed discovery run.",
        &format!("More than 100 sources are selected. {FULL_OUTPUT}"),
    );
    // The same request as the paused run.
    let before = Untouched::new(&dir, &sibling);
    let refusal = refused_with(&dir, &paused, &[]);
    assert!(
        refusal["message"]
            .as_str()
            .unwrap()
            .contains("An identical discovery request is safely paused."),
        "{refusal}"
    );
    before.check(&dir, &sibling, "identical");
    refused_with(&dir, &paused, &["--brief"]);
    before.check(&dir, &sibling, "identical brief");
    // Planning alone refuses 101 sources as well.
    let saved: InventoryState = serde_json::from_slice(&fs::read(dir.state()).unwrap()).unwrap();
    let all = saved
        .discovery_request(
            START.into(),
            END.into(),
            &[],
            vec![],
            vec![],
            vec![],
            1000,
            600,
        )
        .unwrap();
    assert_eq!(all.sources.len(), 101);
    assert_eq!(
        discovery::initial_plan(&all).unwrap_err().message,
        "More than 100 sources require an explicitly narrowed discovery run."
    );

    // Granting the stated minimum prepares and activates.
    let granted = call(&dir, prepare_action(&[&ids[1], &ids[2]], START, END, 2));
    assert_eq!(granted["action"]["relay"]["status"], "needs-probes");
    let mut step = next_probe(&dir, None, false);
    for _ in 0..2 {
        let file = answer_file(&dir, json!([{"events":10}]));
        step = next_probe(&dir, Some((&step["probe"]["probe_id"], &file)), false);
    }
    assert_eq!(step["state"], "complete", "{step}");
    assert!(read(&dir.state())["active_pack"].is_object());

    // One reading of an injected clock decides the window end and the predecessor date.
    let request = |end: &str| -> DiscoverRequest {
        serde_json::from_value(json!({"schema_version":1,"environment":environment_value(),
            "start":"2026-01-01T00:00:00Z","end":end,"sources":[{"type":"synthetic"}],
            "depth":"sources-only","max_queries":1,"max_seconds":60}))
        .unwrap()
    };
    let now = "2026-01-02T00:00:00Z";
    discovery::admit(&request(now), None, now).unwrap();
    let later = discovery::admit(&request("2026-01-02T00:00:01Z"), None, now).unwrap_err();
    assert!(later.message.contains("2026-01-02T00:00:01Z"), "{later:?}");
    discovery::admit(
        &request("2026-01-02T00:00:01Z"),
        None,
        "2026-01-02T00:00:01Z",
    )
    .unwrap();
    discovery::admit(&request(now), Some(now), now).unwrap();
    let newer = discovery::admit(&request(now), Some("2026-01-02T00:00:01Z"), now).unwrap_err();
    assert!(newer.message.contains("2026-01-02T00:00:01Z"), "{newer:?}");
    discovery::admit(
        &request(now),
        Some("2026-01-02T00:00:01Z"),
        "2026-01-02T00:00:01Z",
    )
    .unwrap();
    let mut wider = request(now);
    wider.sources.push(Scope {
        type_: Some("second".into()),
        ..Scope::default()
    });
    assert!(discovery::admit(&wider, None, now).is_err());
    wider.max_queries = 2;
    discovery::admit(&wider, None, now).unwrap();
    // A caller can allow more than 1,000 searches, but never more than 10,000.
    let fields = plain("p", 4000);
    let names: Vec<String> = (0..5).map(|index| format!("explicit-{index}")).collect();
    let selections: Vec<Value> = names
        .iter()
        .map(|name| json!({"source":{"repo":name},"fields":fields}))
        .collect();
    let mut explicit: DiscoverRequest = serde_json::from_value(json!({"schema_version":1,
        "environment":environment_value(),"start":START,"end":now,
        "sources":names.iter().map(|name| json!({"repo":name})).collect::<Vec<_>>(),
        "population_fields":selections,"max_queries":1000,"max_seconds":60}))
    .unwrap();
    assert_eq!(estimate(&explicit).1, 5 * 204);
    let small = discovery::admit(&explicit, None, now).unwrap_err();
    assert!(small.message.contains("Set max_queries to at least 1020."));
    explicit.max_queries = 10_000;
    discovery::validate_request(&explicit).unwrap();
    discovery::admit(&explicit, None, now).unwrap();
    explicit.max_queries = 10_001;
    assert_eq!(
        discovery::validate_request(&explicit).unwrap_err().message,
        discovery::BUDGET_RANGE
    );
    explicit.max_queries = 1000;
    explicit.sources.pop();
    explicit.population_fields.pop();
    assert_eq!(estimate(&explicit).1, 4 * 204);
    discovery::admit(&explicit, None, now).unwrap();
    let names = plain("repo", 100);
    let wide = self::request(
        &names.iter().map(String::as_str).collect::<Vec<_>>(),
        json!({"max_queries":10000, "value_fields":plain("value", 100)}),
    );
    let ceiling = discovery::admit(&wide, None, now).unwrap_err();
    assert!(
        ceiling.message.contains("exceed the 10000-query ceiling"),
        "{ceiling:?}"
    );
    // A predecessor created at the same instant admits the run, but activation still needs a
    // candidate created after it.
    let pack = read_active_pack(&dir);
    let same = Pack::new(
        pack.environment.clone(),
        pack.created_at.clone(),
        pack.data.clone(),
    )
    .unwrap();
    assert!(environment::merge(&pack, &same).is_err());
}

fn read_active_pack(dir: &Temp) -> Pack {
    storage::read_pack(Path::new(
        read(&dir.state())["active_pack"]["path"].as_str().unwrap(),
    ))
    .unwrap()
}

#[test]
fn admission_refuses_a_pack_created_after_now() {
    // A pack with a creation time after now, imported as the active pack.
    let source = Temp::new();
    confirm(&source, "sources-only", &[json!({"type":"synthetic-000"})]);
    let id = source_ids(&source)[0].clone();
    call(&source, prepare_action(&[&id], START, END, 1));
    let step = next_probe(&source, None, false);
    let file = answer_file(&source, json!([{"events":10}]));
    assert_eq!(
        next_probe(&source, Some((&step["probe"]["probe_id"], &file)), false)["state"],
        "complete"
    );
    let pack = read_active_pack(&source);
    let future = Pack::new(
        pack.environment.clone(),
        "2098-01-01T00:00:00Z".into(),
        pack.data.clone(),
    )
    .unwrap();
    let dir = Temp::new();
    let pack_file = dir.path("future-pack.json");
    fs::write(&pack_file, serde_json::to_vec_pretty(&future).unwrap()).unwrap();
    confirm(
        &dir,
        "sources-only",
        &[
            json!({"type":"synthetic-000"}),
            json!({"type":"synthetic-001"}),
        ],
    );
    let ids = source_ids(&dir);
    let (_, sibling) = unowned_paused_run(&dir, &[&ids[0]], 1);
    // Seed a future-dated snapshot that an earlier build could import.
    let reference = json!({
        "path": pack_file,
        "content_digest": future.content_digest,
        "imported_at": END,
        "discovery_run": null,
    });
    let mut saved = read(&dir.state());
    saved["active_pack"] = reference.clone();
    saved["packs"] = json!([reference]);
    write(&dir.state(), &saved);
    status(&dir);
    assert_refused(
        &dir,
        &sibling,
        &prepare_action(&[&ids[1]], START, END, 1),
        "The active pack was created at 2098-01-01T00:00:00Z, after the current time ",
        &format!("The active pack was created after the current time. {FULL_OUTPUT}"),
    );
}

/// A checkpoint rewritten as the earlier plan wrote it, with another request.
fn as_earlier_plan_request(dir: &Temp, index: usize, change: impl Fn(&mut Value)) -> PathBuf {
    as_plan_request(dir, index, "bounded-discovery-v2", change)
}
fn as_plan_request(dir: &Temp, index: usize, plan: &str, change: impl Fn(&mut Value)) -> PathBuf {
    let path = checkpoint(dir, index);
    let mut saved = read(&path);
    let mut request = saved["request"].clone();
    change(&mut request);
    let typed: DiscoverRequest = serde_json::from_value(request).unwrap();
    saved["request_sha256"] = json!(sha256_hex(&serde_json::to_vec(&typed).unwrap()));
    saved["request"] = serde_json::to_value(&typed).unwrap();
    saved["discovery_algorithm"] = json!(plan);
    // 0.1.17 to 0.1.20 wrote v6. Only 0.1.16 wrote v5, 0.1.15 wrote v4, and 0.1.14 wrote the
    // sampleless plan; the earlier plan here is this build's own history.
    saved["producer_version"] = json!(match plan {
        "bounded-discovery-v6" => "0.1.20",
        "bounded-discovery-v5" => "0.1.16",
        "bounded-discovery-v4" => "0.1.15",
        "bounded-discovery-v3" => "0.1.14",
        _ => env!("CARGO_PKG_VERSION"),
    });
    save_checkpoint(&path, &mut saved);
    let mut state = read(&dir.state());
    let run = &mut state["discovery_runs"][index];
    run["start"] = json!(typed.start);
    run["end"] = json!(typed.end);
    run["max_queries"] = json!(typed.max_queries);
    write(&dir.state(), &state);
    path
}

#[test]
fn earlier_plan_checkpoints_outside_admission_stay_inspectable() {
    // A prepared earlier-plan run whose window ends after now, and a settled one whose limit is
    // below its sources' minimum: status reads both, lifecycle actions keep their refusal.
    for case in ["future", "under-budget"] {
        let dir = Temp::new();
        if case == "future" {
            confirm(
                &dir,
                "sources-only",
                &[
                    json!({"type":"synthetic-000"}),
                    json!({"type":"synthetic-001"}),
                ],
            );
            call(&dir, prepare_action(&[], START, END, 2));
        } else {
            // A field run settled after one quiet volume search, its limit then below the four
            // searches one live source needs.
            confirm(
                &dir,
                "sources-and-fields",
                &[json!({"type":"synthetic-000"})],
            );
            call(&dir, prepare_action(&[], START, END, 4));
            let step = next_probe(&dir, None, false);
            let file = answer_file(&dir, json!([{"total":0}]));
            let step = next_probe(&dir, Some((&step["probe"]["probe_id"], &file)), false);
            assert_eq!(step["state"], "failed", "{step}");
        }
        let path = as_earlier_plan_request(&dir, 0, |request| {
            if case == "future" {
                request["start"] = json!("2098-01-01T00:00:00Z");
                request["end"] = json!("2098-01-02T00:00:00Z");
            } else {
                request["max_queries"] = json!(2);
            }
        });
        let inspected = mcp::inspect_state(&path).unwrap();
        let cost = mcp::cost(&inspected, 0).searches;
        assert_eq!(
            (cost.minimum_all_live, cost.below_expected_high),
            (None, None)
        );
        status(&dir);
        // The same history as the plans of 0.1.20, 0.1.16, 0.1.15 or 0.1.14 keeps each plan's own
        // unclipped figures; 0.1.16 combined volume and dataset, 0.1.14 took no value sample.
        for (plan, low, most) in [
            ("bounded-discovery-v6", 3, 20),
            ("bounded-discovery-v5", 3, 20),
            ("bounded-discovery-v4", 4, 21),
            ("bounded-discovery-v3", 4, 20),
        ] {
            let retained = as_plan_request(&dir, 0, plan, |_| {});
            let inspected = mcp::inspect_state(&retained).unwrap();
            let cost = mcp::cost(&inspected, 0).searches;
            let expected = if case == "future" {
                (Some(2), Some(2), Some(2), Some(false))
            } else {
                // A literal type selector answers its #type facet from the volume.
                (Some(low), Some(low), Some(most), Some(true))
            };
            assert_eq!(
                (
                    cost.expected_low,
                    cost.minimum_all_live,
                    cost.expected_high,
                    cost.below_expected_high
                ),
                expected,
                "{case} {plan}"
            );
            status(&dir);
        }
        as_earlier_plan_request(&dir, 0, |_| {});
        let bytes = (fs::read(&path).unwrap(), fs::read(dir.state()).unwrap());
        for action in [
            json!({"kind":"next-probe","run_index":0}),
            json!({"kind":"resume-discovery","run_index":0}),
            json!({"kind":"pause-discovery","run_index":0}),
        ] {
            let refusal = refused_with(&dir, &action, &[]);
            assert_eq!(refusal["code"], "MCP_STATE_PRODUCER", "{case} {action}");
        }
        assert!(
            (fs::read(&path).unwrap(), fs::read(dir.state()).unwrap()) == bytes,
            "{case}"
        );
    }

    // A repository source: the sampleless plan keeps Quick's (4, 4, 21), 0.1.15 with its value
    // sample keeps (4, 4, 22), 0.1.16 and 0.1.20 list datasets with the volume, (3, 3, 21), and
    // the current plan can take a second value sample and three value lists.
    let dir = Temp::new();
    confirm(
        &dir,
        "sources-and-fields",
        &[json!({"repo":"synthetic-repo"})],
    );
    call(&dir, prepare_action(&[], START, END, 40));
    let path = checkpoint(&dir, 0);
    let figures = |path: &Path| {
        let cost = mcp::cost(&mcp::inspect_state(path).unwrap(), 0).searches;
        (cost.expected_low, cost.minimum_all_live, cost.expected_high)
    };
    assert_eq!(figures(&path), (Some(3), Some(3), Some(25)));
    as_plan_request(&dir, 0, "bounded-discovery-v6", |_| {});
    assert_eq!(figures(&path), (Some(3), Some(3), Some(21)));
    as_plan_request(&dir, 0, "bounded-discovery-v5", |_| {});
    assert_eq!(figures(&path), (Some(3), Some(3), Some(21)));
    as_plan_request(&dir, 0, "bounded-discovery-v4", |_| {});
    assert_eq!(figures(&path), (Some(4), Some(4), Some(22)));
    as_plan_request(&dir, 0, "bounded-discovery-v3", |_| {});
    assert_eq!(figures(&path), (Some(4), Some(4), Some(21)));
    let refusal = refused_with(&dir, &json!({"kind":"next-probe","run_index":0}), &[]);
    assert_eq!(refusal["code"], "MCP_STATE_PRODUCER");
}

// ---------------------------------------------------------------------------------------------
// Synthetic answers for planning loops and native execution
// ---------------------------------------------------------------------------------------------

/// One source's answers. The full window is the request window; the sample window is its
/// final 15 minutes. Counts are per window; a window of 15 minutes or less is the full window.
#[derive(Clone)]
struct Source {
    volume: u64,
    sample: Vec<String>,
    full: Vec<String>,
    a: BTreeMap<String, u64>,
    w: BTreeMap<String, u64>,
    datasets: Vec<Value>,
    facets: BTreeMap<String, Vec<Value>>,
    values: BTreeMap<String, Vec<Value>>,
    rare: Vec<String>,
}
impl Source {
    fn live(sample: &[&str]) -> Self {
        Self {
            // Too many events for one listing of the whole window.
            volume: 100_000,
            sample: strings(sample),
            full: vec![],
            a: BTreeMap::new(),
            w: BTreeMap::new(),
            datasets: vec![],
            facets: BTreeMap::new(),
            values: BTreeMap::new(),
            rare: vec![],
        }
    }
    fn quiet() -> Self {
        Self {
            volume: 0,
            ..Self::live(&[])
        }
    }
    fn a(mut self, counts: &[(&str, u64)]) -> Self {
        for (field, count) in counts {
            self.a.insert(field.to_string(), *count);
        }
        self
    }
    fn w(mut self, counts: &[(&str, u64)]) -> Self {
        for (field, count) in counts {
            self.w.insert(field.to_string(), *count);
        }
        self
    }
    fn full(mut self, fields: Vec<String>) -> Self {
        self.full = fields;
        self
    }
    fn facet(mut self, field: &str, values: &[(&str, u64)]) -> Self {
        let count_field = if field == "events" {
            "_count"
        } else {
            "events"
        };
        self.facets.insert(
            field.into(),
            values
                .iter()
                .map(|(value, count)| json!({field:value, count_field:count}))
                .collect(),
        );
        self
    }
    /// The answer to a value search of `field`.
    fn values(mut self, field: &str, values: &[(&str, u64)]) -> Self {
        let count_field = if field == "events" {
            "_count"
        } else {
            "events"
        };
        self.values.insert(
            field.into(),
            values
                .iter()
                .map(|(value, count)| json!({field:value, count_field:count}))
                .collect(),
        );
        self
    }
    fn datasets(mut self, values: &[(&str, u64)]) -> Self {
        self.datasets = values
            .iter()
            .map(|(value, events)| json!({"#event.dataset":value,"events":events}))
            .collect();
        self
    }
    fn rows(&self, r: &DiscoverRequest, p: &Probe) -> Vec<Value> {
        let full = p.start == r.start;
        let (total, counts) = if full {
            (self.volume, &self.w)
        } else {
            (self.volume / 1000, &self.a)
        };
        let listing = |fields: &[String]| {
            fields
                .iter()
                .map(|field| json!({"field":field}))
                .collect::<Vec<_>>()
        };
        match p.kind.as_str() {
            "volume" => vec![json!({"events":self.volume})],
            "volume-dataset" if self.datasets.is_empty() => vec![json!({"total":self.volume})],
            "volume-dataset" => self
                .datasets
                .iter()
                .cloned()
                .map(|mut row| {
                    row["total"] = json!(self.volume);
                    row
                })
                .collect(),
            "fieldset" if full && r.start != SHORT_START => listing(&self.full),
            "fieldset" => listing(&self.sample),
            "tag-batch" | "population" => {
                let mut row = json!({"total":total});
                for (index, field) in p.fields.iter().enumerate() {
                    row[format!("c{index}")] = json!(counts.get(field).copied().unwrap_or(0));
                }
                vec![row]
            }
            "record-kind-facet" => {
                let field = p.field.as_deref().unwrap();
                self.facets.get(field).cloned().unwrap_or_else(|| {
                    if field == "#event.dataset" {
                        let mut rows = self.datasets.clone();
                        rows.sort_by_key(|row| std::cmp::Reverse(row["events"].as_u64()));
                        rows.truncate(50);
                        rows
                    } else {
                        vec![]
                    }
                })
            }
            "kind-fieldset" => listing(&self.rare),
            "value-facet" => self
                .values
                .get(p.field.as_deref().unwrap())
                .cloned()
                .unwrap_or_default(),
            "value-sample" => vec![],
            other => panic!("unexpected probe {other}"),
        }
    }
}

/// Answers by source name (repository or type).
#[derive(Clone, Default)]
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
    fn rows(&self, r: &DiscoverRequest, p: &Probe) -> Vec<Value> {
        let name = p.source.repo.as_ref().or(p.source.type_.as_ref()).unwrap();
        self.0[name].rows(r, p)
    }
}

fn request(sources: &[&str], extra: Value) -> DiscoverRequest {
    let mut value = json!({
        "schema_version":1,
        "environment":environment_value(),
        "start":START,"end":END,
        "sources":sources.iter().map(|name| json!({"repo":name})).collect::<Vec<_>>(),
        "max_queries":1000,"max_seconds":3600
    });
    for (key, field) in extra.as_object().unwrap() {
        value[key] = field.clone();
    }
    serde_json::from_value(value).unwrap()
}
fn quick(sources: &[&str], extra: Value) -> DiscoverRequest {
    let mut extra = extra;
    extra["max_population_fields_per_source"] = json!(20);
    request(sources, extra)
}
fn within_the_sample(mut r: DiscoverRequest) -> DiscoverRequest {
    r.start = SHORT_START.into();
    r
}

/// The planning loop: answer every reachable search until none remains. Returns the searches in
/// order, or the refusal that ends the run.
fn plan(r: &DiscoverRequest, world: &World) -> Result<Vec<Probe>, Diagnostic> {
    let mut answers = BTreeMap::new();
    let mut probes = Vec::new();
    loop {
        let pending = discovery::frontier(r, &answers)?;
        if pending.is_empty() {
            return Ok(probes);
        }
        assert!(probes.len() <= 5000, "runaway plan");
        for probe in pending {
            answers.insert(discovery::probe_id(VIEW, &probe), world.rows(r, &probe));
            probes.push(probe);
        }
    }
}

struct Backend<'a> {
    request: &'a DiscoverRequest,
    world: &'a World,
    probes: BTreeMap<String, Probe>,
    emitted: Vec<String>,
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
        self.emitted.push(id.clone());
        Ok(id)
    }
    fn poll(&mut self, _: &str, job: &str, _: Instant) -> Result<Value, Diagnostic> {
        let rows = self.world.rows(self.request, &self.probes[job]);
        Ok(json!({"done":true,"cancelled":false,"metaData":{},"events":rows}))
    }
    fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
        Ok(())
    }
    fn observed_at(&self, _: &str) -> Option<String> {
        Some("2026-02-01T00:00:00Z".into())
    }
}

/// Native execution of the planned searches: the searches it ran and the pack or refusal.
fn native(
    r: &DiscoverRequest,
    world: &World,
    planned: &[Probe],
) -> (
    Vec<String>,
    Result<Pack, Diagnostic>,
    discovery::DiscoverReport,
) {
    let mut backend = Backend {
        request: r,
        world,
        probes: planned
            .iter()
            .map(|probe| (discovery::probe_id(VIEW, probe), probe.clone()))
            .collect(),
        emitted: vec![],
    };
    let (pack, report) = discovery::execute(r, &mut backend);
    let result = pack.ok_or_else(|| report.diagnostics[0].clone());
    (backend.emitted, result, report)
}

/// A run that completes: planning and native execution agree search for search.
fn witness(r: &DiscoverRequest, world: &World) -> (Vec<Probe>, Pack, discovery::DiscoverReport) {
    let planned = plan(r, world).unwrap();
    let (emitted, pack, report) = native(r, world, &planned);
    let ids: Vec<_> = planned
        .iter()
        .map(|probe| discovery::probe_id(VIEW, probe))
        .collect();
    if r.sources.len() == 1 {
        assert_eq!(emitted, ids, "native order differs from planning");
    } else {
        // Native execution measures one source after another; planning answers by stage.
        let (mut emitted, mut ids) = (emitted, ids);
        emitted.sort();
        ids.sort();
        assert_eq!(
            emitted, ids,
            "native searches differ from planning: {:?}",
            report.diagnostics
        );
    }
    (planned, pack.unwrap(), report)
}
fn searches(r: &DiscoverRequest, world: &World) -> usize {
    witness(r, world).0.len()
}
fn estimate(r: &DiscoverRequest) -> (u32, u32, u32) {
    let e: ExpectedSearches = discovery::expected_searches(r).unwrap();
    (e.low, e.minimum_all_live, e.high)
}
fn kinds(probes: &[Probe]) -> Vec<&str> {
    probes.iter().map(|probe| probe.kind.as_str()).collect()
}
fn count(probes: &[Probe], kind: &str) -> usize {
    probes.iter().filter(|probe| probe.kind == kind).count()
}
fn plain(prefix: &str, n: usize) -> Vec<String> {
    (1..=n).map(|index| format!("{prefix}{index:04}")).collect()
}
/// A listing of exactly 10,000 rows counts as cut off.
const CUT_OFF: usize = 10_000;
/// The plain fields whose values a run lists for the checks where a listing names them.
const VALUE_LISTS: [&str; 3] = ["event.action", "event.code", "event.type[0]"];

// ---------------------------------------------------------------------------------------------
// Exact facet reuse
// ---------------------------------------------------------------------------------------------

fn field<'a>(pack: &'a Pack, name: &str) -> &'a Value {
    let (path, tag) = name
        .strip_prefix('#')
        .map_or((name, false), |path| (path, true));
    pack.data
        .fields
        .iter()
        .find(|field| field["path"] == path && field["is_tag"] == tag)
        .unwrap_or_else(|| panic!("no field {name}"))
}
fn proof<'a>(report: &'a discovery::DiscoverReport, record: &Value) -> &'a discovery::Capture {
    let id = record["provenance_ids"][0].as_str().unwrap();
    let index: usize = id.rsplit(':').next().unwrap().parse().unwrap();
    &report.captures[index]
}
fn record_kinds(pack: &Pack) -> &Value {
    &pack.data.sources[0]["relationship"]["record_kinds"]
}
fn record_kind<'a>(pack: &'a Pack, field: &str) -> &'a Value {
    record_kinds(pack)
        .as_array()
        .unwrap()
        .iter()
        .find(|kind| kind["field"] == field)
        .unwrap_or_else(|| panic!("no record kind {field}"))
}

#[test]
fn exact_facets() {
    // Full with the dataset requested as a kind: a complete dataset listing below 50 rows is
    // the facet, ordered by count then value, while the source keeps the listing order. Each of
    // its three rare values takes a field listing.
    let r = request(&["synthetic"], json!({"kind_fields":["#event.dataset"]}));
    let world = |datasets: &[(&str, u64)]| {
        World::of(&[(
            "synthetic",
            Source::live(&["#event.dataset", "user"])
                .a(&[("#event.dataset", 100), ("user", 100)])
                .datasets(datasets),
        )])
    };
    let unsorted = [("c", 5), ("a", 9), ("b", 9), ("d", 0)];
    let (probes, pack, report) = witness(&r, &world(&unsorted));
    assert_eq!(
        count(&probes, "record-kind-facet"),
        0,
        "{:?}",
        kinds(&probes)
    );
    assert_eq!(count(&probes, "kind-fieldset"), 3);
    assert_eq!(probes.len(), 8);
    assert_eq!(
        record_kind(&pack, "#event.dataset"),
        &json!({"field":"#event.dataset","values":["a","b","c","d"],"truncated":false})
    );
    assert_eq!(
        pack.data.sources[0]["relationship"]["datasets"],
        json!(["c", "a", "b", "d"])
    );
    // The dataset field keeps its recent tag count; its wider presence is the base listing.
    assert_eq!(
        proof(&report, field(&pack, "#event.dataset")).probe.kind,
        "tag-batch"
    );
    // The dataset listing is complete at any size, so no size takes a facet search.
    for rows in [0, 49, 50, 51] {
        let values: Vec<(String, u64)> = (0..rows)
            .map(|index| (format!("dataset-{index:02}"), 1 + (index as u64 % 7)))
            .collect();
        let named: Vec<(&str, u64)> = values.iter().map(|(v, n)| (v.as_str(), *n)).collect();
        let (probes, pack, _) = witness(&r, &world(&named));
        assert_eq!(count(&probes, "record-kind-facet"), 0, "{rows} rows");
        if rows == 0 {
            assert!(
                record_kinds(&pack)
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|k| k["values"] == json!([]))
            );
            continue;
        }
        let kind = record_kind(&pack, "#event.dataset");
        assert_eq!(kind["truncated"], false, "{rows} rows");
        let listed: Vec<u64> = kind["values"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| {
                named
                    .iter()
                    .find(|(name, _)| value == name)
                    .map(|(_, events)| *events)
                    .unwrap()
            })
            .collect();
        assert!(listed.windows(2).all(|pair| pair[0] >= pair[1]), "{rows}");
        assert_eq!(listed.len(), rows);
    }
    // Without the dataset among the kinds, Full measures no dataset facet at all.
    let plain_full = request(&["synthetic"], json!({}));
    let (probes, pack, _) = witness(&plain_full, &world(&unsorted));
    assert_eq!(count(&probes, "record-kind-facet"), 0);
    // Only the two absent tags of the full-window listing have empty facets.
    // Zeros in the 15-minute tag batch say nothing about earlier events.
    assert_eq!(record_kinds(&pack).as_array().unwrap().len(), 2);
    for field in ["#Vendor", "#event.module"] {
        assert_eq!(
            record_kind(&pack, field),
            &json!({"field":field,"values":[], "truncated":false})
        );
    }

    // A literal type selector is its own #type facet, counted by the volume over the full
    // window; a selector lowered to an anchored regular expression keeps the facet search.
    let pinned = |name: &str| -> DiscoverRequest {
        let mut r = quick(&[], json!({}));
        r.sources = vec![Scope {
            type_: Some(name.into()),
            ..Scope::default()
        }];
        r
    };
    let typed = |name: &str| {
        World::of(&[(
            name,
            Source::live(&["#type", "user"])
                .a(&[("#type", 0), ("user", 100)])
                .facet("#type", &[(name, 100_000)]),
        )])
    };
    let r = pinned("pinned");
    let (probes, pack, report) = witness(&r, &typed("pinned"));
    assert_eq!(
        count(&probes, "record-kind-facet"),
        0,
        "{:?}",
        kinds(&probes)
    );
    assert_eq!(probes.len(), 5);
    assert_eq!(
        record_kind(&pack, "#type"),
        &json!({"field":"#type","values":["pinned"],"truncated":false})
    );
    // The type is observed over the full window by the volume search, not by the recent zero.
    let record = field(&pack, "#type");
    assert_eq!(record["coverage"]["observed"], true);
    let capture = proof(&report, record);
    assert_eq!(capture.probe.kind, "volume-dataset");
    assert_eq!(record["observation_window"], format!("{START}/{END}"));
    let r = pinned("pin*ned");
    let (probes, pack, _) = witness(&r, &typed("pin*ned"));
    assert_eq!(count(&probes, "record-kind-facet"), 1);
    assert_eq!(probes.len(), 6);
    assert_eq!(record_kind(&pack, "#type")["values"], json!(["pin*ned"]));
    // A literal type the source never lists or counts takes no facet and no volume proof: its
    // tag batch zero stands.
    let r = pinned("pinned");
    let unlisted = World::of(&[("pinned", Source::live(&["user"]).a(&[("user", 100)]))]);
    let (_, pack, report) = witness(&r, &unlisted);
    let record = field(&pack, "#type");
    assert_eq!(record["coverage"]["observed"], false);
    assert_eq!(proof(&report, record).probe.kind, "tag-batch");
    assert!(
        record_kinds(&pack)
            .as_array()
            .unwrap()
            .iter()
            .all(|k| k["values"] == json!([]) && k["field"] != "#type")
    );

    // Its proof is the volume answer: a #type hint queued before the run resolves with it; one
    // queued after the last search that measures #type stays open, with no later facet search.
    let (work, volume) = hinted_type_run(&["#type"]);
    assert_eq!(work["resolution"]["kind"], "inventoried", "{work}");
    assert_eq!(work["resolution"]["evidence"][0]["fields"]["#type"], volume);
    let (work, _) = hinted_type_run_after_batch();
    assert!(work["resolution"].is_null(), "{work}");
    // A hint that names a new source alone resolves with the same search, which counted the
    // source's events.
    let (work, volume) = hinted_type_run(&[]);
    assert_eq!(work["resolution"]["kind"], "inventoried", "{work}");
    assert_eq!(
        work["resolution"]["evidence"][0]["source_probe_id"], volume,
        "{work}"
    );

    // Repository only, one dataset and several types: the type facet is searched and drives the
    // rare-kind listings.
    let r = quick(&["synthetic"], json!({}));
    let world = World::of(&[(
        "synthetic",
        Source::live(&["#type", "user"])
            .a(&[("#type", 100), ("user", 100)])
            .datasets(&[("only", 1000)])
            .facet("#type", &[("t2", 600), ("t1", 300), ("t3", 100)]),
    )]);
    let (probes, pack, _) = witness(&r, &world);
    let facets: Vec<_> = probes
        .iter()
        .filter(|probe| probe.kind == "record-kind-facet")
        .map(|probe| probe.field.as_deref().unwrap())
        .collect();
    assert_eq!(facets, ["#type"]);
    assert_eq!(count(&probes, "kind-fieldset"), 3);
    assert!(
        probes
            .iter()
            .filter(|probe| probe.kind == "kind-fieldset")
            .all(|probe| probe.field.as_deref() == Some("#type"))
    );
    assert_eq!(
        record_kind(&pack, "#type"),
        &json!({"field":"#type","values":["t2","t1","t3"],"truncated":false})
    );
    assert_eq!(
        record_kind(&pack, "#event.dataset"),
        &json!({"field":"#event.dataset","values":["only"],"truncated":false})
    );

    // Partial answers: until the base searches answer, no facet is planned, and once they do the
    // reused facets never appear.
    let r = request(&["synthetic"], json!({"kind_fields":["#event.dataset"]}));
    let world = world_with_tags();
    let mut answers = BTreeMap::new();
    let first = discovery::frontier(&r, &answers).unwrap();
    assert_eq!(kinds(&first), ["volume-dataset"]);
    for probe in &first {
        answers.insert(discovery::probe_id(VIEW, probe), world.rows(&r, probe));
    }
    // The dataset listing alone does not let the run skip the fieldset.
    assert_eq!(
        kinds(&discovery::frontier(&r, &answers).unwrap()),
        ["fieldset"]
    );
    let (probes, _, _) = witness(&r, &world);
    assert!(
        probes
            .iter()
            .filter(|probe| probe.kind == "record-kind-facet")
            .all(|probe| probe.field.as_deref() != Some("#event.dataset"))
    );

    // The reuse saves one search.
    let pinned_saved = searches(&pinned("pinned"), &typed("pinned"));
    let pinned_searched = searches(&pinned("pin*ned"), &typed("pin*ned"));
    assert_eq!(pinned_searched, pinned_saved + 1);
}
/// A field's sampled values in pack order, with the search that proves each.
fn sampled<'a>(
    pack: &'a Pack,
    report: &'a discovery::DiscoverReport,
    name: &str,
) -> Vec<(&'a Value, &'a discovery::Capture)> {
    let id = &field(pack, name)["id"];
    pack.data
        .values
        .iter()
        .filter(|value| value["field_id"] == *id)
        .map(|value| {
            assert_eq!(value["value_kind"], "sample");
            assert_eq!(value["vocabulary"], "sampled");
            assert_eq!(value["evidence_kind"], "observed");
            let id = value["provenance_ids"][0].as_str().unwrap();
            assert_eq!(
                pack.data
                    .provenance
                    .iter()
                    .filter(|record| record["id"] == id)
                    .count(),
                1,
                "{id}"
            );
            (&value["value"], proof(report, value))
        })
        .collect()
}
/// The value records of a field without their proof, and the field's value shapes.
fn value_records(pack: &Pack, name: &str) -> (Vec<Value>, Value) {
    let record = field(pack, name);
    let values = pack
        .data
        .values
        .iter()
        .filter(|value| value["field_id"] == record["id"])
        .map(|value| {
            let mut value = value.clone();
            value.as_object_mut().unwrap().remove("provenance_ids");
            value
        })
        .collect();
    (values, record["value_shapes"].clone())
}

#[test]
fn value_fields_reuse_complete_kind_evidence_over_the_same_window() {
    let kinds_of = |n: usize| -> Vec<(String, u64)> {
        (0..n)
            .map(|index| (format!("kind-{index:02}"), 1 + index as u64))
            .collect()
    };
    fn named(values: &[(String, u64)]) -> Vec<(&str, u64)> {
        values.iter().map(|(v, n)| (v.as_str(), *n)).collect()
    }
    let listed = |values: &[(&str, u64)]| {
        let mut top = values.to_vec();
        top.sort_by(|(a, n), (b, m)| m.cmp(n).then_with(|| a.cmp(b)));
        top.truncate(25);
        Source::live(&["event.kind", "user"])
            .a(&[("event.kind", 100), ("user", 100)])
            .w(&[("event.kind", 100), ("user", 100)])
            .facet("event.kind", values)
            .values("event.kind", &top)
    };

    // A searched kind facet of at most 25 values over the value window is the value sample:
    // no value search, zero counts dropped, most frequent first and then by value.
    let short_full = within_the_sample(request(
        &["synthetic"],
        json!({"value_fields":["event.kind"]}),
    ));
    let three = [("b", 5), ("zero", 0), ("c", 5), ("a", 9)];
    let (probes, pack, report) = witness(&short_full, &World::of(&[("synthetic", listed(&three))]));
    assert_eq!(count(&probes, "value-facet"), 0, "{:?}", kinds(&probes));
    assert_eq!(count(&probes, "record-kind-facet"), 1);
    let values = sampled(&pack, &report, "event.kind");
    assert_eq!(
        values.iter().map(|(value, _)| *value).collect::<Vec<_>>(),
        ["a", "b", "c"]
    );
    for (_, capture) in &values {
        assert_eq!(capture.probe.kind, "record-kind-facet");
        assert_eq!(capture.probe.field.as_deref(), Some("event.kind"));
        assert_eq!(capture.probe.start, short_full.start);
    }
    assert_eq!(field(&pack, "event.kind")["value_shapes"], json!(["text"]));

    // Over a longer window the kind facet covers more than the 15-minute sample, and answers too.
    let split_full = request(&["synthetic"], json!({"value_fields":["event.kind"]}));
    let (probes, longer, longer_report) =
        witness(&split_full, &World::of(&[("synthetic", listed(&three))]));
    assert_eq!(count(&probes, "value-facet"), 0, "{:?}", kinds(&probes));
    for (_, capture) in sampled(&longer, &longer_report, "event.kind") {
        assert_eq!(capture.probe.kind, "record-kind-facet");
        assert_eq!(capture.probe.start, split_full.start);
    }
    let mut short = value_records(&pack, "event.kind");
    let mut long = value_records(&longer, "event.kind");
    for records in [&mut short.0, &mut long.0] {
        for record in records.iter_mut() {
            record.as_object_mut().unwrap().remove("observation_window");
        }
        records.sort_by_key(|record| record["id"].as_str().unwrap().to_string());
    }
    assert_eq!(short, long);

    // Any complete kind facet (< 50 rows) is reused and trimmed to its 25 most frequent values;
    // a facet cut at its 50-row limit still takes the value search.
    for (rows, value_searches) in [(25, 0), (26, 0), (49, 0), (50, 1)] {
        let values = kinds_of(rows);
        let world = World::of(&[("synthetic", listed(&named(&values)))]);
        for r in [
            &short_full,
            &within_the_sample(quick(
                &["synthetic"],
                json!({"value_fields":["event.kind"]}),
            )),
        ] {
            let (probes, pack, report) = witness(r, &world);
            assert_eq!(count(&probes, "value-facet"), value_searches, "{rows} rows");
            assert_eq!(count(&probes, "record-kind-facet"), 1, "{rows} rows");
            let kept = sampled(&pack, &report, "event.kind");
            assert_eq!(kept.len(), rows.min(25), "{rows} rows");
            let proof = if value_searches == 0 {
                "record-kind-facet"
            } else {
                "value-facet"
            };
            assert!(
                kept.iter().all(|(_, capture)| capture.probe.kind == proof),
                "{rows} rows"
            );
        }
    }

    // An oversized searched value-facet answer (> 25 rows) is refused rather than writing more
    // than 25 values into the pack.
    let fifty = kinds_of(50);
    let oversized = Source::live(&["event.kind", "user"])
        .a(&[("event.kind", 100), ("user", 100)])
        .w(&[("event.kind", 100), ("user", 100)])
        .facet("event.kind", &named(&fifty))
        .values("event.kind", &named(&fifty));
    let oversized_world = World::of(&[("synthetic", oversized)]);
    let planned = plan(&short_full, &oversized_world).unwrap();
    let (_, result, _) = native(&short_full, &oversized_world, &planned);
    let err = result.unwrap_err();
    assert_eq!(err.code, "DISCOVERY_EVIDENCE");
    assert!(err.message.contains("result-row limit"), "{}", err.message);

    // A 30-row complete kind facet yields its 25 largest positive values, breaking a tie across
    // ranks 25 and 26 by ascending value.
    let mut thirty: Vec<(String, u64)> = (1..=24)
        .map(|i| (format!("v-{i:02}"), 100 - i as u64))
        .collect();
    thirty.push(("v-tie-b".into(), 10));
    thirty.push(("v-tie-a".into(), 10));
    thirty.push(("v-zero".into(), 0));
    for i in 1..=3 {
        thirty.push((format!("v-low-{i:02}"), 5 - i as u64));
    }
    assert_eq!(thirty.len(), 30);
    let (probes, pack, report) = witness(
        &short_full,
        &World::of(&[("synthetic", listed(&named(&thirty)))]),
    );
    assert_eq!(count(&probes, "value-facet"), 0);
    let kept: Vec<&str> = sampled(&pack, &report, "event.kind")
        .into_iter()
        .map(|(value, _)| value.as_str().unwrap())
        .collect();
    assert_eq!(kept.len(), 25);
    assert_eq!(kept[0], "v-01");
    assert_eq!(kept[23], "v-24");
    assert_eq!(kept[24], "v-tie-a");
    assert!(!kept.contains(&"v-tie-b"));
    assert!(!kept.contains(&"v-zero"));

    // The value search of a kind candidate waits for its facet, whose truncation decides it.
    for (rows, expect_search) in [(26, false), (50, true)] {
        let world = World::of(&[("synthetic", listed(&named(&kinds_of(rows))))]);
        let mut answers = BTreeMap::new();
        let mut stages = Vec::new();
        loop {
            let pending = discovery::frontier(&short_full, &answers).unwrap();
            if pending.is_empty() {
                break;
            }
            stages.push(kinds(&pending).join(","));
            for probe in pending {
                let rows = world.rows(&short_full, &probe);
                answers.insert(discovery::probe_id(VIEW, &probe), rows);
            }
        }
        let stage = |kind: &str| stages.iter().position(|stage| stage.contains(kind));
        let (facet, search) = (stage("record-kind-facet").unwrap(), stage("value-facet"));
        assert_eq!(search.is_some(), expect_search, "{rows} rows: {stages:?}");
        assert!(search.is_none_or(|search| search > facet), "{stages:?}");
    }

    // The dataset listing of the first search answers a requested dataset value field, whatever
    // window the field listing has and whether or not the datasets cover every event.
    let datasets = [("b", 2), ("a", 2), ("c", 7)];
    let with_datasets = |source: Source| {
        source
            .datasets(&datasets)
            .values("#event.dataset", &datasets)
    };
    let short_quick = within_the_sample(quick(
        &["synthetic"],
        json!({"value_fields":["#event.dataset"]}),
    ));
    let longer_quick = quick(&["synthetic"], json!({"value_fields":["#event.dataset"]}));
    let sparse = Source::live(&[])
        .full(strings(&["#event.dataset", "user"]))
        .w(&[("#event.dataset", 11), ("user", 100)]);
    let recent = Source::live(&["#event.dataset", "user"])
        .a(&[("#event.dataset", 11), ("user", 100)])
        .w(&[("#event.dataset", 11), ("user", 100)]);
    for (r, source) in [
        (&short_quick, recent.clone()),
        (&longer_quick, recent),
        (&longer_quick, sparse),
    ] {
        let (probes, pack, report) =
            witness(r, &World::of(&[("synthetic", with_datasets(source))]));
        assert_eq!(count(&probes, "value-facet"), 0, "{:?}", kinds(&probes));
        let values = sampled(&pack, &report, "#event.dataset");
        assert_eq!(
            values.iter().map(|(value, _)| *value).collect::<Vec<_>>(),
            ["c", "a", "b"]
        );
        for (_, capture) in &values {
            assert_eq!(capture.probe.kind, "volume-dataset");
        }
        assert_eq!(
            values[0].1.probe,
            proof(&report, &pack.data.sources[0]).probe,
            "the source and its dataset values share one proof"
        );
    }
    // More than 25 datasets still reuse the complete base listing over the same window, keeping
    // the 25 most frequent values.
    let many = kinds_of(26);
    let many_datasets = Source::live(&["#event.dataset", "user"])
        .w(&[("#event.dataset", 400), ("user", 100)])
        .datasets(&named(&many));
    let (probes, pack, report) = witness(&short_quick, &World::of(&[("synthetic", many_datasets)]));
    assert_eq!(count(&probes, "value-facet"), 0);
    let kept = sampled(&pack, &report, "#event.dataset");
    assert_eq!(kept.len(), 25);
    assert_eq!(kept[0].0, "kind-25");
    assert_eq!(kept[24].0, "kind-01");
    assert!(
        kept.iter()
            .all(|(_, capture)| capture.probe.kind == "volume-dataset")
    );

    // The single type of a literal type selector, counted by the volume, answers a requested
    // #type value field where the run measured the type; otherwise the value search runs.
    let mut pinned = within_the_sample(quick(&[], json!({"value_fields":["#type"]})));
    pinned.sources = vec![Scope {
        type_: Some("pinned".into()),
        ..Scope::default()
    }];
    let typed = Source::live(&["#type", "user"]).w(&[("#type", 1000), ("user", 100)]);
    let (probes, pack, report) = witness(&pinned, &World::of(&[("pinned", typed)]));
    assert_eq!(count(&probes, "value-facet"), 0, "{:?}", kinds(&probes));
    let values = sampled(&pack, &report, "#type");
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].0, "pinned");
    assert_eq!(values[0].1.probe.kind, "volume-dataset");
    let untyped = Source::live(&["user"]).w(&[("user", 100)]);
    let (probes, pack, _) = witness(&pinned, &World::of(&[("pinned", untyped)]));
    assert_eq!(count(&probes, "value-facet"), 1);
    assert!(pack.data.values.is_empty());

    // No path has a search for the values that the first search answers: the datasets always, and
    // the type of a literal type selector at the cheapest.
    assert_eq!(estimate(&short_quick), (3, 3, 13));
    let mut busy_short = busiest(plain("p", 30), false, &[]);
    busy_short.full = busy_short.sample.clone();
    busy_short.w = busy_short.a.clone();
    assert_eq!(
        searches(&short_quick, &World::of(&[("synthetic", busy_short)])),
        13
    );
    let bare = Source::live(&["#Vendor"]).w(&[("#Vendor", 10)]);
    assert_eq!(
        searches(&short_quick, &World::of(&[("synthetic", bare)])),
        3
    );
    assert_eq!(estimate(&longer_quick), (3, 3, 25));
    assert_eq!(
        estimate(&within_the_sample(request(
            &["synthetic"],
            json!({"value_fields":["#event.dataset"]})
        ))),
        (3, 3, 212)
    );
    // Most: a listing that stopped at its limit does not name the requested tag, which then takes
    // a population search over the full window beside those of the listed fields.
    let r = request(&["synthetic"], json!({"value_fields":["#event.dataset"]}));
    assert_eq!(estimate(&r), (3, 3, 224));
    let cut_off = busiest(plain("p", CUT_OFF - 4), false, &[]);
    assert_eq!(searches(&r, &World::of(&[("synthetic", cut_off)])), 224);
    assert_eq!(estimate(&pinned).0, 3);
    let mut both = quick(&[], json!({"value_fields":["#type","#event.dataset"]}));
    both.sources = pinned.sources.clone();
    assert_eq!(estimate(&both).0, 3);
    let sparse = Source::live(&[])
        .full(strings(&["#type"]))
        .w(&[("#type", 1000)]);
    let probes = witness(&both, &World::of(&[("pinned", sparse)])).0;
    assert_eq!(
        kinds(&probes),
        ["volume-dataset", "fieldset", "fieldset", "tag-batch"]
    );
    let direct = Source::live(&["#type"]).a(&[("#type", 100)]);
    assert_eq!(searches(&both, &World::of(&[("pinned", direct)])), 3);
}

/// A search that runs later can see an event the earlier ones did not.
#[test]
fn values_that_arrive_after_the_count_are_left_out_without_failing_the_run() {
    let r = within_the_sample(request(&["synthetic"], json!({"value_fields":["user"]})));
    // `user` is either missing from the field listing, or listed and then counted as absent.
    for listing in [&["host"][..], &["host", "user"]] {
        let source = Source::live(listing).w(&[("host", 100)]);
        let late = source.clone().values("user", &[("late", 1)]);
        let (before, expected, quiet) = witness(&r, &World::of(&[("synthetic", source)]));
        let (after, pack, report) = witness(&r, &World::of(&[("synthetic", late)]));
        assert_eq!(kinds(&after), kinds(&before));
        assert_eq!(pack.data.fields, expected.data.fields);
        assert!(pack.data.values.is_empty());
        let notices = |report: &discovery::DiscoverReport| {
            report
                .diagnostics
                .iter()
                .filter(|d| d.code == "DISCOVERY_VALUES_NOT_APPLIED" && d.message.contains("user"))
                .count()
        };
        assert_eq!((notices(&quiet), notices(&report)), (0, 1), "{listing:?}");
    }
}
/// Runs the relay as an agent does, one answer at a time, and returns its last reply. The runs in
/// one folder share a map.
fn relay(dir: &Temp, name: &str, r: &DiscoverRequest, world: &World) -> mcp::StepOutput {
    let [state, receipt] =
        ["state", "receipt"].map(|kind| dir.path(&format!("{name}-{kind}.json")));
    let mut step = mcp::init(r.clone(), &state, &dir.path("pack.json"), &receipt).unwrap();
    while step.status == "needs-probes" {
        let wire = step.probes[0].clone();
        let file = answer_file(dir, json!(world.rows(r, &wire_probe(&wire))));
        let id = wire["probe_id"].as_str().unwrap().to_string();
        step = mcp::step(&state, &[(id, file)]).unwrap();
    }
    step
}
/// One source can be finished while another still needs searches. A warning about the finished
/// one must not end the run.
#[test]
fn a_warning_does_not_end_a_run_that_needs_more_searches() {
    let ready = Source::live(&["host"]).w(&[("host", 100)]);
    let late = ready.clone().values("user", &[("late", 1)]);
    let mut wide = ready.clone();
    wide.sample = plain("f", CUT_OFF);
    let targeted = |name: &str| json!({"source":{"repo":name},"fields":["host"]});
    for (code, extra, first) in [
        (
            "DISCOVERY_LISTING_UNKNOWN",
            json!({"partial_listing":true,"population_fields":[targeted("one"),targeted("two")]}),
            &ready,
        ),
        (
            "DISCOVERY_PARTIAL_LISTING",
            json!({"max_population_fields_per_source":20}),
            &wide,
        ),
        (
            "DISCOVERY_VALUES_NOT_APPLIED",
            json!({"value_fields":["user","host"]}),
            &late,
        ),
        (
            "DISCOVERY_VALUES_NOT_APPLIED",
            json!({"value_fields":["host","user"]}),
            &late,
        ),
    ] {
        let r = within_the_sample(request(&["one", "two"], extra));
        let world = World::of(&[("one", first.clone()), ("two", ready.clone())]);
        let dir = Temp::new();
        let step = relay(&dir, "run", &r, &world);
        assert_eq!(step.status, "complete", "{code}: {:?}", step.diagnostics);
        assert!(step.diagnostics.iter().any(|d| d.code == code), "{code}");
        let pack = storage::read_pack(&dir.path("pack.json")).unwrap();
        assert_eq!(pack.data.sources.len(), 2, "{code}");
    }
}
/// The later count decides whether the field was seen. A value the other run found stays.
#[test]
fn two_runs_leave_the_same_field_and_values_in_either_order() {
    let source = |listed: &[&str], users| {
        Source::live(listed)
            .full(strings(listed))
            .w(&[("host", 100), ("user", users)])
    };
    let seen = source(&["host", "user"], 50).values("user", &[("word", 50)]);
    let seen = World::of(&[("one", seen)]);
    let gone = World::of(&[("one", source(&["host"], 0))]);
    let extra = json!({"value_fields":["user"],
        "population_fields":[{"source":{"repo":"one"},"fields":["host","user"]}]});
    let later = within_the_sample(request(&["one"], extra));
    let mut earlier = later.clone();
    earlier.start = "2026-01-01T00:00:00Z".into();
    earlier.end = "2026-01-01T00:15:00Z".into();
    let user = |order: [(&str, &DiscoverRequest, &World); 2]| {
        let dir = Temp::new();
        for (name, r, world) in order {
            assert_eq!(relay(&dir, name, r, world).status, "complete");
        }
        let data = storage::read_pack(&dir.path("pack.json")).unwrap().data;
        let user = data.fields.iter().find(|f| f["path"] == "user").unwrap();
        let values = data.values.iter().filter(|v| v["field_id"] == user["id"]);
        let values: Vec<_> = values.map(|v| v["value"].clone()).collect();
        (
            user["coverage"].clone(),
            user["observation_window"].clone(),
            values,
        )
    };
    let (first, second) = (("earlier", &earlier, &seen), ("later", &later, &gone));
    let (coverage, window, values) = user([first, second]);
    assert_eq!(coverage["observed"], false);
    assert_eq!(values, ["word"]);
    assert_eq!(user([second, first]), (coverage, window, values));
}
fn wire_probe(wire: &Value) -> Probe {
    let args = &wire["mcp"]["arguments"];
    Probe {
        kind: wire["kind"].as_str().unwrap().into(),
        source: serde_json::from_value(wire["source"].clone()).unwrap(),
        query: args["query_string"].as_str().unwrap().into(),
        start: args["start"].as_str().unwrap().into(),
        end: args["end"].as_str().unwrap().into(),
        fields: serde_json::from_value(wire["fields"].clone()).unwrap(),
        field: serde_json::from_value(wire["field"].clone()).unwrap(),
    }
}
/// A Quick inventory run for a literal type with a hint for `fields` queued before the run;
/// the pending work item afterwards and the volume probe ID.
fn hinted_type_run(fields: &[&str]) -> (Value, String) {
    hinted_run(fields, false)
}
/// The same run with its `#type` hint queued after the tag batch answer, the last search that
/// measures `#type`.
fn hinted_type_run_after_batch() -> (Value, String) {
    hinted_run(&["#type"], true)
}
fn hinted_run(fields: &[&str], after_batch: bool) -> (Value, String) {
    let dir = Temp::new();
    let hint = json!({"kind":"record-inventory-hints","environment":environment_value(),
        "hints":[{"source":{"type":"pinned"},"fields":fields}]});
    if fields.is_empty() {
        // A hint without fields is open work only for a source the inventory does not yet hold.
        confirm(&dir, "sources-and-fields", &[json!({"type":"other"})]);
        call(&dir, hint.clone());
    }
    confirm(&dir, "sources-and-fields", &[json!({"type":"pinned"})]);
    if !after_batch && !fields.is_empty() {
        call(&dir, hint.clone());
    }
    let world = World::of(&[(
        "pinned",
        Source::live(&["#type", "user"]).a(&[("#type", 0), ("user", 100)]),
    )]);
    let mut progress = call(&dir, prepare_action(&[], START, END, 80));
    let request: DiscoverRequest =
        serde_json::from_value(read(&checkpoint(&dir, 0))["request"].clone()).unwrap();
    let mut volume = String::new();
    while progress["action"]["relay"]["status"] == "needs-probes" {
        let wire = progress["action"]["relay"]["probes"][0].clone();
        let probe = wire_probe(&wire);
        let id = wire["probe_id"].clone();
        call(&dir, json!({"kind":"dispatch-discovery","probe_id":id}));
        let file = answer_file(&dir, json!(world.rows(&request, &probe)));
        progress = call(
            &dir,
            json!({"kind":"discovery-step","answers":[{"probe_id":id,"result_file":file}]}),
        );
        if probe.kind == "volume-dataset" {
            volume = id.as_str().unwrap().to_string();
        }
        if probe.kind == "tag-batch" && after_batch {
            call(&dir, hint.clone());
        }
    }
    assert_eq!(
        progress["action"]["relay"]["status"], "complete",
        "{progress}"
    );
    (read(&dir.state())["pending_inventory"][0].clone(), volume)
}
fn world_with_tags() -> World {
    World::of(&[(
        "synthetic",
        Source::live(&["#event.dataset", "user"])
            .a(&[("#event.dataset", 100), ("user", 100)])
            .datasets(&[("a", 2), ("b", 1)]),
    )])
}

// ---------------------------------------------------------------------------------------------
// Activating range and admission minimum through the command line
// ---------------------------------------------------------------------------------------------

/// Answer each next-probe search: `quiet` sources have no events; a live source lists only a
/// counted tag, its cheapest path.
fn rows_for(query: &str, quiet: &[&str]) -> Value {
    if query.contains("#event.dataset], function=[count(as=events)") {
        let total = if quiet.iter().any(|name| query.contains(name)) {
            0
        } else {
            1000
        };
        json!([{"total":total}])
    } else if query.contains("| fieldset()") {
        json!([{"field":"#Vendor"}])
    } else if query.contains("stats([count(as=total)") {
        let fields: Vec<&str> = query
            .split("count(field=")
            .skip(1)
            .map(|rest| rest.split(',').next().unwrap().trim_matches('"'))
            .collect();
        let mut row = json!({"total":100});
        for (index, field) in fields.iter().enumerate() {
            row[format!("c{index}")] = json!(if *field == "#Vendor" { 100 } else { 0 });
        }
        json!([row])
    } else {
        json!([])
    }
}
fn expected_cost(cost: &Value, used: u64, limit: u64) {
    let searches = &cost["searches"];
    assert_eq!(searches["used"], used, "{cost}");
    assert_eq!(searches["expected_low"], 4, "{cost}");
    assert_eq!(searches["minimum_all_live"], 6, "{cost}");
    assert_eq!(searches["expected_high"], 50, "{cost}");
    assert_eq!(searches["limit"], limit, "{cost}");
    assert_eq!(searches["below_expected_high"], true, "{cost}");
}
/// Prepare at `limit` and drive next-probe to the end, checking the cost on every reply.
fn drive(dir: &Temp, quiet: &[&str], limit: u64, brief: bool) -> (Value, u64) {
    let prepared = call_with(
        dir,
        prepare_action(&[], START, END, limit as u32),
        if brief { &["--brief"] } else { &[] },
    );
    if brief {
        expected_cost(&prepared["action"]["cost"], 0, limit);
    } else {
        expected_cost(&prepared["action"]["relay"]["cost"], 0, limit);
    }
    let mut step = next_probe(dir, None, brief);
    let mut used = 0;
    while step["state"] == "probe" {
        // The reply reserves its search; polling it again charges nothing more.
        expected_cost(&step["cost"], used + 1, limit);
        for _ in 0..2 {
            let polled = next_probe(dir, None, brief);
            assert_eq!(polled["probe"], step["probe"]);
            expected_cost(&polled["cost"], used + 1, limit);
        }
        let query = step["probe"]["arguments"]["query_string"]
            .as_str()
            .unwrap()
            .to_string();
        let file = answer_file(dir, rows_for(&query, quiet));
        step = next_probe(dir, Some((&step["probe"]["probe_id"], &file)), brief);
        used += 1;
    }
    expected_cost(&step["cost"], used, limit);
    (step, used)
}

#[test]
fn two_live_or_quiet() {
    let sources = [json!({"repo":"alpha_repo"}), json!({"repo":"bravo_repo"})];
    let planned = quick(&["alpha_repo", "bravo_repo"], json!({"max_queries":6}));
    assert_eq!(estimate(&planned), (4, 6, 50));
    let shown = discovery::initial_plan(&planned).unwrap();
    assert_eq!(
        shown["searches"],
        json!({"expected_low":4,"minimum_all_live":6,"expected_high":50,"limit":6,"below_expected_high":true})
    );

    // A limit of 5 cannot complete both sources live.
    let dir = Temp::new();
    confirm(&dir, "sources-and-fields", &sources);
    let before = (fs::read(dir.state()).unwrap(), entries(&dir));
    let refusal = refused_with(&dir, &prepare_action(&[], START, END, 5), &[]);
    assert!(
        refusal["message"]
            .as_str()
            .unwrap()
            .contains("Set max_queries to at least 6."),
        "{refusal}"
    );
    assert!((fs::read(dir.state()).unwrap(), entries(&dir)) == before);

    // At 6: one quiet and one live source activate at 4, both live at 6, all quiet fails at 2.
    for (quiet, brief, total, outcome) in [
        (vec!["alpha_repo"], true, 4, "complete"),
        (vec![], false, 6, "complete"),
        (vec!["alpha_repo", "bravo_repo"], false, 2, "failed"),
    ] {
        let dir = Temp::new();
        confirm(&dir, "sources-and-fields", &sources);
        let (step, used) = drive(&dir, &quiet, 6, brief);
        assert_eq!(used, total, "{quiet:?}");
        assert_eq!(step["state"], outcome, "{quiet:?}: {step}");
        assert_eq!(
            read(&dir.state())["active_pack"].is_object(),
            outcome == "complete"
        );
    }

    // The discovery-step brief projects the boolean beside the minimum.
    let dir = Temp::new();
    confirm(&dir, "sources-and-fields", &sources);
    call(&dir, prepare_action(&[], START, END, 6));
    let brief = call_with(
        &dir,
        json!({"kind":"discovery-step","answers":[]}),
        &["--brief"],
    );
    expected_cost(&brief["action"]["cost"], 0, 6);

    // Pause and resume keep the charge, the figures and the allowance.
    let paused = call(&dir, json!({"kind":"pause-discovery"}));
    assert_eq!(paused["action"]["relay"]["status"], "paused", "{paused}");
    let resumed = call(&dir, json!({"kind":"resume-discovery"}));
    expected_cost(&resumed["action"]["relay"]["cost"], 0, 6);
    let step = next_probe(&dir, None, false);
    expected_cost(&step["cost"], 1, 6);
    expected_cost(&next_probe(&dir, None, false)["cost"], 1, 6);
    // State and checkpoint round-trip byte for byte through this build's types.
    let bytes = fs::read(dir.state()).unwrap();
    let parsed: InventoryState = serde_json::from_slice(&bytes).unwrap();
    let mut again = serde_json::to_vec_pretty(&parsed).unwrap();
    again.push(b'\n');
    assert_eq!(again, bytes);
}

#[test]
fn next_probe_maps_a_source_with_thousands_of_names() {
    // The rows of the listing, and whether it can hold every name.
    for (rows, complete) in [(4_001, true), (CUT_OFF, false)] {
        let dir = Temp::new();
        confirm(&dir, "sources-and-fields", &[json!({"repo":"wide_repo"})]);
        call(&dir, prepare_action(&[], START, END, 40));
        let mut step = next_probe(&dir, None, true);
        while step["state"] == "probe" {
            let query = step["probe"]["arguments"]["query_string"].as_str().unwrap();
            let answer = if query.contains("| fieldset()") {
                let names = (0..rows).map(|i| json!({"field":format!("Vendor.f_{i:05}")}));
                Value::Array(names.collect())
            } else {
                rows_for(query, &[])
            };
            let file = answer_file(&dir, answer);
            step = next_probe(&dir, Some((&step["probe"]["probe_id"], &file)), true);
        }
        assert_eq!(step["state"], "complete", "{rows}: {step}");
        if complete {
            assert!(step.get("diagnostics").is_none(), "{rows}: {step}");
        } else {
            assert_eq!(
                step["diagnostics"],
                json!([{"code":"DISCOVERY_PARTIAL_LISTING","severity":"warning","message":
                    "Discovery completed. A source can have more field names than its field listing returned. The map holds the returned names, and other names are not proven absent."}]),
                "{rows}"
            );
        }
        // A query can use the last name of the listing. Only a complete listing rejects others.
        let last = format!("Vendor.f_{:05}", rows - 1);
        let unknown = if complete {
            "CQL_UNMAPPED_FIELD"
        } else {
            "CQL_INCOMPLETE_MAP"
        };
        for (field, expected) in [(last.as_str(), None), ("Vendor.other", Some(unknown))] {
            let output = cli_support::command_in(&dir.0)
                .args(["check", "--json", "--inventory-state"])
                .arg(dir.state())
                .arg(format!("#repo=wide_repo | {field}=* | count()"))
                .output()
                .unwrap();
            let checked: Value = serde_json::from_slice(&output.stdout).unwrap();
            let codes: Vec<&str> = checked["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|d| d["severity"] == "warning")
                .map(|d| d["code"].as_str().unwrap())
                .collect();
            assert_eq!(codes, Vec::from_iter(expected), "{rows} {field}: {checked}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Reachable cost matrix
// ---------------------------------------------------------------------------------------------

/// The listing and counts of a source on its most expensive path: every facet and value list, the
/// first discriminator multi-valued with ten rare kinds, and `fields` plain fields.
fn busiest(fields: Vec<String>, fallback: bool, kinds: &[&str]) -> Source {
    let mut listed = fields;
    listed.push("event.kind".into());
    listed.extend(strings(&VALUE_LISTS));
    listed.extend(kinds.iter().map(|kind| kind.to_string()));
    let mut tags: Vec<(&str, u64)> = TAGS.iter().map(|tag| (*tag, 50)).collect();
    tags.push(("event.kind", 50));
    tags.extend(VALUE_LISTS.map(|field| (field, 50)));
    tags.extend(kinds.iter().map(|kind| (*kind, 50)));
    let rare: Vec<String> = (0..12).map(|index| format!("k{index:02}")).collect();
    let rare: Vec<(&str, u64)> = rare.iter().map(|kind| (kind.as_str(), 10)).collect();
    let mut source = Source::live(&[])
        .a(&tags)
        .w(&tags)
        .datasets(&[("synthetic", 50)])
        .facet("#event_simpleName", &rare)
        .facet("#type", &[("synthetic", 50)])
        .facet("#event.kind", &[("synthetic", 50)])
        .facet("event.kind", &[("synthetic", 50)])
        .facet("event.action", &[("synthetic", 50)])
        .facet("event.code", &[("synthetic", 50)])
        .facet("event.type[0]", &[("synthetic", 50)])
        .facet("#event.module", &[("synthetic", 50)]);
    if fallback {
        source.full = listed;
    } else {
        source.sample = listed;
    }
    source.rare = strings(&["rare-a", "rare-b"]);
    source
}

#[test]
fn reachable_cost_matrix() {
    // Quick, the full window longer than the sample window: cheapest 3, most 25.
    let r = quick(&["synthetic"], json!({}));
    assert_eq!(estimate(&r), (3, 3, 25));
    let cheapest = World::of(&[(
        "synthetic",
        Source::live(&["#Vendor"]).a(&[("#Vendor", 10)]),
    )]);
    let (probes, _, _) = witness(&r, &cheapest);
    assert_eq!(kinds(&probes), ["volume-dataset", "fieldset", "tag-batch"]);
    // Most without the fallback: ten rare-kind listings, and two windows that each take a
    // population search and a value sample. The sparse fallback lists the whole window, so it
    // takes no rare-kind listing, one population search and one value sample.
    let split = {
        let mut source = busiest(plain("p", 19), false, &[]);
        source.rare = plain("r", 5);
        source
    };
    let probes = witness(&r, &World::of(&[("synthetic", split)])).0;
    assert_eq!(probes.len(), 25, "{:?}", kinds(&probes));
    assert_eq!(count(&probes, "value-sample"), 2);
    assert_eq!(count(&probes, "population"), 2);
    assert_eq!(count(&probes, "record-kind-facet"), 8);
    assert_eq!(count(&probes, "kind-fieldset"), 10);
    let sparse = busiest(plain("p", 25), true, &[]);
    let probes = witness(&r, &World::of(&[("synthetic", sparse)])).0;
    assert_eq!(probes.len(), 14, "{:?}", kinds(&probes));
    assert_eq!(count(&probes, "fieldset"), 2);
    assert_eq!(count(&probes, "population"), 1);
    assert_eq!(count(&probes, "record-kind-facet"), 8);
    assert_eq!(count(&probes, "kind-fieldset"), 0);
    // Quick, equal windows: no fallback, no rare-kind listing and one population window.
    let r = within_the_sample(quick(&["synthetic"], json!({})));
    assert_eq!(estimate(&r), (3, 3, 13));
    let mut equal = busiest(plain("p", 30), false, &[]);
    equal.full = equal.sample.clone();
    equal.w = equal.a.clone();
    let probes = witness(&r, &World::of(&[("synthetic", equal)])).0;
    assert_eq!(probes.len(), 13, "{:?}", kinds(&probes));
    assert_eq!(count(&probes, "record-kind-facet"), 8);
    assert_eq!(count(&probes, "kind-fieldset"), 0);
    assert_eq!(searches(&r, &cheapest), 3);

    // Full, automatic fields: 4,000 fields, some of them from ten rare-kind listings, and two
    // value samples. After a fallback there are no rare listings and one value sample.
    let r = request(&["synthetic"], json!({}));
    assert_eq!(estimate(&r), (3, 3, 224));
    let mut most = busiest(plain("p", 3991), false, &[]);
    most.rare = plain("r", 5);
    let probes = witness(&r, &World::of(&[("synthetic", most)])).0;
    assert_eq!(probes.len(), 224);
    assert_eq!(count(&probes, "kind-fieldset"), 10);
    assert_eq!(count(&probes, "value-sample"), 2);
    let full = busiest(plain("p", 3996), true, &[]);
    let probes = witness(&r, &World::of(&[("synthetic", full.clone())])).0;
    assert_eq!(probes.len(), 213);
    assert_eq!(count(&probes, "kind-fieldset"), 0);
    assert_eq!(searches(&r, &cheapest), 3);

    // Full, explicit plain fields: 1, 20, 21, 40 and 41 fields, with ten rare-kind listings.
    for (n, low, high) in [
        (1, 5, 23),
        (20, 5, 25),
        (21, 6, 25),
        (40, 6, 26),
        (41, 7, 26),
    ] {
        let fields = plain("p", n);
        let r = request(
            &["synthetic"],
            json!({"population_fields":[{"source":{"repo":"synthetic"},"fields":fields}]}),
        );
        assert_eq!(estimate(&r), (low, low, high), "{n} fields");
        // Cheapest: every field listed in the sample window, nothing else measured.
        let mut listed = Source::live(&[]);
        listed.sample = fields.clone();
        assert_eq!(
            searches(&r, &World::of(&[("synthetic", listed)])),
            low as usize
        );
        // Most: split between the windows, or over the full window after a fallback.
        let most = [
            {
                let mut source = busiest(vec![], false, &[]);
                source.sample.extend(fields[..1].iter().cloned());
                source
                    .w
                    .extend(fields[1..].iter().map(|field| (field.clone(), 10)));
                source
            },
            busiest(fields.clone(), true, &[]),
        ]
        .into_iter()
        .map(|source| searches(&r, &World::of(&[("synthetic", source)])))
        .max()
        .unwrap();
        assert_eq!(most, high as usize, "{n} fields");
    }

    // Two sources with added kinds and values.
    let r = quick(
        &["alpha", "bravo"],
        json!({"kind_fields":["custom.kind"],"value_fields":["value.field"]}),
    );
    assert_eq!(estimate(&r), (5, 8, 54));
    let world = World::of(&[
        ("alpha", Source::quiet()),
        ("bravo", Source::live(&["#Vendor"]).a(&[("#Vendor", 10)])),
    ]);
    assert_eq!(searches(&r, &world), 5);
    let mut busy =
        busiest(plain("p", 19), false, &["custom.kind"]).facet("custom.kind", &[("one", 5)]);
    busy.rare = plain("r", 5);
    let world = World::of(&[("alpha", busy.clone()), ("bravo", busy)]);
    assert_eq!(searches(&r, &world), 54);

    // (a) Full with an explicit selection succeeds when it omits observed kind and value fields.
    let r = request(
        &["synthetic"],
        json!({"kind_fields":["custom.kind"],"value_fields":["value.field"],
            "population_fields":[{"source":{"repo":"synthetic"},"fields":["user"]}]}),
    );
    let world = World::of(&[(
        "synthetic",
        Source::live(&["user", "custom.kind", "value.field"])
            .a(&[("user", 10), ("custom.kind", 10), ("value.field", 10)])
            .facet("custom.kind", &[("one", 10)]),
    )]);
    let (_, pack, _) = witness(&r, &world);
    assert_eq!(
        pack.data.sources[0]["evidence"]["measured_fields"],
        json!(["user"])
    );

    // (b) Quick with an explicit selection that omits every requested stratified kind: beside a
    // complete listing no facet and no rare listing can occur in a completed run. A listing that
    // stopped at its limit proves no kind absent, so each takes a facet, which finds no events.
    // The value lists need no place in the selection.
    let stratified = [
        "#event_simpleName",
        "#type",
        "#event.kind",
        "event.kind",
        "#event.module",
        "#event.dataset",
    ];
    let omitting = |r: DiscoverRequest| {
        let mut r = r;
        r.kind_fields = strings(&stratified);
        r.population_fields =
            serde_json::from_value(json!([{"source":{"repo":"synthetic"},"fields":["user"]}]))
                .unwrap();
        r
    };
    let r = omitting(within_the_sample(quick(&["synthetic"], json!({}))));
    assert_eq!(estimate(&r), (5, 5, 13));
    let mut cut_off = Source::live(&[]).w(&[("user", 10)]);
    cut_off.sample = [plain("p", CUT_OFF - 3), strings(&VALUE_LISTS)].concat();
    let cut_off = World::of(&[("synthetic", cut_off)]);
    let probes = witness(&r, &cut_off).0;
    assert_eq!(probes.len(), 13, "{:?}", kinds(&probes));
    assert_eq!(count(&probes, "record-kind-facet"), 8);
    let user = Source::live(&["user"])
        .a(&[("user", 10)])
        .w(&[("user", 10)]);
    let probes = witness(&r, &World::of(&[("synthetic", user.clone())])).0;
    assert_eq!(probes.len(), 5);
    let r = omitting(quick(&["synthetic"], json!({})));
    assert_eq!(estimate(&r), (5, 5, 13));
    assert_eq!(searches(&r, &cut_off), 13);
    // The selected name is sampled even where the recent listing did not name it.
    let unlisted = Source::live(&["other"]).w(&[("user", 10)]);
    assert_eq!(searches(&r, &World::of(&[("synthetic", unlisted)])), 5);
    let sparse = Source::live(&[])
        .full(strings(&["user"]))
        .w(&[("user", 10)]);
    let probes = witness(&r, &World::of(&[("synthetic", sparse)])).0;
    assert_eq!(probes.len(), 6);
    assert_eq!(
        count(&probes, "record-kind-facet") + count(&probes, "kind-fieldset"),
        0
    );
    // Any observed requested kind ends the run instead.
    let observed = user.datasets(&[("one", 5), ("two", 5)]);
    assert!(plan(&r, &World::of(&[("synthetic", observed)])).is_err());

    // (c) An explicit tagged kind candidate over a longer window costs 3 in a source that is listed
    // as a whole and lacks it. In a larger source it costs 4: a listed one takes its facet, an
    // unlisted one a full-window count. With 20 plain fields, 5 and 6, adding their value sample.
    // Over equal windows, or a tag that is no kind candidate, 3: tags take no sample.
    let module = |extra: &[&str]| {
        let mut fields = vec!["#event.module".to_string()];
        fields.extend(extra.iter().map(|field| field.to_string()));
        json!({"population_fields":[{"source":{"repo":"synthetic"},"fields":fields}]})
    };
    let whole = |fields: &[&str]| {
        let mut source = Source::live(&[]).full(strings(fields));
        source.volume = 100;
        source.w = fields.iter().map(|name| (name.to_string(), 10)).collect();
        World::of(&[("synthetic", source)])
    };
    let r = quick(&["synthetic"], module(&[]));
    assert_eq!(estimate(&r).0, 3);
    assert_eq!(searches(&r, &whole(&["other"])), 3);
    let listed = Source::live(&["#event.module"])
        .a(&[("#event.module", 10)])
        .facet("#event.module", &[("one", 100_000)]);
    assert_eq!(searches(&r, &World::of(&[("synthetic", listed)])), 4);
    let unlisted = Source::live(&["other"]).w(&[("#event.module", 10)]);
    assert_eq!(searches(&r, &World::of(&[("synthetic", unlisted)])), 4);
    let twenty = plain("p", 20);
    let twenty: Vec<&str> = twenty.iter().map(String::as_str).collect();
    // Twenty-one selected fields exceed the Quick cap, so Full selects them.
    let r = request(&["synthetic"], module(&twenty));
    assert_eq!(estimate(&r).0, 5);
    assert_eq!(searches(&r, &whole(&twenty)), 5);
    let mut listed = Source::live(&[]);
    listed.sample = strings(&twenty);
    assert_eq!(searches(&r, &World::of(&[("synthetic", listed)])), 6);
    let r = within_the_sample(quick(&["synthetic"], module(&[])));
    assert_eq!(estimate(&r).0, 3);
    assert_eq!(
        searches(&r, &World::of(&[("synthetic", Source::live(&["other"]))])),
        3
    );
    let r = quick(
        &["synthetic"],
        json!({"population_fields":[{"source":{"repo":"synthetic"},"fields":["#Vendor"]}]}),
    );
    assert_eq!(estimate(&r).0, 3);
    assert_eq!(searches(&r, &cheapest), 3);

    // Requested kinds share the 20-field cap: 20 of 21 observed succeed, 21 or an omitted one in
    // an explicit selection fail.
    let custom = plain("kind.", 21);
    let r = quick(&["synthetic"], json!({"kind_fields":custom}));
    assert_eq!(estimate(&r).2, 44);
    // With 20 every field is of one window. Beside 19 a field of a rare kind takes the last place,
    // one facet less, and a population search and a value sample of its own.
    for (kinds, most) in [(20, 43), (19, 44)] {
        let mut listed = busiest(vec![], false, &[]);
        listed.rare = plain("r", 5);
        listed.sample.extend(custom[..kinds].iter().cloned());
        for kind in &custom[..kinds] {
            listed = listed.facet(kind, &[("one", 1)]).a(&[(kind.as_str(), 50)]);
        }
        assert_eq!(searches(&r, &World::of(&[("synthetic", listed)])), most);
    }
    let mut all = Source::live(&[]);
    all.sample = custom.clone();
    assert!(plan(&r, &World::of(&[("synthetic", all)])).is_err());
    let mut omitted = quick(&["synthetic"], json!({"kind_fields":["kind.0001"]}));
    omitted.population_fields =
        serde_json::from_value(json!([{"source":{"repo":"synthetic"},"fields":["user"]}])).unwrap();
    let listed = Source::live(&["kind.0001", "user"]);
    assert!(plan(&omitted, &World::of(&[("synthetic", listed)])).is_err());

    // Above the selected 1,000-search budget: five Full sources can take 1,120 searches and 100 Quick
    // sources 2,500. The highest total within the limit completes; the most exhausts it.
    let names: Vec<String> = (0..5).map(|index| format!("full-{index}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let r = request(&refs, json!({}));
    assert_eq!(estimate(&r), (4 + 3, 15, 1120));
    let shown = discovery::initial_plan(&r).unwrap();
    assert_eq!(shown["searches"]["expected_high"], 1120);
    assert_eq!(shown["searches"]["below_expected_high"], true);
    let mut sources: Vec<(&str, Source)> =
        refs[..4].iter().map(|name| (*name, full.clone())).collect();
    // 4 × 213 plus 148: two base searches, the fallback, the tag batch, five facets, three value
    // lists, 135 population chunks and the value sample.
    sources.push((refs[4], busiest(plain("p", 2696), true, &[])));
    let at_ceiling = World::of(&sources);
    let probes = witness(&r, &at_ceiling).0;
    assert_eq!(probes.len(), 1000);
    let most = World::of(
        &refs
            .iter()
            .map(|name| (*name, full.clone()))
            .collect::<Vec<_>>(),
    );
    let planned = plan(&r, &most).unwrap();
    assert_eq!(planned.len(), 1065);
    let (emitted, result, _) = native(&r, &most, &planned);
    assert_eq!(emitted.len(), 1000);
    assert!(
        result
            .unwrap_err()
            .message
            .contains("Discovery budget exhausted")
    );
    let mut allowed = r;
    allowed.max_queries = 10_000;
    assert_eq!(witness(&allowed, &most).0.len(), planned.len());

    let names: Vec<String> = (0..100).map(|index| format!("quick-{index:03}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let r = quick(&refs, json!({}));
    assert_eq!(estimate(&r), (99 + 3, 300, 2500));
    let busy = {
        let mut source = busiest(plain("p", 19), false, &[]);
        source.rare = plain("r", 5);
        source
    };
    // 37 × 25 plus 6 × 3 on the cheapest path plus 57 quiet sources.
    let mut sources: Vec<(&str, Source)> = refs[..37]
        .iter()
        .map(|name| (*name, busy.clone()))
        .collect();
    sources.extend(
        refs[37..43]
            .iter()
            .map(|name| (*name, Source::live(&["#Vendor"]).a(&[("#Vendor", 10)]))),
    );
    sources.extend(refs[43..].iter().map(|name| (*name, Source::quiet())));
    assert_eq!(witness(&r, &World::of(&sources)).0.len(), 1000);
    let most = World::of(
        &refs
            .iter()
            .map(|name| (*name, busy.clone()))
            .collect::<Vec<_>>(),
    );
    let planned = plan(&r, &most).unwrap();
    assert_eq!(planned.len(), 2500);
    let (emitted, result, _) = native(&r, &most, &planned);
    assert_eq!(emitted.len(), 1000);
    assert!(result.is_err());
}

#[test]
fn positive_omitted_requested_tag_refuses_immediately_after_tag_batch() {
    // Finding 1: Quick explicit selection omitting a requested kind fails right after
    // the tag batch proves it positive (3 charges), before any facet or rare fieldset. The stated
    // maximum has room for facets, because the listing can stop at its limit.
    let dir = Temp::new();
    confirm(&dir, "sources-and-fields", &[json!({"repo":"demo"})]);
    let ids = source_ids(&dir);
    let kinds_req = vec![
        "#type",
        "#event.dataset",
        "event.kind",
        "#event_simpleName",
        "#event.module",
        "#event.kind",
    ];
    let mut action = prepare_action(&[&ids[0]], SHORT_START, END, 32);
    action["kind_fields"] = json!(kinds_req);
    action["population_fields"] = json!([{"source":{"repo":"demo"},"fields":["user"]}]);
    let prepared = call(&dir, action);
    assert_eq!(
        prepared["action"]["relay"]["cost"]["searches"]["expected_high"], 13,
        "{prepared}"
    );

    let answer_file = dir.path("answer.json");
    let mut used = 0usize;
    let mut last_reply = Value::Null;
    for step in 0..8 {
        let reply = if step == 0 {
            next_probe(&dir, None, false)
        } else {
            next_probe(
                &dir,
                Some((&last_reply["probe"]["probe_id"], &answer_file)),
                false,
            )
        };
        if reply["state"] == "failed" {
            assert_eq!(reply["cost"]["searches"]["used"], 3, "{reply}");
            assert_eq!(
                reply["diagnostics"][0]["code"], "DISCOVERY_EVIDENCE",
                "{reply}"
            );
            assert_eq!(used, 3);
            break;
        }
        assert_eq!(reply["state"], "probe", "{reply}");
        used += 1;
        let query = reply["probe"]["arguments"]["query_string"]
            .as_str()
            .unwrap();
        let rows = if query.contains("#event.dataset], function=[count(as=events)") {
            json!({"result":[{"total":1000}]})
        } else if query.contains("groupBy(") {
            json!({"result":[]})
        } else if query.contains("fieldset()") {
            json!({"result":[{"field":"user"}]})
        } else if query.contains("count(field=\"#type\"") {
            let count = query.matches("as=c").count();
            let mut row = json!({"total":1000});
            for index in 0..count {
                let needle = format!("count(field=\"#type\", as=c{index})");
                row[format!("c{index}")] = json!(if query.contains(&needle) { 1000 } else { 0 });
            }
            json!({"result":[row]})
        } else {
            panic!("unexpected probe after tag batch: {query} ({reply})");
        };
        write(&answer_file, &rows);
        last_reply = reply;
    }
    assert_eq!(used, 3);
    assert!(read(&dir.state())["active_pack"].is_null());

    // Native execution also stops after exactly 3 searches.
    let mut r = within_the_sample(quick(
        &["demo"],
        json!({"kind_fields":kinds_req,"max_queries":32}),
    ));
    r.population_fields =
        serde_json::from_value(json!([{"source":{"repo":"demo"},"fields":["user"]}])).unwrap();
    let mut source = Source::live(&["user"]).w(&[("#type", 1000)]);
    let types: Vec<(&str, u64)> = vec![
        ("t1", 100),
        ("t2", 100),
        ("t3", 100),
        ("t4", 100),
        ("t5", 100),
        ("t6", 100),
        ("t7", 100),
        ("t8", 100),
        ("t9", 100),
        ("t10", 100),
    ];
    source = source.facet("#type", &types);
    let world = World::of(&[("demo", source)]);
    assert!(plan(&r, &world).is_err());
    // Feed the first 3 base+tag probes directly into native backend and verify stop at 3.
    let mut answers = BTreeMap::new();
    let mut first_three = Vec::new();
    while let Ok(pending) = discovery::frontier(&r, &answers) {
        if pending.is_empty() {
            break;
        }
        for probe in pending {
            answers.insert(discovery::probe_id(VIEW, &probe), world.rows(&r, &probe));
            first_three.push(probe);
        }
    }
    assert_eq!(first_three.len(), 3);
    let (emitted, result, _) = native(&r, &world, &first_three);
    assert_eq!(emitted.len(), 3);
    assert!(result.unwrap_err().message.contains(
        "Explicit population selections must include observed requested kind/value fields."
    ));
}

#[test]
fn coupled_maxima_and_extra_plain_kind_are_exact_and_witnessed() {
    // Full with explicit 22 fields (event.kind, custom.kind, 18 plain, #Vendor, #ecs.version):
    // 12 after a fallback, 13 with one or both kinds and a rare kind listed, 14 beside a listing
    // that stopped at its limit, and 27 with ten rare kinds, the value lists and a field of
    // earlier events only.
    let mut selected = vec!["event.kind".to_string(), "custom.kind".to_string()];
    selected.extend(plain("ord.", 18));
    selected.push("#Vendor".into());
    selected.push("#ecs.version".into());
    let mut r = request(
        &["demo"],
        json!({"kind_fields":["custom.kind"],"max_queries":12}),
    );
    r.population_fields =
        serde_json::from_value(json!([{"source":{"repo":"demo"},"fields":selected}])).unwrap();
    assert_eq!(estimate(&r), (5, 5, 27));
    let shown = discovery::initial_plan(&r).unwrap();
    assert_eq!(shown["searches"]["expected_high"], 27);
    assert_eq!(shown["searches"]["below_expected_high"], true);
    r.max_queries = 27;
    let shown = discovery::initial_plan(&r).unwrap();
    assert_eq!(shown["searches"]["below_expected_high"], false);

    // Path 1: sparse fallback (3 + 1 + 6 + 1 + 1 = 12).
    let mut fallback = Source::live(&[]).full(vec!["event.kind".into(), "custom.kind".into()]);
    fallback = fallback
        .w(&[
            ("#type", 10),
            ("#event.module", 10),
            ("#event.kind", 10),
            ("#event_simpleName", 10),
            ("event.kind", 10),
            ("custom.kind", 10),
        ])
        .facet("#type", &[("a", 10)])
        .facet("#event.module", &[("a", 10)])
        .facet("#event.kind", &[("a", 10)])
        .facet("#event_simpleName", &[("a", 10)])
        .facet("event.kind", &[("a", 10)])
        .facet("custom.kind", &[("a", 10)]);
    assert_eq!(searches(&r, &World::of(&[("demo", fallback)])), 12);

    // Path 2: recent listing names both plain kinds (3 + 6 + 1 + 2 + 1 = 13).
    let mut both = Source::live(&["event.kind", "custom.kind"])
        .a(&[
            ("#type", 10),
            ("#event.module", 10),
            ("#event.kind", 10),
            ("#event_simpleName", 10),
            ("event.kind", 10),
            ("custom.kind", 10),
        ])
        .facet("#type", &[("a", 10)])
        .facet("#event.module", &[("a", 10)])
        .facet("#event.kind", &[("a", 10)])
        .facet("#event_simpleName", &[("a", 10)])
        .facet("event.kind", &[("a", 10)])
        .facet("custom.kind", &[("a", 10)]);
    both.w.insert("#Vendor".into(), 1);
    both.w.insert("#ecs.version".into(), 1);
    assert_eq!(searches(&r, &World::of(&[("demo", both)])), 13);

    // Path 3: recent listing names 1 plain kind (3 + 5 + 1 + 3 + 1 = 13).
    let one = Source::live(&["event.kind"])
        .a(&[
            ("#type", 10),
            ("#event.module", 10),
            ("#event.kind", 10),
            ("#event_simpleName", 10),
            ("event.kind", 10),
        ])
        .facet("#type", &[("a", 10)])
        .facet("#event.module", &[("a", 10)])
        .facet("#event.kind", &[("a", 10)])
        .facet("#event_simpleName", &[("a", 10)])
        .facet("event.kind", &[("a", 10)]);
    assert_eq!(searches(&r, &World::of(&[("demo", one.clone())])), 13);

    // Path 4: a listing that stopped at its limit names 1 plain kind, and the requested one takes
    // its facet without being listed (3 + 6 + 1 + 3 + 1 = 14).
    let mut cut_off = one;
    cut_off.sample = plain("p", CUT_OFF - 1);
    cut_off.sample.push("event.kind".into());
    let world = World::of(&[("demo", cut_off.clone())]);
    assert_eq!(searches(&r, &world), 14);

    // Path 5: the same source has ten rare kinds, each with a listing of its own, and a field that
    // only earlier events have, with a value sample of its own. Its listing also names the fields
    // of the value lists (3 + 6 + 3 + 10 + 3 + 2 = 27).
    let rare: Vec<String> = (0..10).map(|index| format!("rare-{index}")).collect();
    let rare: Vec<(&str, u64)> = rare.iter().map(|kind| (kind.as_str(), 10)).collect();
    let mut cut_off = cut_off.facet("#type", &rare).w(&[("ord.0001", 10)]);
    cut_off.sample.splice(..3, strings(&VALUE_LISTS));
    assert_eq!(searches(&r, &World::of(&[("demo", cut_off)])), 27);

    // Capped automatic over a 15-minute window with `cap` custom tagged kinds:
    // mandatory same-window tags occupy slots and reuse the tag batch. Every tag positive fills
    // the cap with tags and takes no value sample; with the last tag absent an eligible field
    // takes its slot, at the same old cost plus the sample. The listing covers the whole
    // window, so a multi-valued kind takes no rare-kind listing.
    for (cap, expected_max) in [
        (1usize, 13u32),
        (2, 14),
        (19, 32),
        (20, 33),
        (21, 34),
        (40, 54),
    ] {
        let custom_tags: Vec<String> = (1..=cap).map(|i| format!("#custom.tag{i:02}")).collect();
        let r = within_the_sample(request(
            &["demo"],
            json!({"max_population_fields_per_source":cap,"kind_fields":custom_tags}),
        ));
        assert_eq!(estimate(&r).2, expected_max, "cap={cap}");
        let mut src = Source::live(&["event.kind", "event.action", "event.code", "event.type[0]"]);
        for tag in [
            "#type",
            "#event.module",
            "#event.kind",
            "#event_simpleName",
            "event.kind",
            "event.action",
            "event.code",
            "event.type[0]",
        ] {
            src.w.insert(tag.into(), 100);
        }
        for tag in &custom_tags {
            src.w.insert(tag.clone(), 100);
            src = src.facet(tag, &[("v1", 10)]);
        }
        let rare_vals: Vec<(String, u64)> = (1..=10).map(|i| (format!("r{i}"), 10)).collect();
        let rare_refs: Vec<(&str, u64)> = rare_vals.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        src = src
            .facet("#type", &rare_refs)
            .facet("#event.module", &[("m1", 10)])
            .facet("#event.kind", &[("k1", 10)])
            .facet("#event_simpleName", &[("s1", 10)])
            .facet("event.kind", &[("e1", 10)])
            .facet("event.action", &[("a1", 10)])
            .facet("event.code", &[("o1", 10)])
            .facet("event.type[0]", &[("t1", 10)]);
        src.rare = vec!["extra.plain".into()];
        let (probes, _, _) = witness(&r, &World::of(&[("demo", src.clone())]));
        assert_eq!(probes.len(), expected_max as usize - 1, "cap={cap}");
        assert_eq!(count(&probes, "kind-fieldset"), 0, "cap={cap}");
        assert_eq!(count(&probes, "value-sample"), 0, "cap={cap}");
        src.w.insert(custom_tags.last().unwrap().clone(), 0);
        let (probes, _, _) = witness(&r, &World::of(&[("demo", src)]));
        assert_eq!(probes.len(), expected_max as usize, "cap={cap}");
        assert_eq!(count(&probes, "value-sample"), 1, "cap={cap}");
    }

    // Over a split window, unlisted mandatory tags go to full-window population and reach 65 at
    // cap=40; with one tag absent a listed plain field takes its slot and its sample: 66.
    let custom_tags: Vec<String> = (1..=40).map(|i| format!("#custom.tag{i:02}")).collect();
    let split_40 = request(
        &["demo"],
        json!({"max_population_fields_per_source":40,"kind_fields":custom_tags}),
    );
    assert_eq!(estimate(&split_40).2, 66);
    let mut src = Source::live(&["event.kind", "event.action", "event.code", "event.type[0]"]);
    for tag in [
        "#type",
        "#event.module",
        "#event.kind",
        "#event_simpleName",
        "event.kind",
        "event.action",
        "event.code",
        "event.type[0]",
    ] {
        src.a.insert(tag.into(), 100);
        src.w.insert(tag.into(), 100);
    }
    for tag in &custom_tags {
        src.a.insert(tag.clone(), 100);
        src.w.insert(tag.clone(), 100);
        src = src.facet(tag, &[("v1", 10)]);
    }
    let rare_vals: Vec<(String, u64)> = (1..=10).map(|i| (format!("r{i}"), 10)).collect();
    let rare_refs: Vec<(&str, u64)> = rare_vals.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    src = src
        .facet("#type", &rare_refs)
        .facet("#event.module", &[("m1", 10)])
        .facet("#event.kind", &[("k1", 10)])
        .facet("#event_simpleName", &[("s1", 10)])
        .facet("event.kind", &[("e1", 10)])
        .facet("event.action", &[("a1", 10)])
        .facet("event.code", &[("o1", 10)])
        .facet("event.type[0]", &[("t1", 10)]);
    assert_eq!(
        searches(&split_40, &World::of(&[("demo", src.clone())])),
        65
    );
    let last = custom_tags.last().unwrap().clone();
    src.a.insert(last.clone(), 0);
    src.w.insert(last, 0);
    let (probes, _, _) = witness(&split_40, &World::of(&[("demo", src)]));
    assert_eq!(probes.len(), 66);
    let sample = probes.iter().find(|p| p.kind == "value-sample").unwrap();
    assert_eq!(sample.fields, ["event.action"]);

    // Quick with one additional plain kind activates at 26 and matches expected_high = 26: its
    // recent listing names both plain kinds and the fields of the value lists, and a rare kind
    // lists fields of its own.
    let r = quick(&["demo"], json!({"kind_fields":["custom.kind"]}));
    assert_eq!(estimate(&r).2, 26);
    let mut src = Source::live(&[
        "event.kind",
        "custom.kind",
        "event.action",
        "event.code",
        "event.type[0]",
    ]);
    src.rare = plain("r", 5);
    for tag in [
        "#type",
        "#event.module",
        "#event.kind",
        "#event_simpleName",
        "event.kind",
        "custom.kind",
        "event.action",
        "event.code",
        "event.type[0]",
    ] {
        src.a.insert(tag.into(), 100);
    }
    src = src
        .facet("#type", &rare_refs)
        .facet("#event.module", &[("m1", 10)])
        .facet("#event.kind", &[("k1", 10)])
        .facet("#event_simpleName", &[("s1", 10)])
        .facet("event.kind", &[("e1", 10)])
        .facet("custom.kind", &[("c1", 10)])
        .facet("event.action", &[("a1", 10)])
        .facet("event.code", &[("o1", 10)])
        .facet("event.type[0]", &[("t1", 10)]);
    assert_eq!(searches(&r, &World::of(&[("demo", src)])), 26);
}

#[test]
fn unbuildable_tag_query_is_refused_by_offline_plan_and_read_only_admission() {
    let dir = Temp::new();
    confirm(&dir, "sources-and-fields", &[json!({"repo":"demo"})]);
    let ids = source_ids(&dir);
    let (_, sibling) = unowned_paused_run(&dir, &[&ids[0]], 8);
    let before = Untouched::new(&dir, &sibling);

    let huge_tag = format!("#{}", "a".repeat(66_000));
    let mut r = within_the_sample(quick(
        &["demo"],
        json!({"max_queries":1,"kind_fields":[huge_tag]}),
    ));
    r.max_queries = 1;
    assert!(discovery::initial_plan(&r).is_err());

    let mut action = prepare_action(&[&ids[0]], SHORT_START, END, 1);
    action["kind_fields"] = json!([huge_tag]);
    let error = refused_with(&dir, &action, &[]);
    assert!(!error["message"].as_str().unwrap().is_empty(), "{error}");
    before.check(&dir, &sibling, "oversized tag query");
}

#[test]
fn field_named_events_uses_non_colliding_count_alias_for_facets() {
    let source = Source::live(&["events", "user"])
        .a(&[("events", 100), ("user", 100)])
        .w(&[("events", 100), ("user", 100)])
        .facet("events", &[("alpha", 12), ("beta", 5)])
        .values("events", &[("alpha", 12), ("beta", 5)]);

    // Searched value-facet on a field named `events` emits count(as=_count) and records its values.
    let value_only =
        within_the_sample(request(&["synthetic"], json!({"value_fields": ["events"]})));
    let (probes, pack, report) = witness(&value_only, &World::of(&[("synthetic", source.clone())]));
    let value_probe = probes.iter().find(|p| p.kind == "value-facet").unwrap();
    assert!(
        value_probe
            .query
            .contains("groupBy([\"events\"], function=count(as=_count), limit=max) | sort(_count, order=desc, limit=25)"),
        "{}",
        value_probe.query
    );
    let kept: Vec<&str> = sampled(&pack, &report, "events")
        .into_iter()
        .map(|(value, _)| value.as_str().unwrap())
        .collect();
    assert_eq!(kept, ["alpha", "beta"]);

    // Kind-reused facet on a field named `events` emits count(as=_count) on record-kind-facet and
    // reuses it for value_fields without a second search.
    let kind_and_value = within_the_sample(request(
        &["synthetic"],
        json!({"kind_fields": ["events"], "value_fields": ["events"]}),
    ));
    let (probes, pack, report) = witness(&kind_and_value, &World::of(&[("synthetic", source)]));
    assert_eq!(count(&probes, "value-facet"), 0);
    let kind_probe = probes
        .iter()
        .find(|p| p.kind == "record-kind-facet" && p.field.as_deref() == Some("events"))
        .unwrap();
    assert!(
        kind_probe
            .query
            .contains("groupBy([\"events\"], function=count(as=_count), limit=max) | sort(_count, order=desc, limit=50)"),
        "{}",
        kind_probe.query
    );
    let kept: Vec<&str> = sampled(&pack, &report, "events")
        .into_iter()
        .map(|(value, _)| value.as_str().unwrap())
        .collect();
    assert_eq!(kept, ["alpha", "beta"]);
}
