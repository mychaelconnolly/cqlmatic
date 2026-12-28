//! Batch inventory requests: several local review and parser actions in one all-or-nothing
//! transaction.
#[path = "support/cli.rs"]
mod cli_support;

use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const AT: &str = "2026-01-02T00:00:00Z";
const LOCAL_KINDS: [&str; 7] = [
    "bind-parser",
    "confirm-quiet-source",
    "exclude-parser",
    "import-parsers",
    "parser-not-applicable",
    "reconcile",
    "review-source",
];

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-inventory-batch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn environment() -> Value {
    json!({"cloud":"us1","tenant":"00000000000000000000000000000000","view":"search-all"})
}

fn send(dir: &Path, state: &Path, action: Value, flags: &[&str]) -> Output {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let request = dir.join(format!(
        "request-{}.json",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(
        &request,
        serde_json::to_vec(&json!({"schema_version":1,"action":action})).unwrap(),
    )
    .unwrap();
    cli_support::command_in(dir)
        .args(["env", "inventory", "--json", "--state"])
        .arg(state)
        .arg("--request")
        .arg(&request)
        .args(flags)
        .output()
        .unwrap()
}

fn call(dir: &Path, state: &Path, action: Value) -> Value {
    let output = send(dir, state, action, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn batch(actions: Vec<Value>) -> Value {
    json!({"kind":"batch","actions":actions})
}

fn review(source: &str, purpose: &str) -> Value {
    json!({"kind":"review-source","source_id":source,"purpose":purpose,
        "data_model":"Synthetic records","reviewed_at":AT,"evidence":"Synthetic review"})
}

fn bind(source: &str, parser: &(String, String)) -> Value {
    json!({"kind":"bind-parser","source_id":source,"parser_id":parser.0,"parser_sha256":parser.1,
        "reviewed_at":AT,"evidence":"Synthetic binding","semantics":[]})
}

fn not_applicable(source: &str) -> Value {
    json!({"kind":"parser-not-applicable","source_id":source,"reason":"platform-internal",
        "reviewed_at":AT,"evidence":"Synthetic internal source"})
}

fn exclude(parser: &(String, String)) -> Value {
    json!({"kind":"exclude-parser","parser_id":parser.0,"parser_sha256":parser.1,
        "reviewed_at":AT,"reason":"Synthetic exclusion"})
}

fn reconcile() -> Value {
    json!({"kind":"reconcile","reviewed_at":AT})
}

struct Fixture {
    dir: Temp,
    state: PathBuf,
    sources: Vec<String>,
    /// Exact parser IDs and snapshot digests; the last parser has a line that needs review.
    parsers: Vec<(String, String)>,
    import: Value,
}

fn source_ids(reply: &Value) -> Vec<String> {
    reply["status"]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|source| source["source_id"].as_str().unwrap().to_owned())
        .collect()
}

fn parser_inputs(dir: &Path, count: usize) -> (Value, Vec<(String, String)>) {
    let mut details = Vec::new();
    let mut parsers = Vec::new();
    for index in 0..count {
        let id = format!("synthetic-parser-{index:02}");
        let script = if index + 1 == count {
            "items[] := split(raw, by=\",\")".to_owned()
        } else {
            format!("event.kind := \"event-{index:02}\"")
        };
        let file = dir.join(format!("{id}.json"));
        fs::write(
            &file,
            serde_json::to_vec(&json!({"resources":[{"id":id,"name":id,"script":script,
                "fields_to_tag":["event.kind"]}]}))
            .unwrap(),
        )
        .unwrap();
        parsers.push((id.clone(), cqlmatic::sha256_hex(&fs::read(&file).unwrap())));
        details.push(json!({"parser_id":id,"result_file":file}));
    }
    let page = dir.join("catalog.json");
    let entries: Vec<Value> = parsers
        .iter()
        .map(|(id, _)| json!({"ID":id,"Name":id}))
        .collect();
    fs::write(
        &page,
        serde_json::to_vec(&json!({"resources":entries,
            "meta":{"pagination":{"offset":0,"limit":100,"total":count}}}))
        .unwrap(),
    )
    .unwrap();
    (
        json!({"kind":"import-parsers","pages":[{"offset":0,"limit":100,"result_file":page}],
            "details":details,"retrieved_at":AT}),
        parsers,
    )
}

/// A confirmed Full inventory with `sources` selected sources and saved (not imported) parsers.
fn fixture(sources: usize, parsers: usize) -> Fixture {
    let dir = Temp::new();
    let state = dir.0.join("workflow").join("state.json");
    call(
        &dir.0,
        &state,
        json!({"kind":"set-discovery-mode","mode":"full"}),
    );
    let expected: Vec<Value> = (0..sources)
        .map(|i| json!({"repo":format!("synthetic-repo-{i:02}"),"type":format!("synthetic-type-{i:02}")}))
        .collect();
    let confirmed = call(
        &dir.0,
        &state,
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources",
            "context":"Synthetic batch target","expected_sources":expected}),
    );
    let (import, parsers) = parser_inputs(&dir.0, parsers);
    Fixture {
        sources: source_ids(&confirmed),
        dir,
        state,
        parsers,
        import,
    }
}

#[test]
fn a_parser_digest_in_capital_letters_names_the_same_parser() {
    let mut fixture = fixture(2, 3);
    for (_, digest) in &mut fixture.parsers {
        digest.make_ascii_uppercase();
    }
    let Fixture {
        dir,
        state,
        sources,
        parsers,
        import,
    } = &fixture;
    call(&dir.0, state, import.clone());
    let flagged = &parsers[2];
    call(&dir.0, state, bind(&sources[0], flagged));
    let lines = json!({"kind":"inspect-parser-lines","parser_id":flagged.0,
        "parser_sha256":flagged.1,"source_id":sources[0]});
    let page = call(&dir.0, state, lines);
    let line = &page["action"]["items"][0]["line"];
    let reviewed = call(
        &dir.0,
        state,
        json!({"kind":"review-parser-lines","source_id":sources[0],"parser_id":flagged.0,
            "parser_sha256":flagged.1,"reviewed_at":AT,"groups":[{"lines":[line],
            "interpretation":"Splits the raw text","evidence":"Synthetic review"}]}),
    );
    assert_eq!(reviewed["action"]["parser_status"], "done", "{reviewed}");
    call(&dir.0, state, exclude(&parsers[1]));
    let saved = call(
        &dir.0,
        state,
        batch(vec![bind(&sources[1], &parsers[0]), exclude(&parsers[1])]),
    );
    assert_ne!(saved["action"]["commit"], "failed", "{saved}");
    let saved = read(state);
    for source in saved["sources"].as_array().unwrap() {
        let digest = source["binding"]["parser_sha256"].as_str().unwrap();
        assert_eq!(digest, digest.to_ascii_lowercase(), "{source}");
    }
}

/// A Full inventory whose one source has a completed measurement run and pending field work
/// that only source review and a parser decision can complete.
fn measured_fixture() -> Fixture {
    let dir = Temp::new();
    let state = dir.0.join("workflow").join("state.json");
    let inventory = |action| call(&dir.0, &state, action);
    inventory(json!({"kind":"set-discovery-mode","mode":"full"}));
    let confirmed = inventory(
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources",
            "context":"Synthetic batch target","expected_sources":[{"type":"synthetic"}]}),
    );
    inventory(
        json!({"kind":"record-inventory-hints","environment":environment(),
        "hints":[{"source":{"type":"synthetic"},"fields":["user"]}]}),
    );
    let mut progress = inventory(
        json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z",
        "end":AT,"max_queries":40,"max_seconds":3600}),
    );
    let mut answers = 0;
    while progress["action"]["relay"]["status"] == "needs-probes" {
        let run = progress["action"]["run_index"].clone();
        for probe in progress["action"]["relay"]["probes"]
            .as_array()
            .unwrap()
            .clone()
        {
            let rows = match probe["kind"].as_str().unwrap() {
                "volume" => json!([{"events":10}]),
                "fieldset" => json!([{"field":"user"}]),
                "volume-dataset" => json!([{"total":10}]),
                "tag-detect" => json!([{"events":0}]),
                "tag-batch" => {
                    let mut row = json!({"total":10});
                    for i in 0..probe["fields"].as_array().unwrap().len() {
                        row[format!("c{i}")] = json!(0);
                    }
                    json!([row])
                }
                "population" => {
                    let mut row = json!({"total":10});
                    for index in 0..probe["fields"].as_array().unwrap().len() {
                        row[format!("c{index}")] = json!(10);
                    }
                    json!([row])
                }
                "value-sample" => json!([]),
                kind => panic!("unexpected probe {kind}"),
            };
            answers += 1;
            assert!(answers < 40, "relay did not finish");
            let file = dir.0.join(format!("answer-{answers}.json"));
            fs::write(&file, serde_json::to_vec(&json!({"result":rows})).unwrap()).unwrap();
            inventory(
                json!({"kind":"dispatch-discovery","run_index":run,"probe_id":probe["probe_id"]}),
            );
            progress = inventory(json!({"kind":"discovery-step","run_index":run,
                "answers":[{"probe_id":probe["probe_id"],"result_file":file}]}));
        }
    }
    assert_eq!(progress["action"]["relay"]["status"], "complete");
    assert_eq!(
        read(&state)["pending_inventory"][0]["resolution"],
        Value::Null
    );
    let (import, parsers) = parser_inputs(&dir.0, 3);
    Fixture {
        sources: source_ids(&confirmed),
        dir,
        state,
        parsers,
        import,
    }
}

fn outcomes(reply: &Value) -> Vec<String> {
    let results = reply["action"]["results"].as_array().unwrap();
    for (index, result) in results.iter().enumerate() {
        assert_eq!(result["index"], index, "{reply}");
    }
    results
        .iter()
        .map(|result| result["outcome"].as_str().unwrap().to_owned())
        .collect()
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
}

/// A described map is saved in a new folder, at the time of its reconcile.
fn without_place(pack: &mut Value) -> bool {
    let described = pack.is_object() && pack["discovery_run"].is_null();
    if described {
        pack["path"].take();
        pack["imported_at"].take();
    }
    described
}

fn without_updated_at(mut state: Value) -> Value {
    state.as_object_mut().unwrap().remove("updated_at");
    without_place(&mut state["active_pack"]);
    let packs = state["packs"].as_array_mut().unwrap();
    let described = packs.iter_mut().map(without_place).filter(|&d| d).count();
    // The fingerprint covers the place too.
    if described > 0 && !state["reconciled_evidence_sha256"].is_null() {
        state["reconciled_evidence_sha256"] = json!("current");
    }
    state
}

fn status(state: &Path) -> Value {
    let output = cli_support::isolated_command()
        .args(["status", "--json", "--state"])
        .arg(state)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let mut value: Value = serde_json::from_slice(&output.stdout).unwrap();
    // The two equivalent commits have different wall times.
    let capture = &mut value["capture"];
    let tally_path = capture
        .as_object_mut()
        .unwrap()
        .remove("tally_path")
        .unwrap();
    assert_eq!(
        Path::new(tally_path.as_str().unwrap()),
        state
            .with_file_name(format!(
                "{}.captures",
                state.file_name().unwrap().to_str().unwrap()
            ))
            .join("tally.json")
    );
    let timestamp = capture["last_committed_snapshot"]
        .as_object_mut()
        .unwrap()
        .remove("updated_at")
        .unwrap();
    capture["note"] = Value::String(
        capture["note"]
            .as_str()
            .unwrap()
            .replace(timestamp.as_str().unwrap(), "<commit time>"),
    );
    without_place(&mut value["active_pack"]);
    value
}

#[test]
fn inventory_schema_offers_a_batch_of_exactly_the_seven_local_actions() {
    let output = cli_support::isolated_command()
        .args(["--schema", "inventory"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let schema: Value = serde_json::from_slice(&output.stdout).unwrap();
    let defs = &schema["$defs"];
    let variant = defs["InventoryAction"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variant| variant["properties"]["kind"]["const"] == "batch")
        .expect("the request schema offers kind batch");
    let actions = &variant["properties"]["actions"];
    assert_eq!(actions["minItems"], 1);
    assert_eq!(actions["maxItems"], 32);
    let item = actions["items"]["$ref"]
        .as_str()
        .unwrap()
        .strip_prefix("#/$defs/")
        .unwrap();
    let mut kinds: Vec<&str> = defs[item]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .map(|variant| variant["properties"]["kind"]["const"].as_str().unwrap())
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, LOCAL_KINDS);
}

#[test]
fn malformed_batches_are_refused_before_any_item_is_applied() {
    let f = fixture(2, 0);
    // The well-formed control: the same kind of item in a batch is accepted.
    let accepted = call(
        &f.dir.0,
        &f.state,
        batch(vec![review(&f.sources[0], "Accepted")]),
    );
    assert_eq!(accepted["action"]["commit"], "committed");
    let before = fs::read(&f.state).unwrap();
    let mut unknown_field = review(&f.sources[1], "Unknown nested field");
    unknown_field["synthetic_extra"] = json!(true);
    let cases = [
        (
            batch(vec![reconcile(), review(&f.sources[1], "After reconcile")]),
            Some("Batch item 0 is reconcile"),
        ),
        (
            batch(vec![
                review(&f.sources[1], "First"),
                reconcile(),
                reconcile(),
            ]),
            Some("Batch item 1 is reconcile"),
        ),
        (
            batch(vec![
                json!({"kind":"import-pack","pack_file":"synthetic-pack.json"}),
            ]),
            None,
        ),
        (batch(vec![json!({"kind":"next-probe"})]), None),
        (batch(vec![batch(vec![reconcile()])]), None),
        (batch(vec![unknown_field]), None),
        (batch(vec![]), Some("A batch holds 1 to 32 actions")),
        (
            batch(
                (0..33)
                    .map(|i| review(&f.sources[0], &format!("Item {i}")))
                    .collect(),
            ),
            Some("A batch holds 1 to 32 actions"),
        ),
    ];
    for (action, message) in cases {
        let output = send(&f.dir.0, &f.state, action, &[]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(diagnostic["code"], "INVENTORY_INPUT", "{diagnostic}");
        if let Some(message) = message {
            assert!(
                diagnostic["message"].as_str().unwrap().contains(message),
                "{diagnostic}"
            );
        }
        assert_eq!(fs::read(&f.state).unwrap(), before);
    }
}

#[test]
fn a_failed_item_rolls_back_the_whole_batch() {
    let f = fixture(5, 2);
    call(&f.dir.0, &f.state, f.import.clone());
    let before = fs::read(&f.state).unwrap();
    let mut wrong_digest = bind(&f.sources[2], &f.parsers[0]);
    wrong_digest["parser_sha256"] = json!("0".repeat(64));
    let output = send(
        &f.dir.0,
        &f.state,
        batch(vec![
            review(&f.sources[0], "First"),
            review(&f.sources[1], "Second"),
            wrong_digest,
            review(&f.sources[3], "Fourth"),
            not_applicable(&f.sources[4]),
        ]),
        &[],
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let reply = stdout_json(&output);
    assert_eq!(reply["action"]["kind"], "batch");
    assert_eq!(reply["action"]["commit"], "rolled-back");
    assert_eq!(
        outcomes(&reply),
        ["rolled-back", "rolled-back", "failed", "skipped", "skipped"]
    );
    let diagnostic = &reply["action"]["results"][2]["diagnostic"];
    assert_eq!(diagnostic["code"], "INVENTORY_EVIDENCE");
    assert!(
        diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("exact saved parser"),
        "{diagnostic}"
    );
    assert_eq!(fs::read(&f.state).unwrap(), before);
    // The reply describes what is saved: nothing from the batch.
    assert_eq!(
        reply["state"],
        json!(std::path::absolute(&f.state).unwrap())
    );
    for source in reply["status"]["sources"].as_array().unwrap() {
        assert!(source["review"].is_null(), "{source}");
        assert!(source["binding"].is_null(), "{source}");
    }
    let leftovers: Vec<_> = fs::read_dir(f.state.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // Nothing was saved, so the corrected batch can be sent again whole.
    let corrected = call(
        &f.dir.0,
        &f.state,
        batch(vec![
            review(&f.sources[0], "First"),
            review(&f.sources[1], "Second"),
            bind(&f.sources[2], &f.parsers[0]),
            review(&f.sources[3], "Fourth"),
            not_applicable(&f.sources[4]),
        ]),
    );
    assert_eq!(corrected["action"]["commit"], "committed");
    assert_eq!(outcomes(&corrected), ["applied"; 5]);
}

#[cfg(unix)]
#[test]
fn a_write_failure_before_the_replacement_rolls_back_every_item() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture(2, 0);
    let before = fs::read(&f.state).unwrap();
    let workflow = f.state.parent().unwrap().to_path_buf();
    let mode = |mode| fs::set_permissions(&workflow, fs::Permissions::from_mode(mode)).unwrap();
    // The lock file exists, so only creating the new state file fails.
    mode(0o500);
    if fs::write(workflow.join("probe.tmp"), b"").is_ok() {
        mode(0o700);
        eprintln!("skipped: this account can write a directory without write permission");
        return;
    }
    let full = send(
        &f.dir.0,
        &f.state,
        batch(vec![
            review(&f.sources[0], "Not saved"),
            not_applicable(&f.sources[1]),
        ]),
        &[],
    );
    let brief = send(
        &f.dir.0,
        &f.state,
        batch(vec![review(&f.sources[0], "Not saved")]),
        &["--brief"],
    );
    mode(0o700);
    for output in [&full, &brief] {
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let reply = stdout_json(output);
        assert_eq!(reply["action"]["commit"], "rolled-back");
        assert!(
            outcomes(&reply)
                .iter()
                .all(|outcome| outcome == "rolled-back")
        );
        assert_eq!(reply["action"]["diagnostic"]["code"], "LOCAL_IO");
    }
    assert!(
        stdout_json(&full)["status"]["sources"]
            .as_array()
            .unwrap()
            .iter()
            .all(|source| source["review"].is_null())
    );
    assert_eq!(fs::read(&f.state).unwrap(), before);
}

#[test]
fn an_invalid_item_fails_at_its_own_index_even_when_a_later_item_replaces_it() {
    let f = fixture(1, 0);
    let before = fs::read(&f.state).unwrap();
    let mut invalid = review(&f.sources[0], "Invalid date");
    invalid["reviewed_at"] = json!("not a timestamp");
    let output = send(
        &f.dir.0,
        &f.state,
        batch(vec![invalid, review(&f.sources[0], "Valid replacement")]),
        &[],
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let reply = stdout_json(&output);
    assert_eq!(reply["action"]["commit"], "rolled-back");
    assert_eq!(outcomes(&reply), ["failed", "skipped"]);
    assert_eq!(fs::read(&f.state).unwrap(), before);
}

#[test]
fn a_held_writer_refuses_the_batch_at_once() {
    let f = fixture(1, 0);
    let before = fs::read(&f.state).unwrap();
    let writer = cqlmatic::storage::Writer::acquire(&f.state).unwrap();
    let started = Instant::now();
    let output = send(
        &f.dir.0,
        &f.state,
        batch(vec![review(&f.sources[0], "Busy")]),
        &[],
    );
    let elapsed = started.elapsed();
    drop(writer);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], "PACK_BUSY");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    assert_eq!(fs::read(&f.state).unwrap(), before);
}

#[test]
fn a_successful_batch_commits_every_item_and_a_replay_changes_nothing() {
    let f = fixture(3, 3);
    let actions = vec![
        f.import.clone(),
        review(&f.sources[0], "Reviewed in a batch"),
        bind(&f.sources[0], &f.parsers[0]),
        exclude(&f.parsers[1]),
        not_applicable(&f.sources[1]),
        reconcile(),
    ];
    let reply = call(&f.dir.0, &f.state, batch(actions.clone()));
    assert_eq!(reply["action"]["kind"], "batch");
    assert_eq!(reply["action"]["commit"], "committed");
    assert_eq!(outcomes(&reply), ["applied"; 6]);
    assert_eq!(
        reply["state"],
        json!(std::path::absolute(&f.state).unwrap())
    );
    let saved = read(&f.state);
    let source = |id: &String| {
        saved["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["id"] == json!(id))
            .unwrap()
            .clone()
    };
    assert_eq!(
        source(&f.sources[0])["review"]["purpose"],
        "Reviewed in a batch"
    );
    assert_eq!(
        source(&f.sources[0])["binding"]["parser_id"],
        json!(f.parsers[0].0)
    );
    assert_eq!(
        source(&f.sources[1])["binding"]["reason"],
        "platform-internal"
    );
    assert_eq!(
        saved["parser_exclusions"][0]["parser_id"],
        json!(f.parsers[1].0)
    );
    assert_eq!(saved["parsers"].as_array().unwrap().len(), 3);
    assert_eq!(saved["reconciled_at"], AT);
    assert_eq!(reply["status"]["reconciliation"], "done");

    let committed = fs::read(&f.state).unwrap();
    let replay = call(&f.dir.0, &f.state, batch(actions));
    assert_eq!(replay["action"]["commit"], "unchanged");
    assert_eq!(outcomes(&replay), ["applied"; 6]);
    assert_eq!(fs::read(&f.state).unwrap(), committed);
}

#[test]
fn brief_batch_replies_with_32_items_stay_within_4096_bytes() {
    let f = fixture(12, 0);
    let marker = "synthetic-input-marker";
    let reviews: Vec<Value> = (0..32)
        .map(|i| review(&f.sources[i % 12], &format!("{marker} {i}")))
        .collect();
    let brief = |action, code| {
        let output = send(&f.dir.0, &f.state, action, &["--brief"]);
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert!(output.stdout.len() <= 4096, "{}", output.stdout.len());
        assert_eq!(output.stdout.last(), Some(&b'\n'));
        let text = String::from_utf8(output.stdout.clone()).unwrap();
        assert!(!text.contains(marker), "{text}");
        assert!(!text.contains("env:repo:"), "{text}");
        stdout_json(&output)
    };

    let mut failing = reviews.clone();
    failing[31]["source_id"] = json!("env:repo:0000000000000000");
    let refused = brief(batch(failing), 2);
    let action = &refused["action"];
    assert_eq!(action["kind"], "batch");
    assert_eq!(action["commit"], "rolled-back");
    let mut expected = vec!["rolled-back"; 31];
    expected.push("failed");
    assert_eq!(outcomes(&refused), expected);
    assert_eq!(action["counts"], json!({"rolled-back":31,"failed":1}));
    assert_eq!(action["diagnostic"]["index"], 31);
    assert_eq!(action["diagnostic"]["code"], "INVENTORY_EVIDENCE");
    assert!(action["diagnostic"]["message"].is_string());

    let applied = brief(batch(reviews.clone()), 0);
    assert_eq!(applied["action"]["commit"], "committed");
    assert_eq!(outcomes(&applied), ["applied"; 32]);
    assert_eq!(applied["action"]["counts"], json!({"applied":32}));
    assert!(applied["action"]["diagnostic"].is_null());

    let summary = send(&f.dir.0, &f.state, batch(reviews), &["--summary"]);
    assert!(summary.status.success(), "{summary:?}");
    let summary = stdout_json(&summary);
    assert_eq!(summary["summary"], true);
    assert_eq!(summary["action"]["commit"], "unchanged");
    assert_eq!(outcomes(&summary), ["applied"; 32]);
}

#[cfg(unix)]
#[test]
fn unconfirmed_durability_after_the_replacement_is_reported_as_visible() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture(2, 0);
    let workflow = f.state.parent().unwrap().to_path_buf();
    let lock = |mode| fs::set_permissions(&workflow, fs::Permissions::from_mode(mode)).unwrap();
    // Without read access the directory cannot be opened to sync it after the rename.
    lock(0o300);
    if fs::read_dir(&workflow).is_ok() {
        lock(0o700);
        eprintln!("skipped: this account can read a directory without read permission");
        return;
    }
    let full = send(
        &f.dir.0,
        &f.state,
        batch(vec![
            review(&f.sources[0], "Visible"),
            not_applicable(&f.sources[1]),
        ]),
        &[],
    );
    let brief = send(
        &f.dir.0,
        &f.state,
        batch(vec![review(&f.sources[1], "Visible in brief")]),
        &["--brief"],
    );
    lock(0o700);
    for output in [&full, &brief] {
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let reply = stdout_json(output);
        assert_eq!(reply["action"]["commit"], "visible-durability-unconfirmed");
        assert!(outcomes(&reply).iter().all(|outcome| outcome == "applied"));
        assert_eq!(reply["action"]["diagnostic"]["code"], "PACK_DURABILITY");
    }
    let saved = read(&f.state);
    let purposes: Vec<_> = saved["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|source| source["review"]["purpose"].clone())
        .collect();
    assert!(purposes.contains(&json!("Visible")), "{purposes:?}");
    assert!(
        purposes.contains(&json!("Visible in brief")),
        "{purposes:?}"
    );
}

#[test]
fn a_mixed_batch_leaves_the_same_state_and_status_as_single_actions() {
    let f = measured_fixture();
    let source = &f.sources[0];
    let actions = vec![
        f.import.clone(),
        review(source, "Synthetic measured source"),
        exclude(&f.parsers[0]),
        exclude(&f.parsers[1]),
        not_applicable(source),
        reconcile(),
    ];
    // Discovery checkpoints belong to the original inventory path.
    let initial = fs::read(&f.state).unwrap();
    for action in actions.clone() {
        call(&f.dir.0, &f.state, action);
    }
    let singly = read(&f.state);
    let single_status = status(&f.state);
    assert_eq!(
        singly["pending_inventory"][0]["resolution"]["kind"],
        "inventoried"
    );
    fs::write(&f.state, initial).unwrap();
    let reply = call(&f.dir.0, &f.state, batch(actions));
    assert_eq!(reply["action"]["commit"], "committed");
    assert_eq!(
        without_updated_at(read(&f.state)),
        without_updated_at(singly)
    );
    assert_eq!(status(&f.state), single_status);
}

#[test]
fn pending_work_is_judged_against_the_final_result_of_the_batch() {
    let f = measured_fixture();
    let source = &f.sources[0];
    // Not applicable completes the source; the later binding to a parser with an unreviewed
    // line reopens it. Sent singly, the work is completed in between and stays completed.
    let actions = vec![
        f.import.clone(),
        review(source, "Synthetic measured source"),
        not_applicable(source),
        bind(source, &f.parsers[2]),
    ];
    let batched = f.state.with_file_name("batched.json");
    fs::copy(&f.state, &batched).unwrap();
    for action in actions.clone() {
        call(&f.dir.0, &f.state, action);
    }
    call(&f.dir.0, &batched, batch(actions));
    assert_eq!(
        read(&f.state)["pending_inventory"][0]["resolution"]["kind"],
        "inventoried"
    );
    assert_eq!(
        read(&batched)["pending_inventory"][0]["resolution"],
        Value::Null
    );
    assert_eq!(status(&batched)["sources"][0]["status"], "review");
}

/// A Full inventory with 12 sources whose status carries four notices at once: an unresolved
/// refresh, a recorded unfinished discovery run, an overdue refresh reminder and pending work.
fn noticed_fixture() -> Fixture {
    let dir = Temp::new();
    let state = dir.0.join("workflow").join("state.json");
    let inventory = |action| call(&dir.0, &state, action);
    let file = |name: &str, value: Value| {
        let path = dir.0.join(name);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        path
    };
    inventory(json!({"kind":"set-discovery-mode","mode":"full"}));
    let expected: Vec<Value> = (0..12)
        .map(|i| json!({"repo":format!("synthetic-repo-{i:02}"),"type":format!("synthetic-type-{i:02}")}))
        .collect();
    let confirmed = inventory(
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources",
            "context":"Synthetic notice target","expected_sources":expected}),
    );
    let sources = source_ids(&confirmed);
    let hints: Vec<Value> = expected[..6]
        .iter()
        .map(|source| json!({"source":source,"fields":["user"]}))
        .collect();
    inventory(json!({"kind":"record-inventory-hints","environment":environment(),"hints":hints}));
    // Three queries pass admission for one Full source but cannot also count an observed field.
    let mut step = inventory(
        json!({"kind":"prepare-discovery","start":"2026-01-01T00:00:00Z","end":AT,
            "source_ids":[sources[0]],"max_queries":3,"max_seconds":3600}),
    );
    let mut answers = 0;
    while step["action"]["relay"]["status"] == "needs-probes" {
        let probe = step["action"]["relay"]["probes"][0].clone();
        let rows = match probe["kind"].as_str().unwrap() {
            "volume" => json!([{"events":10}]),
            "volume-dataset" => json!([{"total":10}]),
            "fieldset" => json!([{"field":"user"}]),
            "tag-batch" => {
                let mut row = json!({"total":10});
                for i in 0..probe["fields"].as_array().unwrap().len() {
                    row[format!("c{i}")] = json!(0);
                }
                json!([row])
            }
            kind => panic!("unexpected probe {kind}"),
        };
        answers += 1;
        assert!(answers <= 3);
        let answer = file(&format!("answer-{answers}.json"), json!({"result":rows}));
        inventory(json!({"kind":"dispatch-discovery","run_index":0,"probe_id":probe["probe_id"]}));
        step = inventory(json!({"kind":"discovery-step","run_index":0,
            "answers":[{"probe_id":probe["probe_id"],"result_file":answer}]}));
    }
    assert_eq!(step["status"]["discovery_runs"][0]["status"], "failed");
    let host = file(
        "host.json",
        json!({"schema_version":1,"environment":environment(),"session_id":"synthetic-session",
            "verified_at":AT,"mechanism":"provider-enforced-search-lifetime","max_search_seconds":300,
            "capability_reference":"Synthetic capability","verification_evidence":"Synthetic evidence"}),
    );
    let attempt = inventory(
        json!({"kind":"prepare-refresh","session_id":"synthetic-session",
        "host_evidence_file":host,"automatic":false}),
    )["action"]["attempt_id"]
        .clone();
    let dispatched = inventory(
        json!({"kind":"dispatch-refresh","attempt_id":attempt,"session_id":"synthetic-session"}),
    );
    let settlement = file(
        "settlement.json",
        json!({"schema_version":1,"attempt_id":attempt,"environment":environment(),
            "session_id":"synthetic-session","arguments":dispatched["action"]["arguments"],
            "termination":"unresolved",
            "recorded_at":read(&state)["refresh_attempts"][0]["dispatched_at"],
            "evidence":"Synthetic lost response"}),
    );
    inventory(json!({"kind":"settle-refresh","attempt_id":attempt,"evidence_file":settlement}));
    // Age the target so the 30-day refresh reminder is due.
    let mut saved = read(&state);
    saved["target"]["confirmed_at"] = json!(AT);
    saved["refresh_reminder"]["baseline_at"] = json!(AT);
    fs::write(&state, serde_json::to_vec_pretty(&saved).unwrap()).unwrap();
    let (import, parsers) = parser_inputs(&dir.0, 0);
    Fixture {
        sources,
        dir,
        state,
        parsers,
        import,
    }
}

fn notice_codes(status: &Value) -> Vec<String> {
    status["notices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|notice| notice["code"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn brief_batch_replies_fit_under_every_notice_for_every_outcome() {
    let f = noticed_fixture();
    let notices = [
        "REFRESH_SETTLEMENT_REQUIRED",
        "DISCOVERY_UNFINISHED_RECORDED",
        "INVENTORY_REFRESH_DUE",
        "INVENTORY_WORK_PENDING",
    ];
    let output = cli_support::isolated_command()
        .args(["status", "--json", "--brief", "--state"])
        .arg(&f.state)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(notice_codes(&stdout_json(&output)), notices);
    let marker = "synthetic-input-marker";
    let reviews = |suffix: &str| -> Vec<Value> {
        (0..32)
            .map(|i| review(&f.sources[i % 12], &format!("{marker} {suffix} {i}")))
            .collect()
    };
    let purposes = || -> Vec<Value> {
        read(&f.state)["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|source| source["review"]["purpose"].clone())
            .collect()
    };
    let brief = |action, code, commit: &str| {
        let output = send(&f.dir.0, &f.state, action, &["--brief"]);
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert!(output.stdout.len() <= 4096, "{}", output.stdout.len());
        assert_eq!(output.stdout.last(), Some(&b'\n'));
        let text = String::from_utf8(output.stdout.clone()).unwrap();
        let dir_name = f.dir.0.file_name().unwrap().to_str().unwrap();
        for private in [
            marker,
            f.dir.0.to_str().unwrap(),
            dir_name,
            "0000000000000000",
        ] {
            assert!(!text.contains(private), "{private}: {text}");
        }
        for source in &f.sources {
            assert!(!text.contains(source.as_str()), "{source}: {text}");
        }
        let reply = stdout_json(&output);
        assert_eq!(reply["action"]["commit"], commit, "{reply}");
        assert_eq!(outcomes(&reply).len(), 32);
        assert_eq!(notice_codes(&reply["status"]), notices);
        for notice in reply["status"]["notices"].as_array().unwrap() {
            assert!(notice["severity"].is_string(), "{notice}");
        }
        reply
    };
    let before = fs::read(&f.state).unwrap();
    for index in [0, 31] {
        let mut failing = reviews("first");
        failing[index]["source_id"] = json!("env:repo:0000000000000000");
        let reply = brief(batch(failing), 2, "rolled-back");
        assert_eq!(reply["action"]["diagnostic"]["index"], index);
        assert_eq!(outcomes(&reply)[index], "failed");
        assert_eq!(fs::read(&f.state).unwrap(), before);
    }
    brief(batch(reviews("first")), 0, "committed");
    assert!(purposes().contains(&json!(format!("{marker} first 31"))));
    let committed = fs::read(&f.state).unwrap();
    brief(batch(reviews("first")), 0, "unchanged");
    assert_eq!(fs::read(&f.state).unwrap(), committed);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let workflow = f.state.parent().unwrap().to_path_buf();
        let mode = |mode| fs::set_permissions(&workflow, fs::Permissions::from_mode(mode)).unwrap();
        mode(0o500);
        if fs::write(workflow.join("probe.tmp"), b"").is_ok() {
            mode(0o700);
            eprintln!("skipped: this account can write a directory without write permission");
            return;
        }
        let reply = brief(batch(reviews("second")), 2, "rolled-back");
        mode(0o700);
        assert_eq!(reply["action"]["diagnostic"]["code"], "LOCAL_IO");
        assert_eq!(fs::read(&f.state).unwrap(), committed);
        mode(0o300);
        let reply = brief(
            batch(reviews("second")),
            2,
            "visible-durability-unconfirmed",
        );
        mode(0o700);
        assert_eq!(reply["action"]["diagnostic"]["code"], "PACK_DURABILITY");
        assert!(purposes().contains(&json!(format!("{marker} second 31"))));
    }
}

#[test]
fn malformed_batch_shapes_create_nothing_and_are_not_refused_as_busy() {
    let f = fixture(1, 0);
    let shapes = [
        batch(vec![]),
        batch(
            (0..33)
                .map(|i| review(&f.sources[0], &format!("Item {i}")))
                .collect(),
        ),
        batch(vec![reconcile(), review(&f.sources[0], "After reconcile")]),
        batch(vec![
            review(&f.sources[0], "First"),
            reconcile(),
            reconcile(),
        ]),
    ];
    let refused = |state: &Path, action: &Value| {
        let output = send(&f.dir.0, state, action.clone(), &[]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(diagnostic["code"], "INVENTORY_INPUT", "{diagnostic}");
    };
    let absent = f.dir.0.join("absent").join("state.json");
    for action in &shapes {
        refused(&absent, action);
        assert!(!absent.parent().unwrap().exists(), "{action}");
    }
    let before = fs::read(&f.state).unwrap();
    let writer = cqlmatic::storage::Writer::acquire(&f.state).unwrap();
    for action in &shapes {
        refused(&f.state, action);
    }
    drop(writer);
    assert_eq!(fs::read(&f.state).unwrap(), before);
}

#[test]
fn missing_run_evidence_neither_hides_an_invalid_item_nor_drops_the_batch_reply() {
    let f = measured_fixture();
    let source = &f.sources[0];
    let receipt = read(&f.state)["discovery_runs"][0]["receipt_path"]
        .as_str()
        .unwrap()
        .to_owned();
    fs::remove_file(&receipt).unwrap();
    let before = fs::read(&f.state).unwrap();
    // The invalid first item is reported at its own index, as the single action reports it.
    let invalid = review(source, "");
    let single = send(&f.dir.0, &f.state, invalid.clone(), &[]);
    assert_eq!(single.status.code(), Some(2), "{single:?}");
    let single: Value = serde_json::from_slice(&single.stderr).unwrap();
    let output = send(
        &f.dir.0,
        &f.state,
        batch(vec![invalid, review(source, "Valid")]),
        &[],
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let reply = stdout_json(&output);
    assert_eq!(reply["action"]["commit"], "rolled-back");
    assert_eq!(outcomes(&reply), ["failed", "skipped"]);
    assert_eq!(
        reply["action"]["results"][0]["diagnostic"]["code"],
        single["code"]
    );
    assert_eq!(single["code"], "INVENTORY_EVIDENCE");
    // Valid items whose completed-run evidence cannot be read: the batch reply says so.
    for flags in [&[][..], &["--brief"]] {
        let output = send(
            &f.dir.0,
            &f.state,
            batch(vec![review(source, "Valid"), reconcile()]),
            flags,
        );
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let reply = stdout_json(&output);
        assert_eq!(reply["action"]["commit"], "rolled-back");
        assert_eq!(outcomes(&reply), ["rolled-back", "rolled-back"]);
        assert!(reply["action"]["diagnostic"]["code"].is_string(), "{reply}");
        if !flags.is_empty() {
            let text = String::from_utf8(output.stdout).unwrap();
            let dir_name = f.dir.0.file_name().unwrap().to_str().unwrap();
            assert!(!text.contains(f.dir.0.to_str().unwrap()), "{text}");
            assert!(!text.contains(dir_name), "{text}");
        }
        assert_eq!(fs::read(&f.state).unwrap(), before);
    }
}

#[test]
fn importing_and_binding_in_one_batch_then_failing_leaves_the_file_byte_identical() {
    let f = fixture(4, 2);
    let before = fs::read(&f.state).unwrap();
    let mut wrong_digest = bind(&f.sources[1], &f.parsers[1]);
    wrong_digest["parser_sha256"] = json!("0".repeat(64));
    let output = send(
        &f.dir.0,
        &f.state,
        batch(vec![
            f.import.clone(),
            bind(&f.sources[0], &f.parsers[0]),
            wrong_digest,
            review(&f.sources[2], "Skipped"),
            not_applicable(&f.sources[3]),
        ]),
        &[],
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let reply = stdout_json(&output);
    assert_eq!(
        outcomes(&reply),
        ["rolled-back", "rolled-back", "failed", "skipped", "skipped"]
    );
    assert_eq!(fs::read(&f.state).unwrap(), before);
    assert_eq!(read(&f.state)["parsers"], json!([]));
}

#[test]
fn an_invalid_final_reconcile_fails_at_its_index_and_saves_nothing() {
    let f = fixture(1, 0);
    let before = fs::read(&f.state).unwrap();
    let output = send(
        &f.dir.0,
        &f.state,
        batch(vec![
            review(&f.sources[0], "Not saved"),
            json!({"kind":"reconcile","reviewed_at":"not-a-date"}),
        ]),
        &[],
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let reply = stdout_json(&output);
    assert_eq!(reply["action"]["commit"], "rolled-back");
    assert_eq!(outcomes(&reply), ["rolled-back", "failed"]);
    assert_eq!(
        reply["action"]["results"][1]["diagnostic"]["code"],
        "PACK_TIME"
    );
    assert_eq!(fs::read(&f.state).unwrap(), before);
}

#[test]
fn an_exclusion_only_batch_completes_no_work_like_the_single_action() {
    let f = measured_fixture();
    let source = &f.sources[0];
    for action in [
        f.import.clone(),
        review(source, "Synthetic measured source"),
        not_applicable(source),
    ] {
        call(&f.dir.0, &f.state, action);
    }
    // Work that the saved evidence would complete, but that no action has completed yet.
    let mut saved = read(&f.state);
    assert_eq!(
        saved["pending_inventory"][0]["resolution"]["kind"],
        "inventoried"
    );
    saved["pending_inventory"][0]["resolution"] = Value::Null;
    fs::write(&f.state, serde_json::to_vec_pretty(&saved).unwrap()).unwrap();
    let copy = |name| {
        let path = f.state.with_file_name(name);
        fs::copy(&f.state, &path).unwrap();
        path
    };
    let (single, batched, control) = (
        copy("single.json"),
        copy("batched.json"),
        copy("control.json"),
    );
    call(&f.dir.0, &single, exclude(&f.parsers[0]));
    call(&f.dir.0, &batched, batch(vec![exclude(&f.parsers[0])]));
    call(
        &f.dir.0,
        &control,
        batch(vec![exclude(&f.parsers[0]), reconcile()]),
    );
    let resolution = |path: &Path| read(path)["pending_inventory"][0]["resolution"].clone();
    assert_eq!(resolution(&single), Value::Null);
    assert_eq!(resolution(&batched), Value::Null);
    assert_eq!(
        without_updated_at(read(&batched)),
        without_updated_at(read(&single))
    );
    assert_eq!(resolution(&control)["kind"], "inventoried");
}

#[test]
fn inventory_schema_allows_reconcile_only_as_the_last_batch_item() {
    let output = cli_support::isolated_command()
        .args(["--schema", "inventory"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let schema: Value = serde_json::from_slice(&output.stdout).unwrap();
    let actions = schema["$defs"]["InventoryAction"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variant| variant["properties"]["kind"]["const"] == "batch")
        .unwrap()["properties"]["actions"]
        .clone();
    // Evaluates the array's `not: {anyOf: [{minItems, prefixItems}]}` rule for a list of kinds.
    let refused = |kinds: &[&str]| {
        actions["not"]["anyOf"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| {
                kinds.len() as u64 >= rule["minItems"].as_u64().unwrap()
                    && rule["prefixItems"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .zip(kinds)
                        .all(|(item, kind)| {
                            *item == json!(true) || item["properties"]["kind"]["const"] == *kind
                        })
            })
    };
    assert!(refused(&["reconcile", "review-source"]));
    assert!(refused(&["reconcile", "reconcile"]));
    assert!(refused(&["review-source", "reconcile", "bind-parser"]));
    let mut late = vec!["review-source"; 32];
    late[30] = "reconcile";
    assert!(refused(&late));
    assert!(!refused(&["review-source", "reconcile"]));
    assert!(!refused(&["reconcile"]));
    late[30] = "review-source";
    late[31] = "reconcile";
    assert!(!refused(&late));
    assert!(!refused(&["review-source"; 32]));
}

fn synthetic_pack_file(dir: &Path, sources: usize, fields: usize) -> PathBuf {
    use cqlmatic::{
        contracts::{Cloud, EnvironmentId},
        environment::{Pack, PackData},
    };
    let window = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
    let mut provenance = Vec::with_capacity(sources);
    let mut pack_sources = Vec::with_capacity(sources);
    let mut pack_fields = Vec::with_capacity(fields);
    let mut pack_values = Vec::new();
    let per_source = fields / sources.max(1);
    let remainder = fields % sources.max(1);
    let mut field_index = 0usize;
    let mut value_index = 0usize;
    for si in 0..sources {
        let prov_id = format!("prov:src{si:03}");
        provenance.push(json!({
            "id": prov_id,
            "source_type": "ngsiem-api",
            "canonical_source": format!("synthetic-source-{si:03}"),
            "retrieved_at": AT,
            "redaction_status": "sanitized",
            "coverage_status": "complete",
            "observation_window": window
        }));
        let src_id = format!("env:source:src{si:03}");
        pack_sources.push(json!({
            "id": src_id,
            "kind": "source",
            "name": format!("Synthetic Source {si:03}"),
            "inventory_status": "inventoried",
            "selectors": {
                "repo": format!("synthetic-repo-{si:02}"),
                "type": format!("synthetic-type-{si:02}")
            },
            "evidence": {
                "observed": true,
                "observation_window": window
            },
            "provenance_ids": [prov_id]
        }));
        let count = per_source + usize::from(si < remainder);
        for fi in 0..count {
            let fid = format!("env:field:f{field_index:06}");
            let observed = fi % 5 != 0;
            let measured_zero = fi % 5 == 0 && fi % 10 == 0;
            let is_tag = fi % 17 == 0;
            let evidence_kind = if observed || measured_zero {
                "observed"
            } else {
                "documented"
            };
            pack_fields.push(json!({
                "id": fid,
                "source_id": src_id,
                "path": format!("event.synthetic_{si:03}.field_{fi:04}"),
                "data_type": "string",
                "evidence_kind": evidence_kind,
                "is_tag": is_tag,
                "coverage": {
                    "observed": observed,
                    "declared": fi % 3 == 0,
                    "rate": if observed { 0.75 } else { 0.0 }
                },
                "observation_window": window,
                "provenance_ids": [prov_id]
            }));
            if fi < 2 {
                pack_values.push(json!({
                    "id": format!("env:value:v{value_index:06}"),
                    "field_id": fid,
                    "value_kind": "sample",
                    "vocabulary": "sampled",
                    "value": format!("val-{si}-{fi}"),
                    "evidence_kind": "observed",
                    "provenance_ids": [prov_id]
                }));
                value_index += 1;
            }
            field_index += 1;
        }
    }
    let pack = Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "search-all".into(),
        },
        AT.into(),
        PackData {
            sources: pack_sources,
            fields: pack_fields,
            values: pack_values,
            provenance,
            annotations: vec![],
        },
    )
    .unwrap();
    let path = dir.join("synthetic-pack.json");
    fs::write(&path, serde_json::to_vec(&pack).unwrap()).unwrap();
    path
}

#[test]
fn invalid_early_overwritten_items_fail_at_their_original_index_for_every_mutable_kind() {
    let f = fixture(4, 3);
    call(&f.dir.0, &f.state, f.import.clone());
    let before = fs::read(&f.state).unwrap();

    let mut bad_review_purpose = review(&f.sources[0], "");
    bad_review_purpose["purpose"] = json!("   ");

    let mut bad_exclude_time = exclude(&f.parsers[0]);
    bad_exclude_time["reviewed_at"] = json!("not-a-timestamp");

    let mut bad_exclude_reason = exclude(&f.parsers[0]);
    bad_exclude_reason["reason"] = json!("   ");

    let mut bad_bind_time = bind(&f.sources[1], &f.parsers[0]);
    bad_bind_time["reviewed_at"] = json!("not-a-timestamp");

    let mut bad_bind_group = bind(&f.sources[1], &f.parsers[2]);
    bad_bind_group["semantic_groups"] = json!([
        {"lines": [999], "interpretation": "Unflagged line", "evidence": "Synthetic"}
    ]);

    let mut bad_na_evidence = not_applicable(&f.sources[2]);
    bad_na_evidence["evidence"] = json!("");

    let mut bad_import_dup = f.import.clone();
    let first_detail = bad_import_dup["details"][0].clone();
    bad_import_dup["details"]
        .as_array_mut()
        .unwrap()
        .push(first_detail);

    let cases = [
        (
            "review-source empty purpose overwritten",
            vec![
                bad_review_purpose,
                review(&f.sources[0], "Valid replacement"),
            ],
            0usize,
            vec!["failed", "skipped"],
        ),
        (
            "exclude-parser bad timestamp overwritten by valid exclude",
            vec![
                review(&f.sources[0], "Valid first item"),
                bad_exclude_time.clone(),
                exclude(&f.parsers[0]),
            ],
            1usize,
            vec!["rolled-back", "failed", "skipped"],
        ),
        (
            "exclude-parser bad timestamp removed by later bind-parser",
            vec![
                review(&f.sources[0], "Valid first item"),
                bad_exclude_time,
                bind(&f.sources[1], &f.parsers[0]),
            ],
            1usize,
            vec!["rolled-back", "failed", "skipped"],
        ),
        (
            "exclude-parser empty reason overwritten by valid exclude",
            vec![
                review(&f.sources[0], "Valid first item"),
                bad_exclude_reason,
                exclude(&f.parsers[0]),
            ],
            1usize,
            vec!["rolled-back", "failed", "skipped"],
        ),
        (
            "bind-parser bad timestamp overwritten by valid bind",
            vec![
                review(&f.sources[0], "Valid first item"),
                bad_bind_time,
                bind(&f.sources[1], &f.parsers[0]),
            ],
            1usize,
            vec!["rolled-back", "failed", "skipped"],
        ),
        (
            "bind-parser invalid semantic group overwritten by valid not-applicable",
            vec![
                review(&f.sources[0], "Valid first item"),
                bad_bind_group,
                not_applicable(&f.sources[1]),
            ],
            1usize,
            vec!["rolled-back", "failed", "skipped"],
        ),
        (
            "parser-not-applicable empty evidence overwritten by valid not-applicable",
            vec![
                review(&f.sources[0], "Valid first item"),
                bad_na_evidence,
                not_applicable(&f.sources[2]),
            ],
            1usize,
            vec!["rolled-back", "failed", "skipped"],
        ),
        (
            "import-parsers duplicate detail overwritten by valid import",
            vec![
                review(&f.sources[0], "Valid first item"),
                bad_import_dup,
                f.import.clone(),
            ],
            1usize,
            vec!["rolled-back", "failed", "skipped"],
        ),
    ];

    for (label, items, failing_index, expected_outcomes) in cases {
        let single = send(&f.dir.0, &f.state, items[failing_index].clone(), &[]);
        assert_eq!(single.status.code(), Some(2), "{label}: {single:?}");
        let single_diag: Value = serde_json::from_slice(&single.stderr).unwrap();

        let output = send(&f.dir.0, &f.state, batch(items), &[]);
        assert_eq!(output.status.code(), Some(2), "{label}: {output:?}");
        assert!(output.stderr.is_empty(), "{label}: {output:?}");
        let reply = stdout_json(&output);
        assert_eq!(reply["action"]["commit"], "rolled-back", "{label}");
        assert_eq!(outcomes(&reply), expected_outcomes, "{label}");
        assert_eq!(
            reply["action"]["results"][failing_index]["diagnostic"]["code"], single_diag["code"],
            "{label}: {reply}"
        );
        assert_eq!(fs::read(&f.state).unwrap(), before, "{label}");
    }
}

#[test]
fn mid_batch_parser_import_refreshes_validation_cache_for_subsequent_items() {
    let f = fixture(3, 3);
    call(&f.dir.0, &f.state, f.import.clone());
    let old_parsers = f.parsers.clone();

    // Build an updated parser catalog with changed scripts and digests.
    let updated_dir = f.dir.0.join("updated-parsers");
    fs::create_dir(&updated_dir).unwrap();
    let mut details = Vec::new();
    let mut new_parsers = Vec::new();
    for index in 0..3 {
        let id = format!("synthetic-parser-{index:02}");
        let script = format!("event.updated := \"v2-{index:02}\"");
        let file = updated_dir.join(format!("{id}.json"));
        fs::write(
            &file,
            serde_json::to_vec(&json!({"resources":[{"id":id,"name":id,"script":script,
                "fields_to_tag":["event.updated"]}]}))
            .unwrap(),
        )
        .unwrap();
        new_parsers.push((id.clone(), cqlmatic::sha256_hex(&fs::read(&file).unwrap())));
        details.push(json!({"parser_id":id,"result_file":file}));
    }
    let page = updated_dir.join("catalog.json");
    let entries: Vec<Value> = new_parsers
        .iter()
        .map(|(id, _)| json!({"ID":id,"Name":id}))
        .collect();
    fs::write(
        &page,
        serde_json::to_vec(&json!({"resources":entries,
            "meta":{"pagination":{"offset":0,"limit":100,"total":3}}}))
        .unwrap(),
    )
    .unwrap();
    let updated_import = json!({
        "kind": "import-parsers",
        "pages": [{"offset": 0, "limit": 100, "result_file": page}],
        "details": details,
        "retrieved_at": "2026-01-03T00:00:00Z"
    });

    // Binding to a superseded hash after mid-batch import must fail at that item's index.
    let before = fs::read(&f.state).unwrap();
    let stale_bind = send(
        &f.dir.0,
        &f.state,
        batch(vec![
            review(&f.sources[0], "Before import"),
            updated_import.clone(),
            bind(&f.sources[0], &old_parsers[0]),
            exclude(&new_parsers[1]),
        ]),
        &[],
    );
    assert_eq!(stale_bind.status.code(), Some(2), "{stale_bind:?}");
    let reply = stdout_json(&stale_bind);
    assert_eq!(reply["action"]["commit"], "rolled-back");
    assert_eq!(
        outcomes(&reply),
        ["rolled-back", "rolled-back", "failed", "skipped"]
    );
    assert_eq!(fs::read(&f.state).unwrap(), before);

    // Binding and excluding against the newly imported hashes succeeds and matches sequential runs.
    let actions = vec![
        review(&f.sources[0], "Reviewed before import"),
        updated_import,
        bind(&f.sources[0], &new_parsers[0]),
        exclude(&new_parsers[1]),
        not_applicable(&f.sources[1]),
        reconcile(),
    ];
    let sequential = f.state.with_file_name("sequential.json");
    fs::copy(&f.state, &sequential).unwrap();
    for action in actions.clone() {
        call(&f.dir.0, &sequential, action);
    }
    let committed = call(&f.dir.0, &f.state, batch(actions));
    assert_eq!(committed["action"]["commit"], "committed");
    assert_eq!(outcomes(&committed), ["applied"; 6]);
    assert_eq!(
        without_updated_at(read(&f.state)),
        without_updated_at(read(&sequential))
    );
    assert_eq!(status(&f.state), status(&sequential));
}

#[test]
fn multi_source_pack_batches_match_sequential_execution() {
    let f = fixture(8, 10);
    let pack = synthetic_pack_file(&f.dir.0, 8, 160);
    call(
        &f.dir.0,
        &f.state,
        json!({"kind":"import-pack","pack_file":pack}),
    );
    call(&f.dir.0, &f.state, f.import.clone());

    let mut bind_flagged = bind(&f.sources[5], &f.parsers[9]);
    bind_flagged["semantics"] = json!([
        {"line": 1, "interpretation": "Synthetic split output", "evidence": "Synthetic review"}
    ]);
    let batch_one = vec![
        review(&f.sources[0], "Source zero"),
        review(&f.sources[1], "Source one"),
        review(&f.sources[2], "Source two"),
        bind(&f.sources[0], &f.parsers[0]),
        bind(&f.sources[1], &f.parsers[1]),
        exclude(&f.parsers[2]),
        exclude(&f.parsers[3]),
        not_applicable(&f.sources[2]),
    ];
    let batch_two = vec![
        review(&f.sources[3], "Source three"),
        review(&f.sources[4], "Source four"),
        review(&f.sources[5], "Source five"),
        bind(&f.sources[3], &f.parsers[4]),
        bind(&f.sources[4], &f.parsers[5]),
        bind_flagged,
        exclude(&f.parsers[6]),
        reconcile(),
    ];

    let sequential = f.state.with_file_name("sequential.json");
    fs::copy(&f.state, &sequential).unwrap();
    for action in batch_one.iter().chain(batch_two.iter()) {
        call(&f.dir.0, &sequential, action.clone());
    }

    let first = call(&f.dir.0, &f.state, batch(batch_one));
    assert_eq!(first["action"]["commit"], "committed");
    let second = call(&f.dir.0, &f.state, batch(batch_two.clone()));
    assert_eq!(second["action"]["commit"], "committed");
    let replay = call(&f.dir.0, &f.state, batch(batch_two));
    assert_eq!(replay["action"]["commit"], "unchanged");

    assert_eq!(
        without_updated_at(read(&f.state)),
        without_updated_at(read(&sequential))
    );
    assert_eq!(status(&f.state), status(&sequential));
}

#[test]
#[ignore = "Large synthetic workload measurement harness; run explicitly with --release -- --ignored --nocapture"]
fn synthetic_large_map_batch_workload() {
    let env_usize = |name: &str, default: usize| -> usize {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let n_sources = env_usize("CQLMATIC_BATCH_WORKLOAD_SOURCES", 80);
    let n_fields = env_usize("CQLMATIC_BATCH_WORKLOAD_FIELDS", 32_000);
    let n_parsers = env_usize("CQLMATIC_BATCH_WORKLOAD_PARSERS", 380);
    let script_lines = env_usize("CQLMATIC_BATCH_WORKLOAD_SCRIPT_LINES", 200);
    assert!(n_sources >= 64, "workload needs at least 64 sources");
    assert!(n_parsers >= 320, "workload needs at least 320 parsers");

    let dir = Temp::new();
    let state = dir.0.join("workflow").join("state.json");
    call(
        &dir.0,
        &state,
        json!({"kind":"set-discovery-mode","mode":"full"}),
    );
    let expected: Vec<Value> = (0..n_sources)
        .map(|i| json!({"repo":format!("synthetic-repo-{i:02}"),"type":format!("synthetic-type-{i:02}")}))
        .collect();
    let confirmed = call(
        &dir.0,
        &state,
        json!({"kind":"confirm-target","environment":environment(),"scope":"selected-sources",
            "context":"Synthetic workload target","expected_sources":expected}),
    );
    let sources = source_ids(&confirmed);
    let pack = synthetic_pack_file(&dir.0, n_sources, n_fields);
    call(
        &dir.0,
        &state,
        json!({"kind":"import-pack","pack_file":pack}),
    );

    let parsers_dir = dir.0.join("parsers");
    fs::create_dir(&parsers_dir).unwrap();
    let mut details = Vec::with_capacity(n_parsers);
    let mut parsers: Vec<(String, String, Option<u32>)> = Vec::with_capacity(n_parsers);
    for pi in 0..n_parsers {
        let id = format!("synthetic-parser-{pi:03}");
        let mut lines = Vec::with_capacity(script_lines + 2);
        lines.push(format!("// Synthetic parser {pi:03}"));
        for li in 0..script_lines {
            lines.push(format!("event.parsed_{pi:03}.f_{li:03} := \"val_{li:03}\""));
        }
        let flagged = if pi % 5 == 0 {
            lines.push("items[] := split(raw, by=\",\")".into());
            Some(lines.len() as u32)
        } else {
            None
        };
        let file = parsers_dir.join(format!("{id}.json"));
        let raw = serde_json::to_vec(&json!({
            "resources": [{
                "id": id,
                "name": id,
                "script": lines.join("\n"),
                "fields_to_tag": ["event.kind"]
            }]
        }))
        .unwrap();
        fs::write(&file, &raw).unwrap();
        parsers.push((id.clone(), cqlmatic::sha256_hex(&raw), flagged));
        details.push(json!({"parser_id": id, "result_file": file}));
    }
    let mut pages = Vec::new();
    for offset in (0..n_parsers).step_by(100) {
        let end = (offset + 100).min(n_parsers);
        let page_file = parsers_dir.join(format!("page-{offset}.json"));
        let entries: Vec<Value> = parsers[offset..end]
            .iter()
            .map(|(id, _, _)| json!({"ID": id, "Name": id}))
            .collect();
        fs::write(
            &page_file,
            serde_json::to_vec(&json!({
                "resources": entries,
                "meta": {"pagination": {"offset": offset, "limit": 100, "total": n_parsers}}
            }))
            .unwrap(),
        )
        .unwrap();
        pages.push(json!({"offset": offset, "limit": 100, "result_file": page_file}));
    }
    let import_action = json!({
        "kind": "import-parsers",
        "pages": pages,
        "details": details,
        "retrieved_at": AT
    });
    call(&dir.0, &state, import_action.clone());

    let bind_meta = |si: usize, pi: usize| {
        let (pid, sha, flagged) = &parsers[pi];
        let mut item = bind(&sources[si], &(pid.clone(), sha.clone()));
        if let Some(line) = flagged {
            item["semantics"] = json!([{
                "line": line,
                "interpretation": "Synthetic split output",
                "evidence": "Synthetic review"
            }]);
        }
        item
    };
    let exclude_meta = |pi: usize| {
        let (pid, sha, _) = &parsers[pi];
        exclude(&(pid.clone(), sha.clone()))
    };

    let mut bad_first = review(&sources[0], "Invalid timestamp");
    bad_first["reviewed_at"] = json!("not-a-timestamp");
    let mut early_overwritten = vec![bad_first, review(&sources[0], "Valid replacement")];
    early_overwritten.extend((0..30).map(|i| exclude_meta(240 + i)));

    let mut final_fail: Vec<Value> = (0..31).map(|i| exclude_meta(240 + i)).collect();
    final_fail.push(json!({"kind": "reconcile", "reviewed_at": "bad-date"}));

    let mut import_mixed = vec![import_action];
    import_mixed.extend((0..30).map(|i| exclude_meta(240 + i)));
    import_mixed.push(reconcile());

    let batches: Vec<(&str, Vec<Value>, &[&str], i32)> = vec![
        (
            "reviews_32_full",
            (0..32)
                .map(|i| review(&sources[i], &format!("r0-{i}")))
                .collect(),
            &[],
            0,
        ),
        (
            "reviews_32_brief",
            (32..64)
                .map(|i| review(&sources[i], &format!("r1-{i}")))
                .collect(),
            &["--brief"],
            0,
        ),
        (
            "binds_32_full",
            (0..32).map(|i| bind_meta(i, i)).collect(),
            &[],
            0,
        ),
        (
            "binds_32_brief",
            (32..64).map(|i| bind_meta(i, i)).collect(),
            &["--brief"],
            0,
        ),
        (
            "na_and_exclude_32",
            (64..n_sources.min(80))
                .map(|i| not_applicable(&sources[i]))
                .chain((0..(32 - (n_sources.min(80) - 64))).map(|i| exclude_meta(80 + i)))
                .collect(),
            &[],
            0,
        ),
        (
            "exclude_32_full",
            (100..132).map(exclude_meta).collect(),
            &[],
            0,
        ),
        (
            "exclude_32_brief",
            (132..164).map(exclude_meta).collect(),
            &["--brief"],
            0,
        ),
        (
            "exclude_32_second",
            (164..196).map(exclude_meta).collect(),
            &[],
            0,
        ),
        (
            "exclude_reconcile_32_full",
            (196..227)
                .map(exclude_meta)
                .chain(std::iter::once(reconcile()))
                .collect(),
            &[],
            0,
        ),
        (
            "exclude_reconcile_32_brief",
            (227..258)
                .map(exclude_meta)
                .chain(std::iter::once(reconcile()))
                .collect(),
            &["--brief"],
            0,
        ),
        (
            "replay_unchanged_32_brief",
            (227..258)
                .map(exclude_meta)
                .chain(std::iter::once(reconcile()))
                .collect(),
            &["--brief"],
            0,
        ),
        ("final_fail_32", final_fail, &[], 2),
        (
            "early_invalid_overwritten_32_brief",
            early_overwritten,
            &["--brief"],
            2,
        ),
        (
            "import_parsers_mixed_32_brief",
            import_mixed,
            &["--brief"],
            0,
        ),
    ];

    let mut elapsed_secs = Vec::with_capacity(batches.len());
    for (name, items, flags, expected_code) in batches {
        let before_bytes = if expected_code != 0 {
            Some(fs::read(&state).unwrap())
        } else {
            None
        };
        let started = Instant::now();
        let output = send(&dir.0, &state, batch(items), flags);
        let secs = started.elapsed().as_secs_f64();
        assert_eq!(
            output.status.code(),
            Some(expected_code),
            "{name}: {output:?}"
        );
        if flags.contains(&"--brief") {
            assert!(
                output.stdout.len() <= 4096,
                "{name}: {}",
                output.stdout.len()
            );
        }
        if let Some(before) = before_bytes {
            assert_eq!(fs::read(&state).unwrap(), before, "{name}");
        }
        eprintln!("  {name:36} {secs:6.3}s");
        elapsed_secs.push(secs);
    }
    elapsed_secs.sort_by(f64::total_cmp);
    let p50 = elapsed_secs[elapsed_secs.len() / 2];
    let p95 = elapsed_secs[((elapsed_secs.len() - 1) as f64 * 0.95).round() as usize];
    let max = *elapsed_secs.last().unwrap();
    let total: f64 = elapsed_secs.iter().sum();
    eprintln!(
        "workload summary: sources={n_sources} fields={n_fields} parsers={n_parsers} batches={} total={total:.3}s p50={p50:.3}s p95={p95:.3}s max={max:.3}s",
        elapsed_secs.len()
    );
}
