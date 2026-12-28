#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    contracts::{Cloud, EnvironmentId},
    environment::{self, ImportUpdateResult, Pack, PackData},
    inventory::InventoryState,
    storage,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

const SOURCE: &str = "env:repo:example";
const FIELD: &str = "env:field:user";
const LEGACY: &str = "prov:mcp:legacy-1";
const MCP: &str = "CrowdStrike Falcon MCP falcon_search_ngsiem (agent-relayed)";

fn day(day: u32) -> String {
    format!("2026-01-{day:02}T00:00:00Z")
}

fn window(end: u32) -> String {
    format!("{}/{}", day(end - 1), day(end))
}

fn target() -> EnvironmentId {
    EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    }
}

fn source(id: &str, selectors: Value, proof: &str) -> Value {
    json!({"id":id,"kind":"source","name":"Example source","inventory_status":"observed-only",
        "selectors":selectors,"provenance_ids":[proof]})
}

fn selectors() -> Value {
    json!({"repo":"example_repo","type":"example_type"})
}

fn field(id: &str, path: &str, source: &str, proof: &str) -> Value {
    json!({"id":id,"source_id":source,"path":path,"data_type":"string","is_tag":false,
        "evidence_kind":"observed","coverage":{"observed":true},"provenance_ids":[proof]})
}

fn proof(id: &str, end: u32) -> Value {
    json!({"id":id,"source_type":"mcp-observation","canonical_source":"mcp-observation",
        "retrieved_at":day(end),"observation_window":window(end),
        "redaction_status":"none","coverage_status":"observed-only"})
}

fn sample(id: &str, field: &str, value_kind: &str, value: Value, proof: &str) -> Value {
    json!({"id":id,"field_id":field,"value":value,"value_kind":value_kind,"vocabulary":"sampled",
        "evidence_kind":"observed","provenance_ids":[proof]})
}

fn annotation(id: &str, notes: &str) -> Value {
    json!({"source_id":id,"notes":notes,"reviewed_at":day(1)})
}

fn pack(created: u32, data: PackData) -> Pack {
    Pack::new(target(), day(created), data).unwrap()
}

fn simple() -> Pack {
    pack(
        5,
        PackData {
            sources: vec![source(SOURCE, selectors(), LEGACY)],
            fields: vec![field(FIELD, "user", SOURCE, LEGACY)],
            values: vec![sample(
                "env:value:user",
                FIELD,
                "sample",
                json!("blue"),
                LEGACY,
            )],
            provenance: vec![proof(LEGACY, 4)],
            annotations: vec![annotation(SOURCE, "Example review")],
        },
    )
}

fn reseal(pack: &mut Pack) {
    pack.content_digest = pack.digest().unwrap();
    pack.validate().unwrap();
}

fn update(old: &Pack, input: &Pack) -> ImportUpdateResult {
    environment::import_update(old, input, &BTreeSet::new()).unwrap()
}

fn by_id<'a>(records: &'a [Value], id: &str) -> &'a Value {
    records.iter().find(|v| v["id"] == id).unwrap()
}

fn write_json(path: &Path, value: &impl serde::Serialize) {
    fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn success(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

struct Workflow(PathBuf);

impl Workflow {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-import-update-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn state(&self) -> PathBuf {
        self.0.join("workflow").join("inventory.json")
    }

    fn command(&self) -> Command {
        let binary = std::env::var_os("CQLMATIC_TEST_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_cqlmatic").into());
        cli_support::binary_in(binary, &self.0)
    }

    fn run(&self, action: Value, projection: &[&str]) -> Output {
        let request = self.0.join("request.json");
        write_json(&request, &json!({"schema_version":1,"action":action}));
        self.command()
            .args(["env", "inventory", "--json", "--state"])
            .arg(self.state())
            .arg("--request")
            .arg(request)
            .args(projection)
            .output()
            .unwrap()
    }

    fn call(&self, action: Value) -> Value {
        success(self.run(action, &[]))
    }

    fn confirm(&self) {
        self.call(json!({"kind":"confirm-target","environment":target(),
            "scope":"selected-sources","context":"Synthetic selected source",
            "expected_sources":[selectors()]}));
    }

    fn import_action(&self, pack: &Pack, mode: Option<&str>) -> Value {
        let path = self.0.join("input.json");
        write_json(&path, pack);
        let mut action = json!({"kind":"import-pack","pack_file":path});
        if let Some(mode) = mode {
            action["mode"] = json!(mode);
        }
        action
    }

    fn import(&self, pack: &Pack, mode: Option<&str>) -> Value {
        self.call(self.import_action(pack, mode))
    }

    fn prepare(&self, start: u32, end: u32) -> Value {
        json!({"kind":"prepare-discovery","start":day(start),"end":day(end),
            "max_queries":40,"max_seconds":600})
    }

    fn finish(&self, prepared: Value) -> Value {
        let index = &prepared["action"]["run_index"];
        let mut result = prepared.clone();
        for _ in 0..40 {
            let relay = &result["action"]["relay"];
            if relay["status"] == "complete" {
                assert_eq!(relay["active_pack_updated"], true, "{result}");
                assert_eq!(
                    result["status"]["discovery_runs"][index.as_u64().unwrap() as usize]["status"],
                    "complete"
                );
                return result;
            }
            assert_eq!(relay["status"], "needs-probes", "{result}");
            let probe = &relay["probes"][0];
            let rows = match probe["kind"].as_str().unwrap() {
                "volume" => json!([{"events":10}]),
                "fieldset" => json!([{"field":"user"}]),
                "volume-dataset" => {
                    json!([{"#event.dataset":"synthetic","events":10,"total":10}])
                }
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
                    for i in 0..probe["fields"].as_array().unwrap().len() {
                        row[format!("c{i}")] = json!(10);
                    }
                    json!([row])
                }
                "value-facet" => json!([{"user":"synthetic","events":10}]),
                "value-sample" => json!([{"user":"synthetic-sampled"}]),
                kind => panic!("Unexpected probe {kind}"),
            };
            let path = self.0.join("answer.json");
            write_json(&path, &json!({"result":rows}));
            self.call(
                json!({"kind":"dispatch-discovery","run_index":index,"probe_id":probe["probe_id"]}),
            );
            result = self.call(json!({"kind":"discovery-step","run_index":index,
                "answers":[{"probe_id":probe["probe_id"],"result_file":path}]}));
        }
        panic!("Discovery did not finish");
    }

    fn active(reply: &Value) -> Pack {
        storage::read_pack(Path::new(
            reply["status"]["active_pack"]["path"].as_str().unwrap(),
        ))
        .unwrap()
    }
}

impl Drop for Workflow {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn refusal(output: Output, code: &str) -> String {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["code"], code, "{diagnostic}");
    diagnostic["message"].as_str().unwrap().into()
}

#[test]
fn append_conflicts_name_each_collection_and_leave_state_unchanged() {
    let workflow = Workflow::new();
    workflow.confirm();
    let retained = simple();
    assert_eq!(workflow.import(&retained, None)["action"]["mode"], "append");
    let before = fs::read(workflow.state()).unwrap();
    for (collection, key, property, changed) in [
        ("sources", SOURCE, "name", json!("Renamed")),
        ("fields", FIELD, "description", json!("A field")),
        ("values", "env:value:user", "meaning", json!("A value")),
        ("provenance", LEGACY, "notes", json!("An observation")),
        ("annotations", SOURCE, "notes", json!("New review")),
    ] {
        let mut input = serde_json::to_value(&retained).unwrap();
        input["data"][collection][0][property] = changed;
        let mut input: Pack = serde_json::from_value(input).unwrap();
        reseal(&mut input);
        let message = refusal(
            workflow.run(workflow.import_action(&input, None), &[]),
            "PACK_INTEGRITY",
        );
        for text in [collection, key, "mode: \"update\""] {
            assert!(message.contains(text), "{message}");
        }
        assert_eq!(fs::read(workflow.state()).unwrap(), before);
    }
    let input = pack(
        5,
        PackData {
            sources: vec![source("env:repo:reslugged", selectors(), LEGACY)],
            provenance: retained.data.provenance,
            ..PackData::default()
        },
    );
    let message = refusal(
        workflow.run(workflow.import_action(&input, None), &[]),
        "PACK_INTEGRITY",
    );
    for text in [
        "sources",
        "example_repo",
        "example_type",
        "mode: \"update\"",
    ] {
        assert!(message.contains(text), "{message}");
    }
    assert_eq!(fs::read(workflow.state()).unwrap(), before);
}

#[test]
fn simultaneous_source_maps_keep_retained_references_and_match_selectorless_shapes() {
    let (p, q, c, d) = (
        "env:repo:p",
        "env:repo:q",
        "env:source:child",
        "env:source:retained",
    );
    let (view, other_view, empty) = ("env:view:local", "env:view:second", "env:source:empty");
    let mut retained = pack(
        5,
        PackData {
            sources: vec![
                source(p, json!({"repo":"p"}), LEGACY),
                source(q, json!({"repo":"q"}), LEGACY),
                source(d, json!({"type":"retained"}), LEGACY),
                source(view, Value::Null, LEGACY),
                source(empty, json!({}), LEGACY),
            ],
            provenance: vec![proof(LEGACY, 4)],
            ..PackData::default()
        },
    );
    retained.data.sources[2]["relationship"] = json!({"parent_repo_id":q});
    reseal(&mut retained);
    let mut input = retained.clone();
    input.data.sources = vec![
        source(p, json!({"repo":"q"}), LEGACY),
        source(q, json!({"repo":"p"}), LEGACY),
        source(c, json!({"type":"child"}), LEGACY),
        source(view, Value::Null, LEGACY),
        source(other_view, Value::Null, LEGACY),
        source("env:source:new-empty", json!({}), LEGACY),
    ];
    input.data.sources[0]["name"] = json!("Second slug");
    input.data.sources[2]["relationship"] = json!({"parent_repo_id":q});
    input.data.sources[5]["name"] = json!("Unscoped");
    reseal(&mut input);
    // Two different IDs must not be merged under the empty (repo, type) pair.
    // Older readers reject two such objects, so keep the existing pack intact.
    for err in [
        environment::import_update(&retained, &input, &BTreeSet::new()).unwrap_err(),
        environment::import_history(
            &retained,
            &pack(
                5,
                PackData {
                    sources: vec![input.data.sources[5].clone()],
                    provenance: vec![proof(LEGACY, 4)],
                    ..PackData::default()
                },
            ),
        )
        .unwrap_err(),
    ] {
        assert!(err.message.contains("unscoped sources"), "{err:?}");
    }
    input.data.sources[5]["selectors"] = Value::Null;
    reseal(&mut input);
    let result = update(&retained, &input);
    let sources = &result.pack.data.sources;
    assert_eq!(sources.len(), 8);
    assert_eq!(by_id(sources, q)["name"], "Second slug");
    assert_eq!(by_id(sources, c)["relationship"]["parent_repo_id"], p);
    assert_eq!(by_id(sources, d)["relationship"]["parent_repo_id"], q);
    assert_eq!(by_id(sources, empty)["name"], "Example source");
    assert_eq!(by_id(sources, "env:source:new-empty")["name"], "Unscoped");
    assert!(by_id(sources, view)["selectors"].is_null());
    assert!(by_id(sources, other_view)["selectors"].is_null());

    input.data.sources = vec![source(view, json!({"repo":"p"}), LEGACY)];
    reseal(&mut input);
    let error = environment::import_update(&retained, &input, &BTreeSet::new()).unwrap_err();
    assert!(
        error.message.contains(view) && error.message.contains(p),
        "{error:?}"
    );
    input.data.sources = vec![source(p, Value::Null, LEGACY)];
    reseal(&mut input);
    assert!(environment::import_update(&retained, &input, &BTreeSet::new()).is_err());
}

#[test]
fn collisions_reidentify_sources_fields_values_and_discovery_proofs() {
    let discovery = "prov:mcp:20260104T000000Z:2a0f21ac34ae9baa:population:0";
    let mut old = simple();
    old.data.provenance.push(proof(discovery, 4));
    old.data.sources[0]["evidence"] = json!({"observed":true,"observation_window":window(4)});
    reseal(&mut old);
    let mut input = simple();
    input.data.sources[0] = source(SOURCE, json!({"repo":"other"}), discovery);
    input.data.fields[0]["provenance_ids"] = json!([discovery]);
    input.data.values[0]["provenance_ids"] = json!([discovery]);
    input.data.provenance[0] = proof(discovery, 4);
    input.data.provenance[0]["canonical_source"] = json!(MCP);
    reseal(&mut input);
    let result = update(&old, &input);
    let data = &result.pack.data;
    let added = [
        &data.sources[1],
        &data.fields[1],
        &data.values[1],
        &data.provenance[2],
    ];
    for (record, prefix) in added.into_iter().zip([
        "env:repo:import:",
        "env:field:import:",
        "env:value:import:",
        "prov:mcp:import:",
    ]) {
        let suffix = record["id"].as_str().unwrap().strip_prefix(prefix).unwrap();
        assert_eq!(suffix.len(), 16);
        assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    assert_eq!(data.fields[1]["source_id"], data.sources[1]["id"]);
    assert_eq!(data.values[1]["field_id"], data.fields[1]["id"]);
    assert_eq!(data.annotations[1]["source_id"], data.sources[1]["id"]);
    for record in [&data.sources[1], &data.fields[1], &data.values[1]] {
        assert_eq!(record["provenance_ids"], json!([data.provenance[2]["id"]]));
    }
    assert_eq!(data.sources[0], old.data.sources[0]);
    assert_eq!(data, &update(&old, &input).pack.data);
    assert_eq!(data, &update(&result.pack, &input).pack.data);
    assert_eq!(
        serde_json::to_value(&result.counts.reidentified).unwrap(),
        json!({"sources":1,"fields":1,"values":1,"provenance":1})
    );
}

#[test]
fn incoming_dual_spelling_is_refused_on_the_first_update() {
    let workflow = Workflow::new();
    workflow.confirm();
    let mut input = simple();
    input.data.fields[0]["is_tag"] = json!(true);
    input.data.fields[0]["path"] = json!("#user");
    input
        .data
        .fields
        .push(field("env:field:plain-spelling", "user", SOURCE, LEGACY));
    input.data.fields[1]["is_tag"] = json!(true);
    reseal(&mut input);
    let before = fs::read(workflow.state()).unwrap();
    let msg = refusal(
        workflow.run(workflow.import_action(&input, Some("update")), &[]),
        "PACK_INTEGRITY",
    );
    assert!(
        msg.contains(FIELD) && msg.contains("env:field:plain-spelling") && msg.contains(SOURCE)
    );
    assert_eq!(fs::read(workflow.state()).unwrap(), before);
}

#[test]
fn duplicate_values_use_exact_ids_and_missing_and_null_do_not_match() {
    let workflow = Workflow::new();
    workflow.confirm();
    let mut input = simple();
    input.data.values.push(sample(
        "env:value:second-blue",
        FIELD,
        "sample",
        json!("blue"),
        LEGACY,
    ));
    input
        .data
        .values
        .push(sample("env:value:null", FIELD, "null", Value::Null, LEGACY));
    reseal(&mut input);
    let reply = workflow.import(&input, Some("update"));
    assert_eq!(reply["action"]["counts"]["values_added"], 3);
    let old_values = input.data.values.clone();
    input.data.sources[0]["description"] = json!("New description");
    reseal(&mut input);
    let reply = workflow.import(&input, Some("update"));
    assert_eq!(reply["action"]["not_applied"], json!([]));
    assert_eq!(Workflow::active(&reply).data.values, old_values);

    input.data.values = vec![sample(
        "env:value:null",
        FIELD,
        "missing",
        Value::Null,
        LEGACY,
    )];
    reseal(&mut input);
    let reply = workflow.import(&input, Some("update"));
    let updated = Workflow::active(&reply);
    assert_eq!(reply["action"]["counts"]["reidentified"]["values"], 1);
    assert_eq!(updated.data.values.len(), 4);
    assert_eq!(
        by_id(&updated.data.values, "env:value:null")["value_kind"],
        "null"
    );
    assert!(
        updated
            .data
            .values
            .iter()
            .any(|v| v["value_kind"] == "missing")
    );
}

#[test]
fn tagged_fold_rewrites_retained_value_references_only_after_all_matches_lose() {
    let mut old = measured(5, 4, Some(true), Some(true), "prov:previous");
    old.data.fields[0]["is_tag"] = json!(true);
    old.data.fields[0]["path"] = json!("#user");
    let mut duplicate = old.data.fields[0].clone();
    duplicate["id"] = json!("env:field:duplicate");
    duplicate["path"] = json!("user");
    duplicate["observation_window"] = json!(window(5));
    duplicate["provenance_ids"] = json!(["prov:newer-duplicate"]);
    old.data.provenance.push(proof("prov:newer-duplicate", 5));
    old.data.fields.push(duplicate);
    old.data.values.push(sample(
        "env:value:duplicate",
        "env:field:duplicate",
        "sample",
        json!("green"),
        "prov:previous",
    ));
    reseal(&mut old);
    let mut input = measured(5, 5, Some(true), Some(true), "prov:incoming");
    input.data.fields[0]["is_tag"] = json!(true);
    reseal(&mut input);
    assert_eq!(update(&old, &input).pack.data.fields.len(), 2);

    let mut input = measured(8, 7, Some(true), Some(true), "prov:fresh");
    input.data.fields[0]["is_tag"] = json!(true);
    reseal(&mut input);
    let result = update(&old, &input);
    assert_eq!(result.pack.data.fields.len(), 1);
    assert_eq!(result.pack.data.fields[0]["id"], FIELD);
    assert_eq!(result.pack.data.values[0]["field_id"], FIELD);
    result.pack.validate().unwrap();
}

fn measured(
    created: u32,
    end: u32,
    source_observed: Option<bool>,
    field_observed: Option<bool>,
    id: &str,
) -> Pack {
    let mut src = source(SOURCE, selectors(), id);
    src["evidence"] = json!({"observed":source_observed,"observation_window":window(end)});
    let mut fld = field(FIELD, "user", SOURCE, id);
    fld["observation_window"] = json!(window(end));
    fld["coverage"] = json!({"observed":field_observed});
    pack(
        created,
        PackData {
            sources: vec![src],
            fields: vec![fld],
            provenance: vec![proof(id, end)],
            ..PackData::default()
        },
    )
}

#[test]
fn residual_planning_and_update_import_use_the_same_field_date() {
    for late_import in [false, true] {
        let wf = Workflow::new();
        wf.confirm();
        wf.call(json!({"kind":"set-discovery-mode","mode":"full"}));
        let mut negative = measured(11, 10, Some(true), Some(false), "prov:original");
        negative.data.fields[0]["observation_window"] = Value::Null;
        reseal(&mut negative);
        if late_import {
            let mut without_field = negative.clone();
            without_field.data.fields.clear();
            reseal(&mut without_field);
            wf.import(&without_field, None);
            negative.created_at = day(16);
            reseal(&mut negative);
        }
        let imported = wf.import(&negative, Some("update"));
        let source_id = &imported["status"]["sources"][0]["source_id"];
        let overlap = measured(12, 12, Some(true), Some(true), "prov:overlap");
        let overlapped = wf.import(&overlap, Some("update"));
        assert_eq!(
            overlapped["action"]["not_applied"][0]["reason"],
            "unorderable-against-negative"
        );

        let prepare = |end, retry| {
            wf.call(
                json!({"kind":"prepare-native-residual","source_id":source_id,
                "start":day(end - 1),"end":day(end),"max_fields":1,
                "max_queries":40,"max_seconds":600,"retry":retry}),
            )["action"]
                .clone()
        };
        for retry in [false, true] {
            let result = prepare(13, retry);
            if late_import {
                assert!(result["request"].is_null(), "{result}");
                assert_eq!(
                    result["residual"]["blocked_fields"][0]["reason"],
                    "field-boundary"
                );
            } else {
                assert_eq!(
                    result["request"]["population_fields"][0]["fields"],
                    json!(["user"])
                );
            }
        }
        let end = if late_import { 18 } else { 13 };
        let request = prepare(end, false);
        assert_eq!(
            request["request"]["population_fields"][0]["fields"],
            json!(["user"])
        );
        let accepted = wf.import(
            &measured(end, end, Some(true), Some(true), "prov:follow-up"),
            Some("update"),
        );
        assert_eq!(accepted["action"]["not_applied"], json!([]));
        strict(
            &wf,
            &Workflow::active(&accepted),
            "#repo=example_repo #type=example_type | user=*",
            0,
            "ready",
        );
    }
}

#[test]
fn saved_query_results_use_the_field_date_across_map_updates() {
    let wf = Workflow::new();
    wf.confirm();
    let mut negative = measured(16, 10, Some(true), Some(false), "prov:imported-negative");
    negative.data.fields[0]["observation_window"] = Value::Null;
    reseal(&mut negative);
    let mut initial = negative.clone();
    initial.created_at = day(11);
    initial.data.fields.clear();
    reseal(&mut initial);
    wf.import(&initial, None);
    let imported = wf.import(&negative, Some("update"));
    assert_eq!(Workflow::active(&imported).created_at, day(11));

    let query_file = wf.0.join("observation.cql");
    fs::write(
        &query_file,
        "#repo=example_repo #type=example_type | select([user]) | head(10)",
    )
    .unwrap();
    let result_file = wf.0.join("observation.json");
    write_json(&result_file, &json!({"result":[{"user":"sample"}]}));
    let save = |start, end| {
        wf.call(
            json!({"kind":"import-query-observations", "query_file":query_file,
            "result_file":result_file,"environment":target(),"source":selectors(),
            "start":day(start),"end":day(end),"retrieved_at":day(end + 1),
            "caller_assertion":"exact-query-result-target-window"}),
        );
    };
    let check = |code, outcome| {
        let output = wf
            .command()
            .args([
                "check",
                "#repo=example_repo #type=example_type | user=* | count()",
                "--require-observed",
                "--json",
                "--inventory-state",
            ])
            .arg(wf.state())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], outcome, "{result}");
    };
    save(13, 14);
    check(1, "needs-context");
    save(17, 18);
    check(0, "ready");

    let mut daily = measured(19, 19, Some(true), Some(true), "prov:daily-source");
    daily.data.fields.clear();
    reseal(&mut daily);
    let refreshed = wf.import(&daily, Some("update"));
    assert_eq!(Workflow::active(&refreshed).created_at, day(19));
    assert_eq!(
        Workflow::active(&refreshed).data.fields,
        negative.data.fields
    );
    check(0, "ready");
}

#[test]
fn wide_imports_keep_one_compact_date_and_drop_it_when_fields_are_measured() {
    let make_wide = |pack: &mut Pack| {
        let template = pack.data.fields[0].clone();
        pack.data.fields = (0..4_000)
            .map(|index| {
                let mut field = template.clone();
                field["id"] = json!(format!("env:field:wide:column{index}"));
                field["path"] = json!(format!("column{index}"));
                field
            })
            .collect();
        reseal(pack);
    };
    let boundary_dates = |pack: &Pack| {
        pack.data
            .provenance
            .iter()
            .filter(|proof| {
                proof["id"]
                    .as_str()
                    .unwrap()
                    .starts_with("prov:field-boundary:")
            })
            .map(|proof| proof["retrieved_at"].clone())
            .collect::<Vec<_>>()
    };
    let mut incoming = measured(21, 20, Some(true), Some(false), "prov:wide-original");
    incoming.data.fields[0]["observation_window"] = Value::Null;
    make_wide(&mut incoming);
    let original_size = serde_json::to_vec_pretty(&incoming).unwrap().len();
    let mut initial = incoming.clone();
    initial.data.fields.clear();
    reseal(&mut initial);
    let appended = environment::import_history(&initial, &incoming).unwrap();
    assert_eq!(boundary_dates(&appended), vec![json!(day(21))]);
    assert_eq!(appended.data.fields, incoming.data.fields);
    assert!(serde_json::to_vec_pretty(&appended).unwrap().len() * 10 < original_size * 11);

    let mut measured = measured(23, 23, Some(true), Some(true), "prov:wide-refreshed");
    make_wide(&mut measured);
    let refreshed = update(&appended, &measured).pack;
    assert_eq!(refreshed.data.fields, measured.data.fields);
    assert!(boundary_dates(&refreshed).is_empty());
}

#[test]
fn a_large_import_shares_one_date_across_sources() {
    let mut retained = measured(23, 22, Some(true), Some(true), "prov:small");
    retained.data.fields.clear();
    reseal(&mut retained);

    let mut data = PackData::default();
    for source_number in 0..25 {
        let repo = format!("batch{source_number}");
        let source_id = format!("env:repo:{repo}");
        let proof_id = format!("prov:{repo}");
        data.sources
            .push(source(&source_id, json!({"repo":repo}), &proof_id));
        data.provenance.push(proof(&proof_id, 23));
        for field_number in 0..4_000 {
            let path = format!("column{field_number}");
            let mut item = field(
                &format!("env:field:{repo}:{path}"),
                &path,
                &source_id,
                &proof_id,
            );
            item["coverage"]["observed"] = json!(false);
            data.fields.push(item);
        }
    }
    let incoming = pack(24, data);
    let imported = environment::import_history(&retained, &incoming).unwrap();
    assert_eq!(imported.data.fields.len(), 100_000);
    assert_eq!(imported.data.provenance.len(), 27);
}

#[test]
fn exported_tag_dates_survive_append_and_update_without_moving_other_sources() {
    let mut existing = measured(26, 25, Some(true), Some(false), "prov:tag-original");
    existing.data.fields[0]["is_tag"] = json!(true);
    existing.data.fields[0]["refresh_status"] = json!("not-reobserved");
    reseal(&mut existing);
    let mut overlap = measured(27, 27, Some(true), Some(true), "prov:tag-overlap");
    overlap.data.fields[0]["is_tag"] = json!(true);
    reseal(&mut overlap);
    let held = update(&existing, &overlap).pack;
    let exported: Pack = serde_json::from_slice(&serde_json::to_vec(&held).unwrap()).unwrap();
    exported.validate().unwrap();

    let mut other = measured(29, 28, Some(true), Some(false), "prov:other");
    other.data.sources[0] = source("env:repo:other", json!({"repo":"other"}), "prov:other");
    other.data.fields[0]["id"] = json!("env:field:other");
    other.data.fields[0]["source_id"] = json!("env:repo:other");
    other.data.fields[0]["observation_window"] = Value::Null;
    reseal(&mut other);

    let mut later = measured(28, 28, Some(true), Some(true), "prov:tag-later");
    later.data.fields[0]["is_tag"] = json!(true);
    reseal(&mut later);
    for map in [
        environment::import_history(&other, &exported).unwrap(),
        update(&other, &exported).pack,
    ] {
        let refreshed = update(&map, &later).pack;
        assert_eq!(refreshed.data.fields[0], other.data.fields[0]);
        assert_eq!(refreshed.data.fields[1], later.data.fields[0]);
        let dates = refreshed
            .data
            .provenance
            .iter()
            .filter(|proof| {
                proof["id"]
                    .as_str()
                    .unwrap()
                    .starts_with("prov:field-boundary:")
            })
            .map(|proof| proof["retrieved_at"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(dates, [other.created_at.as_str()]);
    }
}

#[test]
fn observation_order_table_covers_sources_and_fields() {
    for (row, old_end, old_observed, new_end, new_observed, expected) in [
        (
            1,
            4,
            Some(true),
            7,
            Some(true),
            Some("unqualified-incoming"),
        ),
        (2, 4, Some(true), 7, Some(false), None),
        (3, 4, Some(true), 3, Some(false), Some("older-observation")),
        (4, 4, Some(true), 4, Some(false), Some("tied-observation")),
        (5, 6, Some(false), 7, Some(true), None),
        (
            6,
            6,
            Some(false),
            5,
            Some(true),
            Some("unorderable-against-negative"),
        ),
        (7, 4, None, 7, Some(false), None),
        (
            8,
            6,
            Some(true),
            7,
            Some(false),
            Some("unorderable-contradiction"),
        ),
        (9, 6, Some(true), 7, Some(true), None),
    ] {
        let old = measured(5, old_end, old_observed, old_observed, "prov:retained");
        let mut input = measured(8, new_end, new_observed, new_observed, "prov:incoming");
        if row == 1 {
            let mut stale = proof("prov:stale", new_end);
            stale["coverage_status"] = json!("stale");
            input.data.provenance.push(stale);
            input.data.sources[0]["provenance_ids"] = json!(["prov:incoming", "prov:stale"]);
            input.data.fields[0]["provenance_ids"] = json!(["prov:incoming", "prov:stale"]);
            reseal(&mut input);
        }
        let result = update(&old, &input);
        assert_eq!(
            result.not_applied.len(),
            if expected.is_some() { 2 } else { 0 },
            "row {row}: {result:?}"
        );
        for entry in &result.not_applied {
            assert_eq!(Some(entry.reason), expected, "row {row}, {entry:?}");
        }
        if expected.is_none() {
            assert_eq!(result.pack.data.sources, input.data.sources, "row {row}");
            assert_eq!(result.pack.data.fields, input.data.fields, "row {row}");
            assert_eq!(result.pack.created_at, day(new_end), "row {row}");
        } else {
            assert_eq!(result.pack.data, old.data, "row {row}");
            assert_eq!(result.pack.created_at, old.created_at);
        }
    }
}

#[test]
fn a_source_without_selectors_cannot_date_its_fields() {
    let mut old = measured(5, 4, Some(true), Some(true), "prov:retained");
    let mut input = measured(8, 7, Some(false), Some(false), "prov:incoming");
    for pack in [&mut old, &mut input] {
        pack.data.sources[0]["selectors"] = Value::Null;
        reseal(pack);
    }
    let result = update(&old, &input);
    assert_eq!(result.not_applied.len(), 1, "{result:?}");
    assert_eq!(result.not_applied[0].id, FIELD);
    assert_eq!(result.not_applied[0].reason, "unqualified-incoming");
    assert_eq!(result.pack.data.fields, old.data.fields);
}

#[test]
fn applied_measurements_keep_only_new_deployment_and_old_non_deployment_proofs() {
    let mut old = measured(5, 4, Some(false), Some(false), "prov:stale");
    old.data.provenance[0]["coverage_status"] = json!("stale");
    let mut manual = proof("prov:manual", 4);
    manual["source_type"] = json!("manual-curation");
    old.data.provenance.push(manual);
    old.data.sources[0]["provenance_ids"] = json!(["prov:stale", "prov:manual"]);
    old.data.fields[0]["provenance_ids"] = json!(["prov:stale", "prov:manual"]);
    old.data.fields[0]["refresh_status"] = json!("not-reobserved");
    reseal(&mut old);
    let input = measured(8, 7, Some(true), Some(true), "prov:fresh");
    let result = update(&old, &input);
    assert_eq!(result.pack.data.fields[0]["refresh_status"], Value::Null);
    for rec in [&result.pack.data.sources[0], &result.pack.data.fields[0]] {
        assert_eq!(rec["provenance_ids"], json!(["prov:fresh", "prov:manual"]));
    }
    let older = measured(8, 6, Some(false), Some(false), "prov:older");
    let third = update(&result.pack, &older);
    assert_eq!(third.not_applied.len(), 2);
    assert!(
        third
            .not_applied
            .iter()
            .all(|v| v.reason == "older-observation")
    );
    assert_eq!(third.pack.content_digest, result.pack.content_digest);
}

#[test]
fn own_clock_cannot_qualify_an_unmatched_or_retained_field() {
    let workflow = Workflow::new();
    workflow.confirm();
    let old = measured(5, 4, Some(true), Some(true), "prov:retained");
    let mut input = measured(8, 7, Some(true), Some(true), "prov:fresh");
    let mut out_of_clock = field("env:field:later", "later", SOURCE, "prov:later");
    out_of_clock["observation_window"] = json!(window(6));
    let later = proof("prov:later", 9);
    input.data.provenance.push(later);
    input.data.provenance[1]["observation_window"] = json!(window(6));
    // The retained clock is later than the incoming pack's clock.
    let mut ahead = old.clone();
    ahead.created_at = day(10);
    reseal(&mut ahead);
    input.data.fields.push(out_of_clock.clone());
    reseal(&mut input);
    let applied = update(&ahead, &input);
    assert!(
        !applied
            .pack
            .data
            .fields
            .iter()
            .any(|v| v["path"] == "later")
    );
    assert!(
        applied
            .not_applied
            .iter()
            .any(|v| v.id == "env:field:later" && v.reason == "date-inconsistent")
    );

    let mut old = old;
    old.data.fields.push(out_of_clock);
    old.data
        .provenance
        .push(input.data.provenance.pop().unwrap());
    reseal(&mut old);
    workflow.import(&old, None);
    let before = fs::read(workflow.state()).unwrap();
    let mut later = measured(11, 10, Some(true), Some(true), "prov:later-update");
    let message = refusal(
        workflow.run(workflow.import_action(&later, Some("update")), &[]),
        "PACK_INTEGRITY",
    );
    assert!(
        message.contains("env:field:later")
            && message.contains("retrieved_at")
            && message.contains("2026-01-09")
            && message.contains(&old.created_at),
        "{message}"
    );
    assert_eq!(fs::read(workflow.state()).unwrap(), before);

    later.data.sources[0] = old.data.sources[0].clone();
    later.data.sources[0]["description"] = json!("Metadata applies without moving the clock");
    later.data.fields.clear();
    later.data.provenance = old.data.provenance.clone();
    reseal(&mut later);
    let reply = workflow.import(&later, Some("update"));
    assert_eq!(reply["action"]["pack_updated"], true);
    let active = Workflow::active(&reply);
    assert_eq!(active.created_at, old.created_at);
    assert_eq!(active.data.fields, old.data.fields);
}

fn strict(workflow: &Workflow, pack: &Pack, query: &str, code: i32, expected: &str) {
    let path = workflow.0.join("strict.json");
    write_json(&path, pack);
    let output = workflow
        .command()
        .args(["check", query, "--require-observed", "--json", "--pack"])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], expected, "{result}");
}

#[test]
fn unqualified_array_metadata_cannot_grant_strict_grounding() {
    let workflow = Workflow::new();
    let mut old = simple();
    old.data.values.clear();
    old.data.fields[0]["path"] = json!("items[]");
    old.data.fields[0]["data_type"] = json!("unknown");
    old.data.fields[0]["is_array"] = json!(false);
    old.data
        .fields
        .push(field("env:field:user-string", "user", SOURCE, LEGACY));
    reseal(&mut old);
    let mut input = old.clone();
    input.data.fields[0]["evidence_kind"] = json!("declared");
    input.data.fields[0]["coverage"] = json!({"declared":true});
    input.data.fields[0]["data_type"] = json!("array");
    input.data.fields[0]["description"] = json!("A description");
    input.data.fields[0]["schema_variant"] = json!("Example schema");
    input.data.fields[1]["data_type"] = json!("unknown");
    reseal(&mut input);
    let result = update(&old, &input);
    let kept = &result.pack.data.fields[0];
    assert_eq!(kept["data_type"], "unknown");
    assert_eq!(kept["is_array"], false);
    assert_eq!(kept["description"], "A description");
    assert_eq!(kept["schema_variant"], "Example schema");
    assert_eq!(result.pack.data.fields[1]["data_type"], "string");
    let query = "#repo=example_repo #type=example_type | array:length(\"items[]\")";
    for pack in [&old, &input, &result.pack] {
        strict(&workflow, pack, query, 1, "needs-context");
    }
}

#[test]
fn discovery_field_reidentification_preserves_scope_across_updates() {
    let workflow = Workflow::new();
    let discovery = "prov:mcp:20260107T000000Z:2a0f21ac34ae9baa:population:0";
    let mut old = measured(5, 4, Some(true), Some(true), "prov:retained");
    old.data.provenance.push(proof(discovery, 7));
    reseal(&mut old);
    let mut input = measured(8, 7, Some(true), Some(true), discovery);
    input.data.provenance[0]["canonical_source"] = json!(MCP);
    input.data.provenance.push(proof("prov:older-source", 3));
    input.data.sources[0]["evidence"] = json!({"observed":false,"observation_window":window(3)});
    input.data.sources[0]["provenance_ids"] = json!(["prov:older-source"]);
    reseal(&mut input);
    let first = update(&old, &input);
    assert_eq!(first.pack.data.sources[0], old.data.sources[0]);
    assert_eq!(first.not_applied[0].reason, "older-observation");

    let mut narrower = measured(10, 9, Some(false), Some(false), "prov:narrower");
    narrower.data.sources[0]["name"] = json!("Renamed");
    narrower.data.sources[0]["selectors"]["event_family"] = json!("Example");
    let mut family = narrower.data.fields[0].clone();
    family["id"] = json!("env:field:family-only");
    family["path"] = json!("family_only");
    family["coverage"]["observed"] = json!(true);
    narrower.data.fields.push(family);
    narrower.data.values.push(sample(
        "env:value:family-only",
        "env:field:family-only",
        "sample",
        json!("blue"),
        "prov:narrower",
    ));
    reseal(&mut narrower);
    let second = update(&first.pack, &narrower);
    assert_eq!(second.not_applied.len(), 4);
    assert!(
        second
            .not_applied
            .iter()
            .all(|v| v.reason == "discovery-evidence-selector-kept")
    );
    assert_eq!(second.pack.data.sources[0]["name"], "Renamed");
    assert_eq!(second.pack.data.sources[0]["selectors"], selectors());
    assert_eq!(second.pack.data.fields, first.pack.data.fields);
    assert_eq!(second.counts.fields_added, 0);
    assert_eq!(second.pack.data.values, first.pack.data.values);
    assert!(
        !second
            .pack
            .data
            .provenance
            .iter()
            .any(|v| v["id"] == "prov:narrower")
    );
    strict(
        &workflow,
        &second.pack,
        "#repo=example_repo #type=example_type | #type=* | family_only=* | count()",
        1,
        "needs-context",
    );
    strict(
        &workflow,
        &second.pack,
        "#repo=example_repo #type=example_type | user=* | count()",
        0,
        "ready",
    );
}

#[test]
fn selector_scope_checks_measurement_metadata_incoming_proof_and_promoted_ids() {
    let old = simple();
    let mut input = old.clone();
    input.data.sources[0]["selectors"]["event_family"] = json!("Example");
    reseal(&mut input);
    assert_eq!(
        update(&old, &input).pack.data.sources[0]["selectors"]["event_family"],
        "Example"
    );
    let scope = serde_json::from_value(selectors()).unwrap();
    let promoted = BTreeSet::from([cqlmatic::discovery::source_id(&scope)]);
    let result = environment::import_update(&old, &input, &promoted).unwrap();
    assert_eq!(
        result.not_applied[0].reason,
        "discovery-evidence-selector-kept"
    );

    let mut sources_only = old.clone();
    sources_only.data.sources[0]["evidence"] = json!({"discovery_depth":"sources-only"});
    reseal(&mut sources_only);
    assert_eq!(
        update(&sources_only, &input).not_applied[0].reason,
        "discovery-evidence-selector-kept"
    );

    let mut measured_fields = measured(5, 4, Some(true), Some(true), LEGACY);
    measured_fields.data.sources[0]["evidence"]["measured_fields"] = json!(["user"]);
    reseal(&mut measured_fields);
    assert_eq!(
        update(&measured_fields, &input).not_applied[0].reason,
        "discovery-evidence-selector-kept"
    );

    let discovery = "prov:api:20260104T000000Z:2a0f21ac34ae9baa:population:0";
    let mut api_proof = proof(discovery, 4);
    api_proof["source_type"] = json!("ngsiem-api");
    api_proof["canonical_source"] = json!("Falcon NG-SIEM search API");
    input.data.provenance.push(api_proof);
    input.data.values[0]["provenance_ids"] = json!([discovery]);
    reseal(&mut input);
    assert_eq!(
        update(&old, &input).not_applied[0].reason,
        "discovery-evidence-selector-kept"
    );
}

#[test]
fn value_updates_union_proof_and_conflicting_annotations_remain_retained() {
    let old = simple();
    let mut input = simple();
    input.data.values[0]["id"] = json!("env:value:alternate");
    input.data.values[0]["meaning"] = json!("The blue category");
    input.data.values[0]["sanitized"] = json!(false);
    input.data.values[0]["provenance_ids"] = json!(["prov:added"]);
    input.data.provenance.push(proof("prov:added", 5));
    input.data.annotations[0]["notes"] = json!("Losing review");
    reseal(&mut input);
    let result = update(&old, &input);
    assert_eq!(result.counts.values_updated, 1);
    assert_eq!(result.pack.data.values.len(), 1);
    let value = &result.pack.data.values[0];
    assert_eq!(value["id"], old.data.values[0]["id"]);
    assert_eq!(value["meaning"], "The blue category");
    assert_eq!(value["sanitized"], false);
    assert_eq!(value["provenance_ids"], json!([LEGACY, "prov:added"]));
    assert_eq!(result.pack.data.annotations, old.data.annotations);
    assert_eq!(result.not_applied[0].reason, "retained-annotation-kept");
}

#[test]
fn append_uses_input_digest_after_promotion_without_masking_cumulative_conflicts() {
    let workflow = Workflow::new();
    workflow.confirm();
    let extra = pack(
        5,
        PackData {
            sources: vec![source(
                "env:repo:other",
                json!({"repo":"other"}),
                "prov:other",
            )],
            provenance: vec![proof("prov:other", 4)],
            ..PackData::default()
        },
    );
    let base = simple();
    let first = workflow.import(&extra, None);
    assert!(
        first["status"]["active_pack"]
            .get("input_content_digest")
            .is_none()
    );
    let second = workflow.import(&base, None);
    assert_eq!(
        second["status"]["active_pack"]["input_content_digest"],
        base.content_digest
    );
    let cumulative = Workflow::active(&second);
    let done = workflow.finish(workflow.call(workflow.prepare(6, 7)));
    assert!(
        done["status"]["active_pack"]
            .get("input_content_digest")
            .is_none()
    );
    let before = fs::read(workflow.state()).unwrap();
    assert_eq!(
        workflow.import(&base, None)["action"]["already_imported"],
        true
    );
    assert_eq!(fs::read(workflow.state()).unwrap(), before);
    let message = refusal(
        workflow.run(workflow.import_action(&cumulative, None), &[]),
        "PACK_INTEGRITY",
    );
    assert!(message.contains(SOURCE), "{message}");
    assert_eq!(fs::read(workflow.state()).unwrap(), before);

    // Use the earlier snapshot so the promoted run is the only discovery marker.
    let mut without_markers = read_json(&workflow.state());
    without_markers["active_pack"] = second["status"]["active_pack"].clone();
    write_json(&workflow.state(), &without_markers);
    let mut narrower = base;
    narrower.data.sources[0]["selectors"]["event_family"] = json!("Restricted");
    reseal(&mut narrower);
    let reply = workflow.import(&narrower, Some("update"));
    assert_eq!(reply["action"]["pack_updated"], false);
    assert_eq!(
        reply["action"]["not_applied"][0]["reason"],
        "discovery-evidence-selector-kept"
    );

    let discovery_only = Workflow::new();
    discovery_only.confirm();
    let done = discovery_only.finish(discovery_only.call(discovery_only.prepare(6, 7)));
    assert!(
        done["status"]["active_pack"]
            .get("input_content_digest")
            .is_none()
    );
    let reply = discovery_only.import(&extra, None);
    assert_eq!(
        reply["status"]["active_pack"]["input_content_digest"],
        extra.content_digest
    );
}

#[test]
fn status_shows_whether_the_last_import_was_saved() {
    let saved_as = |workflow: &Workflow, pack: &Pack| {
        let file = workflow.0.join("submitted.json");
        write_json(&file, pack);
        let mut command = workflow.command();
        command.args(["env", "inspect", "--summary"]).arg(file);
        let pack_id = success(command.output().unwrap())["pack_id"].clone();
        let mut command = workflow.command();
        command.args(["status", "--json", "--summary", "--state"]);
        let status = success(command.arg(workflow.state()).output().unwrap());
        let active = &status["active_pack"];
        let digest = active
            .get("input_content_digest")
            .or(active.get("content_digest"));
        assert!(pack_id.is_string());
        digest == Some(&pack_id)
    };
    let first = simple();
    let later = pack(
        5,
        PackData {
            sources: vec![source(
                "env:repo:other",
                json!({"repo":"other"}),
                "prov:other",
            )],
            provenance: vec![proof("prov:other", 4)],
            ..PackData::default()
        },
    );
    for mode in ["append", "update"] {
        let workflow = Workflow::new();
        workflow.confirm();
        for pack in [&first, &later] {
            assert!(!saved_as(&workflow, pack), "{mode}");
            let reply = workflow.import(pack, Some(mode));
            assert_eq!(reply["action"]["pack_updated"], true, "{mode}");
            assert!(saved_as(&workflow, pack), "{mode}");

            let before = fs::read(workflow.state()).unwrap();
            let repeat = workflow.import(pack, Some(mode));
            assert_eq!(repeat["action"]["pack_updated"], false, "{mode}");
            let action = workflow.import_action(pack, Some(mode));
            let brief = success(workflow.run(action, &["--brief"]));
            for key in ["pack_updated", "already_imported"] {
                assert_eq!(brief["action"].get(key), repeat["action"].get(key), "{key}");
            }
            assert_eq!(fs::read(workflow.state()).unwrap(), before, "{mode}");
        }
        // Only the last import can be recognized.
        assert!(!saved_as(&workflow, &first), "{mode}");
    }
}

#[test]
fn update_reevaluates_replayed_inputs_and_unchanged_evidence() {
    let workflow = Workflow::new();
    workflow.confirm();
    let mut original = simple();
    original.data.sources[0]["selectors"]["event_family"] = json!("Example");
    original.data.sources[0]["description"] = json!("Original description");
    reseal(&mut original);
    workflow.import(&original, None);
    let mut changed = original.clone();
    changed.data.sources[0]["selectors"] = selectors();
    changed.data.sources[0]["description"] = json!("Revised description");
    reseal(&mut changed);
    let reply = workflow.import(&changed, Some("update"));
    assert_eq!(reply["action"]["not_applied"], json!([]));
    assert_eq!(reply["action"]["counts"]["fields_unchanged"], 1);
    assert_eq!(reply["action"]["counts"]["sources_updated"], 1);
    let restored = workflow.import(&original, Some("update"));
    assert_eq!(restored["action"]["pack_updated"], true);
    assert_eq!(Workflow::active(&restored).data, original.data);
    let before = fs::read(workflow.state()).unwrap();
    let repeat = workflow.import(&original, Some("update"));
    assert_eq!(repeat["action"]["pack_updated"], false);
    assert_eq!(repeat["action"]["counts"]["sources_unchanged"], 1);
    assert_eq!(repeat["action"]["not_applied"], json!([]));
    assert_eq!(fs::read(workflow.state()).unwrap(), before);
}

#[test]
fn imported_digests_are_validated_without_changing_reconciliation() {
    let workflow = Workflow::new();
    workflow.confirm();
    workflow.import(&simple(), None);
    workflow.call(json!({"kind":"reconcile","reviewed_at":day(5)}));
    let stored = read_json(&workflow.state());
    let before: InventoryState = serde_json::from_value(stored.clone()).unwrap();
    let evidence = before.evidence_digest().unwrap();
    assert_eq!(
        before.reconciled_evidence_sha256.as_deref(),
        Some(evidence.as_str())
    );
    let mut after = before;
    let digest = "a".repeat(64);
    after.active_pack.as_mut().unwrap().input_content_digest = Some(digest.clone());
    after.packs[0].input_content_digest = Some(digest.clone());
    after.validate().unwrap();
    assert_eq!(after.evidence_digest().unwrap(), evidence);
    assert_eq!(
        after.reconciled_evidence_sha256.as_deref(),
        Some(evidence.as_str())
    );

    for invalid_digest in ["A".repeat(64), "a".repeat(63), "g".repeat(64)] {
        after.packs[0].input_content_digest = Some(invalid_digest);
        assert!(after.validate().is_err());
    }
    after.packs[0].input_content_digest = Some(digest);
    after.packs[0].discovery_run = Some("example-run".into());
    assert!(after.validate().is_err());
}

#[test]
fn projections_cap_summary_and_keep_brief_to_counts() {
    let workflow = Workflow::new();
    workflow.confirm();
    let mut old = measured(5, 4, Some(true), Some(true), LEGACY);
    let fields: Vec<_> = (0..25)
        .map(|i| {
            let mut f = old.data.fields[0].clone();
            f["id"] = json!(format!("env:field:private-example-{i}"));
            f["path"] = json!(format!("private_example_{i}"));
            f
        })
        .collect();
    old.data.fields = fields;
    reseal(&mut old);
    workflow.import(&old, None);
    let mut input = old.clone();
    for field in &mut input.data.fields {
        field["coverage"]["observed"] = json!(false);
    }
    reseal(&mut input);
    let request = workflow.import_action(&input, Some("update"));
    let full = workflow.call(request.clone());
    assert_eq!(full["action"]["mode"], "update");
    assert_eq!(full["action"]["pack_updated"], false);
    assert_eq!(full["action"]["counts"]["fields_unchanged"], 25);
    let skipped = full["action"]["not_applied"].as_array().unwrap();
    assert_eq!(skipped.len(), 25);
    let summary = success(workflow.run(request.clone(), &["--summary"]));
    assert_eq!(summary["action"]["not_applied_count"], 25);
    assert_eq!(summary["action"]["not_applied"], json!(skipped[..20]));
    let brief = workflow.run(request, &["--brief"]);
    assert!(brief.stdout.len() <= 4096);
    let text = String::from_utf8(brief.stdout.clone()).unwrap();
    for sensitive in [
        "private-example",
        "example_repo",
        "input.json",
        "inventory.json",
        "selectors",
    ] {
        assert!(!text.contains(sensitive), "{text}");
    }
    let brief = success(brief);
    assert_eq!(
        brief["action"],
        json!({"counts":full["action"]["counts"],"not_applied_count":25,"pack_updated":false})
    );
}

#[test]
fn future_dates_tampered_packs_and_environment_mismatch_are_refused_atomically() {
    let workflow = Workflow::new();
    workflow.confirm();
    let before = fs::read(workflow.state()).unwrap();
    let mut input = simple();
    input.created_at = "2099-01-01T00:00:00Z".into();
    reseal(&mut input);
    for mode in ["append", "update"] {
        let request = workflow.import_action(&input, Some(mode));
        let message = refusal(workflow.run(request, &[]), "INVENTORY_INPUT");
        assert!(message.contains(&input.created_at) && message.contains("created_at"));
        assert_eq!(fs::read(workflow.state()).unwrap(), before);
    }
    let mut input = simple();
    input.data.sources[0]["name"] = json!("Unsealed edit");
    refusal(
        workflow.run(workflow.import_action(&input, Some("update")), &[]),
        "PACK_DIGEST",
    );
    input.environment.view = "different-view".into();
    reseal(&mut input);
    refusal(
        workflow.run(workflow.import_action(&input, Some("update")), &[]),
        "PACK_ENVIRONMENT_MISMATCH",
    );
    assert_eq!(fs::read(workflow.state()).unwrap(), before);
}

#[test]
fn remediation_removes_legacy_restrictions_and_discovery_promotes() {
    let workflow = Workflow::new();
    workflow.confirm();
    let mut old = simple();
    old.data.sources[0]["name"] = json!("Example legacy name");
    old.data.sources[0]["inventory_status"] = json!("stale");
    old.data.sources[0]["evidence"] = json!({"observed":false});
    old.data.sources[0]["selectors"]["event_family"] = json!("Example");
    old.data.sources[0]["selectors"]["sourcetype"] = json!("legacy_type");
    reseal(&mut old);
    workflow.import(&old, None);
    let saved = read_json(&workflow.state());
    let source_id = &saved["sources"][0]["id"];
    workflow.call(
        json!({"kind":"review-source","source_id":source_id,"purpose":"Local examples",
        "data_model":"Synthetic observations","reviewed_at":day(5),"evidence":"Local fixture"}),
    );
    workflow.call(
        json!({"kind":"parser-not-applicable","source_id":source_id,"reason":"falcon-sensor-native",
        "reviewed_at":day(5),"evidence":"Local fixture"}),
    );
    let saved = read_json(&workflow.state());
    let prepare = workflow.prepare(6, 7);
    let message = refusal(workflow.run(prepare.clone(), &[]), "INVENTORY_INPUT");
    assert!(message.contains("To remove or update an imported restriction on a source without discovery measurements, build a valid updated pack with `cqlmatic env import --from JSONL_DIR --environment ENV_JSON --out PACK_JSON` (keep the source's current name, omit the restriction from selectors; fields.jsonl may be empty) and submit import-pack with mode \"update\"."), "{message}");

    let dir = workflow.0.join("jsonl");
    fs::create_dir(&dir).unwrap();
    let mut minimal = source(SOURCE, selectors(), "prov:manual");
    minimal["name"] = old.data.sources[0]["name"].clone();
    minimal["description"] = json!("Updated source description");
    minimal["inventory_status"] = json!("inventoried");
    let mut manual = proof("prov:manual", 5);
    manual["source_type"] = json!("manual-curation");
    manual["canonical_source"] = json!("Manual entry");
    manual["coverage_status"] = json!("declared-only");
    fs::write(
        dir.join("sources.jsonl"),
        serde_json::to_vec(&minimal).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("provenance.jsonl"),
        serde_json::to_vec(&manual).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("fields.jsonl"), []).unwrap();
    let environment = workflow.0.join("environment.json");
    write_json(&environment, &target());
    let pack = workflow.0.join("converted.json");
    let output = workflow
        .command()
        .args(["env", "import", "--from"])
        .arg(dir)
        .arg("--environment")
        .arg(environment)
        .arg("--out")
        .arg(&pack)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let request = json!({"kind":"import-pack","mode":"update","pack_file":pack});
    let reply = workflow.call(request.clone());
    assert_eq!(reply["action"]["pack_updated"], true);
    let after = read_json(&workflow.state());
    assert_eq!(after["sources"][0]["review"], saved["sources"][0]["review"]);
    assert_eq!(
        after["sources"][0]["binding"],
        saved["sources"][0]["binding"]
    );
    let active = Workflow::active(&reply);
    assert_eq!(active.data.fields, old.data.fields);
    assert_eq!(active.data.sources[0]["name"], minimal["name"]);
    assert_eq!(
        active.data.sources[0]["description"],
        minimal["description"]
    );
    assert_eq!(active.data.sources[0]["selectors"], selectors());
    assert_eq!(
        active.data.sources[0]["evidence"],
        old.data.sources[0]["evidence"]
    );
    assert_eq!(active.data.sources[0]["inventory_status"], "stale");
    let brief = workflow.run(request, &["--brief"]);
    let brief_bytes = brief.stdout.len();
    assert!(brief_bytes <= 4096);
    let brief = success(brief);
    let done = workflow.finish(workflow.call(prepare));
    assert_eq!(active.created_at, old.created_at);
    assert_eq!(
        Workflow::active(&done).data.sources[0]["name"],
        minimal["name"]
    );
    assert!(done["status"]["active_pack"]["discovery_run"].is_string());
    let run_dir = Path::new(
        done["status"]["active_pack"]["discovery_run"]
            .as_str()
            .unwrap(),
    );
    let promoted_pack = run_dir.parent().unwrap().join("pack.json");
    assert_eq!(
        done["status"]["active_pack"]["path"],
        json!(std::path::absolute(promoted_pack).unwrap()),
    );
    println!(
        "env import succeeded with empty fields.jsonl; update cleared both restrictions and preserved the source name and snapshot clock; discovery completed after {} answers and promoted the active pack; brief {brief_bytes} bytes ({} skipped).",
        done["action"]["relay"]["answered"], brief["action"]["not_applied_count"]
    );
}

#[test]
fn own_clock_prevents_strengthening_an_applied_or_retained_key() {
    let wf = Workflow::new();
    wf.confirm();
    let mut old = simple();
    old.created_at = day(12);
    reseal(&mut old);
    wf.import(&old, None);

    // Incoming field links an on-time proof (day 4) and a post-clock proof (day 10) in a day-6 pack.
    let mut first = measured(6, 4, Some(true), Some(true), "prov:on-time");
    let mut later = proof("prov:too-late", 4);
    later["retrieved_at"] = json!(day(10));
    first.data.provenance.push(later);
    first.data.fields[0]["provenance_ids"] = json!(["prov:on-time", "prov:too-late"]);
    reseal(&mut first);
    let r = wf.import(&first, Some("update"));
    assert_eq!(
        Workflow::active(&r).data.fields[0]["provenance_ids"],
        json!(["prov:on-time"])
    );

    // A day-8 negative correction for the same window must beat the day-4 key.
    let mut correcting = measured(9, 4, Some(true), Some(false), "prov:corrected");
    correcting.data.provenance[0]["retrieved_at"] = json!(day(8));
    reseal(&mut correcting);
    let r = wf.import(&correcting, Some("update"));
    assert_eq!(
        Workflow::active(&r).data.fields[0]["coverage"]["observed"],
        false
    );
    let q = "#repo=example_repo #type=example_type | user=* | count()";
    strict(&wf, &Workflow::active(&r), q, 1, "needs-context");

    // A retained field that already has an on-time key (day 4) plus a post-clock proof (day 10)
    // must refuse an unrelated update that advances the cumulative clock past day 10.
    let mut retained_two = measured(6, 4, Some(true), Some(true), "prov:on-time");
    let mut later_ret = proof("prov:too-late", 4);
    later_ret["retrieved_at"] = json!(day(10));
    retained_two.data.provenance.push(later_ret);
    retained_two.data.fields[0]["provenance_ids"] = json!(["prov:on-time", "prov:too-late"]);
    reseal(&mut retained_two);
    let mut unrelated = measured(12, 11, Some(true), Some(true), "prov:unrelated");
    unrelated.data.fields[0]["id"] = json!("env:field:other");
    unrelated.data.fields[0]["path"] = json!("other");
    reseal(&mut unrelated);
    let err = environment::import_update(&retained_two, &unrelated, &BTreeSet::new())
        .expect_err("strengthening a retained field key must refuse");
    assert_eq!(err.code, "PACK_INTEGRITY");
    assert!(err.message.contains("retrieved_at"), "{}", err.message);
}

#[test]
fn retained_and_unmatched_inventoried_sources_never_gain_measurement_authority() {
    let wf = Workflow::new();
    wf.confirm();
    let mut old = measured(8, 4, Some(false), Some(true), "prov:old");
    old.data.sources[0]["inventory_status"] = json!("inventoried");
    reseal(&mut old);
    wf.import(&old, None);

    // Retained inventoried negative (day 8) has no ordering key; incoming window starting day 5
    // is <= day 8 so row 6 keeps the negative.
    let mut inc = measured(8, 6, Some(true), Some(true), "prov:new");
    inc.data.fields.clear();
    reseal(&mut inc);
    let reply = wf.import(&inc, Some("update"));
    assert_eq!(
        reply["action"]["not_applied"],
        json!([{"collection":"sources","id":SOURCE,"reason":"unorderable-against-negative"}])
    );
    let q = "#repo=example_repo #type=example_type | user=* | count()";
    strict(&wf, &Workflow::active(&reply), q, 1, "needs-context");

    // Unmatched inventoried source with post-clock retrieval (day 10 in day 5 pack) imported into
    // day 12 inventory must be blocked as date-inconsistent rather than gaining a reader key.
    let wf2 = Workflow::new();
    wf2.confirm();
    let mut base = simple();
    base.created_at = day(12);
    reseal(&mut base);
    wf2.import(&base, None);
    let mut post_clock_inv = measured(5, 4, Some(false), None, "prov:new");
    post_clock_inv.data.sources[0]["selectors"] = json!({"repo":"other"});
    post_clock_inv.data.sources[0]["inventory_status"] = json!("inventoried");
    post_clock_inv.data.provenance[0]["retrieved_at"] = json!(day(10));
    post_clock_inv.data.fields.clear();
    reseal(&mut post_clock_inv);
    let r = wf2.import(&post_clock_inv, Some("update"));
    assert_eq!(r["action"]["pack_updated"], false);
    assert_eq!(
        r["action"]["not_applied"],
        json!([{"collection":"sources","id":SOURCE,"reason":"date-inconsistent"}])
    );
    assert_eq!(Workflow::active(&r).data.sources.len(), 1);
}

#[test]
fn applied_value_observations_advance_cumulative_clock_without_display_only_bumps() {
    let wf = Workflow::new();
    wf.confirm();
    let mut old = simple();
    let mut absent = field("env:field:absent", "absent", SOURCE, LEGACY);
    absent["coverage"]["observed"] = json!(false);
    old.data.fields.push(absent);
    reseal(&mut old);
    wf.import(&old, None);

    // Display-only value edit (same proof) must not advance the clock.
    let mut display_only = old.clone();
    display_only.created_at = day(12);
    display_only.data.values[0]["meaning"] = json!("Clarified sample");
    reseal(&mut display_only);
    let d = wf.import(&display_only, Some("update"));
    assert_eq!(Workflow::active(&d).created_at, day(5));

    // Adding a qualifying own-clock deployment proof to a value must advance the clock to day 10.
    let mut inc = Workflow::active(&d);
    inc.created_at = day(12);
    inc.data.values[0]["provenance_ids"] = json!(["prov:new"]);
    inc.data.values[0]["meaning"] = json!("Latest sample");
    inc.data.provenance.push(proof("prov:new", 10));
    reseal(&mut inc);
    let r = wf.import(&inc, Some("update"));
    assert_eq!(Workflow::active(&r).created_at, day(10));

    // The value's newer date must leave the field's original day-5 boundary intact.
    let mut earlier = measured(8, 7, Some(true), Some(true), "prov:day7");
    earlier.data.fields[0]["path"] = json!("absent");
    earlier.data.fields[0]["id"] = json!("env:field:absent");
    reseal(&mut earlier);
    let second = wf.import(&earlier, Some("update"));
    let q = "#repo=example_repo #type=example_type | absent=* | count()";
    strict(&wf, &Workflow::active(&second), q, 0, "ready");
}

#[test]
fn collision_reidentified_selectorless_sources_and_values_replay_idempotently() {
    // Selectorless source colliding with an empty-object selector source.
    let wf = Workflow::new();
    wf.confirm();
    let mut old = simple();
    old.data.sources[0]["selectors"] = json!({});
    reseal(&mut old);
    wf.import(&old, None);
    let mut input = old;
    input.data.sources[0]["selectors"] = Value::Null;
    reseal(&mut input);
    let first = wf.import(&input, Some("update"));
    assert_eq!(first["action"]["pack_updated"], true);
    assert_eq!(Workflow::active(&first).data.sources.len(), 2);
    for _ in 0..2 {
        let replay = wf.import(&input, Some("update"));
        assert_eq!(replay["action"]["pack_updated"], false);
        let p = Workflow::active(&replay);
        assert_eq!(p.data.sources.len(), 2);
        assert_eq!(p.data.fields.len(), 2);
        assert_eq!(p.data.values.len(), 2);
        assert_eq!(p.data.annotations.len(), 2);
    }

    // Colliding value under an ambiguous key replays idempotently without growing snapshots.
    let wf2 = Workflow::new();
    wf2.confirm();
    let mut base = simple();
    for name in ["env:value:other-green", "env:value:third-green"] {
        base.data
            .values
            .push(sample(name, FIELD, "sample", json!("green"), LEGACY));
    }
    reseal(&mut base);
    wf2.import(&base, None);
    let mut incoming = simple();
    incoming.data.values[0]["value"] = json!("green");
    incoming.data.values[0]["meaning"] = json!("Imported green");
    reseal(&mut incoming);
    let first = wf2.import(&incoming, Some("update"));
    assert_eq!(first["action"]["pack_updated"], true);
    assert_eq!(Workflow::active(&first).data.values.len(), 4);
    let snapshots_after_first = read_json(&wf2.state())["packs"].as_array().unwrap().len();
    for _ in 0..2 {
        let replay = wf2.import(&incoming, Some("update"));
        assert_eq!(replay["action"]["pack_updated"], false);
        assert_eq!(Workflow::active(&replay).data.values.len(), 4);
        assert_eq!(
            read_json(&wf2.state())["packs"].as_array().unwrap().len(),
            snapshots_after_first
        );
    }
}

#[test]
fn multiple_incoming_values_preserve_both_meanings_independent_of_order() {
    let old = simple();
    let mut inc = old.clone();
    inc.data.values[0]["meaning"] = json!("Analyst A's meaning");
    let mut peer = inc.data.values[0].clone();
    peer["id"] = json!("env:value:independent");
    peer["meaning"] = json!("Analyst B's meaning");
    inc.data.values.push(peer);
    reseal(&mut inc);

    for _ in 0..2 {
        let wf = Workflow::new();
        wf.confirm();
        wf.import(&old, None);
        let r = wf.import(&inc, Some("update"));
        let p = Workflow::active(&r);
        assert_eq!(p.data.values.len(), 2);
        let original_id = old.data.values[0]["id"].as_str().unwrap();
        assert_eq!(
            by_id(&p.data.values, original_id)["meaning"],
            "Analyst A's meaning"
        );
        assert_eq!(
            by_id(&p.data.values, "env:value:independent")["meaning"],
            "Analyst B's meaning"
        );
        inc.data.values.reverse();
        reseal(&mut inc);
    }
}

#[test]
fn folded_field_matches_exact_id_value_correction_in_place() {
    let wf = Workflow::new();
    wf.confirm();
    let mut old = measured(5, 4, Some(true), Some(true), "prov:prior");
    old.data.fields[0]["is_tag"] = json!(true);
    old.data.fields[0]["path"] = json!("#user");
    let mut alias = old.data.fields[0].clone();
    alias["id"] = json!("env:field:alias");
    alias["path"] = json!("user");
    old.data.fields.push(alias);
    let mut v = sample(
        "env:value:green",
        "env:field:alias",
        "sample",
        json!("green"),
        "prov:prior",
    );
    v["meaning"] = json!("Old meaning");
    old.data.values.push(v.clone());
    reseal(&mut old);
    wf.import(&old, None);

    let mut inc = measured(8, 7, Some(true), Some(true), "prov:fresh");
    inc.data.fields[0]["is_tag"] = json!(true);
    v["field_id"] = json!(FIELD);
    v["meaning"] = json!("Corrected meaning");
    v["provenance_ids"] = json!(["prov:fresh"]);
    inc.data.values.push(v);
    reseal(&mut inc);

    let r = wf.import(&inc, Some("update"));
    let p = Workflow::active(&r);
    assert_eq!(p.data.fields.len(), 1);
    assert_eq!(p.data.values.len(), 1);
    assert_eq!(p.data.values[0]["id"], "env:value:green");
    assert_eq!(p.data.values[0]["field_id"], FIELD);
    assert_eq!(p.data.values[0]["meaning"], "Corrected meaning");
    assert_eq!(
        p.data.values[0]["provenance_ids"],
        json!(["prov:prior", "prov:fresh"])
    );
    assert_eq!(r["action"]["counts"]["values_added"], 0);
}

#[test]
fn unchanged_retained_duplicate_tag_group_reimports_idempotently_and_preserves_additions() {
    let source2 = "env:repo:second";
    let selectors2 = json!({"repo":"second_repo","type":"second_type"});
    let mut legacy_tag = field(
        "env:field:example:Cps-version",
        "#Cps.version",
        SOURCE,
        LEGACY,
    );
    legacy_tag["is_tag"] = json!(true);
    legacy_tag["description"] = json!("Legacy tag spelling");
    legacy_tag["observation_window"] = json!(window(4));

    let mut discovered_tag = field(
        "env:field:deadbeef12345678:#Cps.version",
        "Cps.version",
        SOURCE,
        "prov:disc-old",
    );
    discovered_tag["is_tag"] = json!(true);
    discovered_tag["observation_window"] = json!(window(4));

    let mut hyphen_tag = field(
        "env:field:example:Cps-hyphen",
        "Cps-version",
        SOURCE,
        LEGACY,
    );
    hyphen_tag["is_tag"] = json!(true);
    let data_dot = field("env:field:example:Cps-data", "Cps.version", SOURCE, LEGACY);
    let data_hash = field(
        "env:field:example:Cps-hash-data",
        "#Cps.version",
        SOURCE,
        LEGACY,
    );

    let mut src2 = source(source2, selectors2.clone(), LEGACY);
    src2["evidence"] = json!({"observed":true,"observation_window":window(4)});
    let mut src2_field = field("env:field:second:host", "host", source2, LEGACY);
    src2_field["observation_window"] = json!(window(4));

    let old = pack(
        5,
        PackData {
            sources: vec![source(SOURCE, selectors(), LEGACY), src2],
            fields: vec![
                legacy_tag.clone(),
                discovered_tag.clone(),
                hyphen_tag.clone(),
                data_dot.clone(),
                data_hash.clone(),
                src2_field,
            ],
            values: vec![
                sample(
                    "env:value:cps-legacy",
                    "env:field:example:Cps-version",
                    "sample",
                    json!("1.0"),
                    LEGACY,
                ),
                sample(
                    "env:value:cps-disc",
                    "env:field:deadbeef12345678:#Cps.version",
                    "sample",
                    json!("2.0"),
                    "prov:disc-old",
                ),
            ],
            provenance: vec![proof(LEGACY, 4), proof("prov:disc-old", 4)],
            annotations: vec![annotation(SOURCE, "Retained source review")],
        },
    );

    // Copy the active pack, refresh the second source via discovery merge, and add an unrelated
    // field on the first source; update mode must exempt the unchanged retained duplicate group.
    let mut s2_discovery_src = source(source2, selectors2, "prov:s2-fresh");
    s2_discovery_src["evidence"] = json!({"observed":true,"observation_window":window(7)});
    let mut s2_discovery_field = field("env:field:second:host", "host", source2, "prov:s2-fresh");
    s2_discovery_field["observation_window"] = json!(window(7));
    let s2_discovery = pack(
        8,
        PackData {
            sources: vec![s2_discovery_src],
            fields: vec![s2_discovery_field],
            provenance: vec![proof("prov:s2-fresh", 7)],
            ..PackData::default()
        },
    );
    let mut copied = environment::merge(&old, &s2_discovery).unwrap();
    let mut unrelated = field("env:field:example:extra", "extra", SOURCE, "prov:s2-fresh");
    unrelated["observation_window"] = json!(window(7));
    copied.data.fields.push(unrelated.clone());
    reseal(&mut copied);

    let first = update(&old, &copied);
    assert!(first.not_applied.is_empty(), "{:?}", first.not_applied);
    assert_eq!(first.counts.reidentified.fields, 0);
    assert_eq!(first.counts.reidentified.values, 0);
    assert_eq!(first.counts.fields_added, 1);
    assert_eq!(first.counts.fields_updated, 1);
    assert_eq!(first.counts.fields_unchanged, 5);
    assert_eq!(
        by_id(&first.pack.data.fields, "env:field:example:Cps-version"),
        &legacy_tag
    );
    assert_eq!(
        by_id(
            &first.pack.data.fields,
            "env:field:deadbeef12345678:#Cps.version"
        ),
        &discovered_tag
    );
    assert_eq!(
        by_id(&first.pack.data.fields, "env:field:example:Cps-hyphen"),
        &hyphen_tag
    );
    assert_eq!(
        by_id(&first.pack.data.fields, "env:field:example:Cps-data"),
        &data_dot
    );
    assert_eq!(
        by_id(&first.pack.data.fields, "env:field:example:Cps-hash-data"),
        &data_hash
    );
    assert_eq!(
        by_id(&first.pack.data.fields, "env:field:example:extra"),
        &unrelated
    );
    assert_eq!(
        by_id(&first.pack.data.values, "env:value:cps-legacy")["field_id"],
        "env:field:example:Cps-version"
    );
    assert_eq!(
        by_id(&first.pack.data.values, "env:value:cps-disc")["field_id"],
        "env:field:deadbeef12345678:#Cps.version"
    );
    assert_eq!(first.pack.data.annotations, old.data.annotations);

    // Repeating the update makes no semantic changes and keeps the exact content digest.
    let second = update(&first.pack, &copied);
    assert!(second.not_applied.is_empty());
    assert_eq!(second.pack.content_digest, first.pack.content_digest);
    assert_eq!(second.pack.data, first.pack.data);

    // Reimporting the active pack itself is a no-op.
    let self_import = update(&first.pack, &first.pack);
    assert_eq!(self_import.pack.content_digest, first.pack.content_digest);
    assert_eq!(
        self_import.counts.fields_unchanged,
        first.pack.data.fields.len()
    );

    // Source ID remapping still recognizes the unchanged retained duplicate group cleanly.
    let mut remapped = copied.clone();
    remapped.data.sources[0]["id"] = json!("env:repo:remapped-alias");
    for f in &mut remapped.data.fields {
        if f["source_id"] == SOURCE {
            f["source_id"] = json!("env:repo:remapped-alias");
        }
    }
    remapped.data.annotations[0]["source_id"] = json!("env:repo:remapped-alias");
    reseal(&mut remapped);
    let after_remap = update(&first.pack, &remapped);
    assert_eq!(after_remap.pack.content_digest, first.pack.content_digest);
    assert_eq!(after_remap.pack.data, first.pack.data);
}

#[test]
fn new_or_modified_duplicate_tag_groups_are_refused_with_competing_identities() {
    let mut f1 = field(
        "env:field:example:Cps-version",
        "#Cps.version",
        SOURCE,
        LEGACY,
    );
    f1["is_tag"] = json!(true);
    let mut f2 = field(
        "env:field:deadbeef12345678:#Cps.version",
        "Cps.version",
        SOURCE,
        LEGACY,
    );
    f2["is_tag"] = json!(true);

    // Case 1: Brand-new duplicate group when retained pack has neither.
    let base = simple();
    let mut new_dup = base.clone();
    new_dup.data.fields.push(f1.clone());
    new_dup.data.fields.push(f2.clone());
    reseal(&mut new_dup);
    let err = environment::import_update(&base, &new_dup, &BTreeSet::new()).unwrap_err();
    assert_eq!(err.code, "PACK_INTEGRITY");
    for expected in [
        "env:field:example:Cps-version",
        "env:field:deadbeef12345678:#Cps.version",
        SOURCE,
        "#Cps.version",
        "is_tag=true",
    ] {
        assert!(err.message.contains(expected), "{}", err.message);
    }

    // Case 2: Retained pack has only one of the pair; incoming sends both.
    let mut one_retained = base.clone();
    one_retained.data.fields.push(f1.clone());
    reseal(&mut one_retained);
    let err = environment::import_update(&one_retained, &new_dup, &BTreeSet::new()).unwrap_err();
    assert_eq!(err.code, "PACK_INTEGRITY");
    assert!(
        err.message.contains("env:field:example:Cps-version")
            && err
                .message
                .contains("env:field:deadbeef12345678:#Cps.version"),
        "{}",
        err.message
    );

    // Case 3: Retained pack has both, but incoming modifies one member (description, coverage,
    // provenance body, or field ID).
    let both_retained = new_dup.clone();
    for mutation in ["description", "coverage", "provenance", "id"] {
        let mut modified = both_retained.clone();
        match mutation {
            "description" => modified.data.fields[1]["description"] = json!("Modified"),
            "coverage" => modified.data.fields[2]["coverage"]["observed"] = json!(false),
            "provenance" => modified.data.provenance[0]["notes"] = json!("Changed provenance"),
            "id" => modified.data.fields[2]["id"] = json!("env:field:other:#Cps.version"),
            _ => unreachable!(),
        }
        reseal(&mut modified);
        let err =
            environment::import_update(&both_retained, &modified, &BTreeSet::new()).unwrap_err();
        assert_eq!(err.code, "PACK_INTEGRITY", "{mutation}");
        assert!(
            err.message.contains("env:field:example:Cps-version")
                && err.message.contains("#Cps.version")
                && err.message.contains(SOURCE),
            "{mutation}: {}",
            err.message
        );
    }

    // Case 4: Append mode (import_history) still preserves strict conflict rejection.
    let mut conflicting = both_retained.clone();
    conflicting.data.fields[1]["description"] = json!("Append conflict");
    reseal(&mut conflicting);
    assert!(environment::import_history(&both_retained, &conflicting).is_err());
    assert_eq!(
        environment::import_history(&both_retained, &both_retained)
            .unwrap()
            .content_digest,
        both_retained.content_digest
    );
}

#[test]
fn sparse_source_boundary_survives_unrelated_updates_and_quiet_followup_stays_unresolved() {
    let sparse_id = "env:repo:sparse";
    let busy_id = "env:repo:busy";
    let sparse_sel = json!({"repo":"sparse_repo","type":"sparse_type"});
    let busy_sel = json!({"repo":"busy_repo","type":"busy_type"});

    let mut sparse = source(sparse_id, sparse_sel.clone(), "prov:stale-sparse");
    sparse["inventory_status"] = json!("stale");
    sparse["evidence"] = json!({"observed":true,"observation_window":"2026-01-01 to 2026-01-04"});
    let mut stale_proof = proof("prov:stale-sparse", 4);
    stale_proof["coverage_status"] = json!("stale");

    let mut busy = source(busy_id, busy_sel.clone(), LEGACY);
    busy["evidence"] = json!({"observed":true,"observation_window":window(4)});

    let old = pack(
        5,
        PackData {
            sources: vec![sparse, busy],
            provenance: vec![stale_proof, proof(LEGACY, 4)],
            ..PackData::default()
        },
    );

    // Unrelated updates to `busy` advance pack.created_at from day 5 to day 9.
    let mut current = old.clone();
    for d in [7, 9] {
        let mut busy_upd = source(busy_id, busy_sel.clone(), &format!("prov:busy-{d}"));
        busy_upd["evidence"] = json!({"observed":true,"observation_window":window(d)});
        let incoming = pack(
            d,
            PackData {
                sources: vec![busy_upd],
                provenance: vec![proof(&format!("prov:busy-{d}"), d)],
                ..PackData::default()
            },
        );
        let res = update(&current, &incoming);
        assert!(res.not_applied.is_empty());
        current = res.pack;
    }
    assert_eq!(current.created_at, day(9));
    // Replaying the day-9 update is idempotent (frozen boundary does not churn the pack).
    let mut busy_day9 = source(busy_id, busy_sel, "prov:busy-9");
    busy_day9["evidence"] = json!({"observed":true,"observation_window":window(9)});
    let day9_pack = pack(
        9,
        PackData {
            sources: vec![busy_day9],
            provenance: vec![proof("prov:busy-9", 9)],
            ..PackData::default()
        },
    );
    assert_eq!(
        update(&current, &day9_pack).pack.content_digest,
        current.content_digest
    );

    // A straddling positive on `sparse` (day 4..6) is skipped with a clear reason while an
    // independently eligible field still applies.
    let mut straddling_src = source(sparse_id, sparse_sel.clone(), "prov:straddle");
    straddling_src["evidence"] =
        json!({"observed":true,"observation_window":format!("{}/{}", day(4), day(6))});
    let mut straddle_proof = proof("prov:straddle", 6);
    straddle_proof["observation_window"] = json!(format!("{}/{}", day(4), day(6)));
    let mut new_field = field("env:field:sparse:evt", "evt", sparse_id, "prov:straddle");
    new_field["observation_window"] = json!(format!("{}/{}", day(4), day(6)));
    let straddling = pack(
        9,
        PackData {
            sources: vec![straddling_src],
            fields: vec![new_field],
            provenance: vec![straddle_proof],
            ..PackData::default()
        },
    );
    let skipped = update(&current, &straddling);
    assert_eq!(skipped.not_applied.len(), 1);
    assert_eq!(skipped.not_applied[0].reason, "unorderable-against-stale");
    assert_eq!(skipped.pack.data.sources[0]["inventory_status"], "stale");
    assert_eq!(skipped.pack.data.fields.len(), 1);
    current = skipped.pack;

    // A quiet follow-up wholly after the frozen day-5 boundary (day 6..7, observed=false) still
    // leaves `sparse` unresolved with `positive-observation-required`.
    let mut quiet_src = source(sparse_id, sparse_sel.clone(), "prov:quiet-7");
    quiet_src["evidence"] = json!({"observed":false,"observation_window":window(7)});
    let quiet = pack(
        9,
        PackData {
            sources: vec![quiet_src],
            provenance: vec![proof("prov:quiet-7", 7)],
            ..PackData::default()
        },
    );
    let quiet_res = update(&current, &quiet);
    assert_eq!(quiet_res.not_applied.len(), 1);
    assert_eq!(
        quiet_res.not_applied[0].reason,
        "positive-observation-required"
    );
    assert_eq!(quiet_res.pack.data.sources[0]["inventory_status"], "stale");

    // A positive follow-up starting day 6 (> frozen day-5 boundary, even though pack.created_at is
    // day 9!) clears `sparse` and removes its frozen boundary.
    let mut fresh_src = source(sparse_id, sparse_sel, "prov:fresh-7");
    fresh_src["evidence"] = json!({"observed":true,"observation_window":window(7)});
    let fresh = pack(
        9,
        PackData {
            sources: vec![fresh_src],
            provenance: vec![proof("prov:fresh-7", 7)],
            ..PackData::default()
        },
    );
    let cleared = update(&current, &fresh);
    assert!(cleared.not_applied.is_empty(), "{:?}", cleared.not_applied);
    assert_eq!(
        cleared.pack.data.sources[0]["inventory_status"],
        "observed-only"
    );
    assert_eq!(cleared.pack.data.sources[0]["evidence"]["observed"], true);
}

#[test]
fn literal_selector_confirmation_is_exact_local_and_revocable() {
    let workflow = Workflow::new();
    workflow.confirm();
    let mut pack = simple();
    pack.data.sources[0]["selectors"]["type"] = json!("alpha, beta");
    reseal(&mut pack);
    let mut action = workflow.import_action(&pack, None);
    let before = fs::read(workflow.state()).unwrap();
    let message = refusal(workflow.run(action.clone(), &[]), "PACK_SELECTOR_REVIEW");
    assert!(
        message.contains(SOURCE)
            && message.contains("selectors.type")
            && message.contains(&pack.content_digest)
    );
    action["confirm_selector_digest"] = json!("0".repeat(64));
    refusal(workflow.run(action.clone(), &[]), "PACK_SELECTOR_MISMATCH");
    assert_eq!(fs::read(workflow.state()).unwrap(), before);
    action["confirm_selector_digest"] = json!(pack.content_digest.to_ascii_uppercase());
    let result = workflow.call(action.clone());
    let path = Path::new(result["status"]["active_pack"]["path"].as_str().unwrap());
    let reviewed = path.with_extension("selectors.json");
    let unchanged = fs::read(path).unwrap();
    let check = || {
        let result = workflow
            .command()
            .args([
                "check",
                "#repo=example_repo | user=*",
                "--require-observed",
                "--json",
                "--inventory-state",
            ])
            .arg(workflow.state())
            .output()
            .unwrap();
        serde_json::from_slice::<Value>(&result.stdout).unwrap_or_else(|_| panic!("{result:?}"))
    };
    let first = check();
    assert_eq!(first["outcome"], "ready", "{first}");
    assert_eq!(
        workflow.import(&pack, None)["action"]["already_imported"],
        true
    );
    fs::remove_file(&reviewed).unwrap();
    let unreviewed = check();
    assert_eq!(unreviewed["outcome"], "needs-context", "{unreviewed}");
    assert!(
        unreviewed["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "CQL_SELECTOR_REVIEW")
    );
    workflow.call(action);
    assert_eq!(check()["outcome"], "ready");
    assert_eq!(fs::read(path).unwrap(), unchanged);
}

#[test]
fn selector_review_distinguishes_invalid_placeholders_and_real_literals() {
    for key in ["repo", "type", "sourcetype", "event_family"] {
        for value in [
            "",
            " ",
            "alpha\tbeta",
            "a,b",
            "a, b",
            "None",
            "null",
            "<type>",
            "*",
            "{{repo}}",
            "${name}",
            "prefix*",
            "syslog",
        ] {
            let s = environment::source(&source(SOURCE, json!({(key):value}), LEGACY)).unwrap();
            let issues = environment::selector_issues(&s);
            match value {
                "prefix*" | "syslog" => assert!(issues.is_empty()),
                _ => {
                    assert_eq!(issues.len(), 1);
                    assert_eq!(issues[0].property, key);
                    assert_eq!(
                        issues[0].invalid,
                        value.trim().is_empty() || value.contains('\t')
                    );
                }
            }
        }
    }
    let real = environment::source(&source(
        SOURCE,
        json!({"repo":null,"type":"syslog"}),
        LEGACY,
    ))
    .unwrap();
    assert!(environment::selector_issues(&real).is_empty());
}

fn array_measured(
    created: u32,
    end: u32,
    path: &str,
    data_type: &str,
    is_array: Option<bool>,
    proof_id: &str,
) -> Pack {
    let mut pack = measured(created, end, Some(true), Some(true), proof_id);
    pack.data.fields[0]["path"] = json!(path);
    pack.data.fields[0]["data_type"] = json!(data_type);
    match is_array {
        Some(flag) => pack.data.fields[0]["is_array"] = json!(flag),
        None => {
            pack.data.fields[0]
                .as_object_mut()
                .unwrap()
                .remove("is_array");
        }
    }
    reseal(&mut pack);
    pack
}

#[test]
fn rejected_scalar_observation_preserves_unknown_array_path_metadata() {
    let workflow = Workflow::new();
    let query = "#repo=example_repo #type=example_type | array:length(\"items[]\")";
    let mut old = array_measured(10, 9, "items[]", "unknown", None, "prov:newer");
    old.data.fields[0]["is_array"] = Value::Null;
    reseal(&mut old);
    strict(&workflow, &old, query, 0, "ready");
    for (end, data_type, flag, reason) in [
        (7, "unknown", Some(false), "older-observation"),
        (7, "string", None, "older-observation"),
        (7, "string", Some(false), "older-observation"),
        (9, "string", Some(false), "tied-observation"),
    ] {
        let incoming = array_measured(10, end, "items[]", data_type, flag, "prov:incoming");
        let result = update(&old, &incoming);
        assert!(
            result
                .not_applied
                .iter()
                .any(|entry| { entry.collection == "fields" && entry.reason == reason })
        );
        assert_eq!(result.pack.data.fields, old.data.fields);
        strict(&workflow, &result.pack, query, 0, "ready");
    }
    let mut undated = array_measured(10, 7, "items[]", "string", Some(false), "prov:legacy");
    undated.data.fields[0]
        .as_object_mut()
        .unwrap()
        .remove("observation_window");
    undated.data.provenance[0]
        .as_object_mut()
        .unwrap()
        .remove("observation_window");
    reseal(&mut undated);
    assert_eq!(update(&old, &undated).pack.data.fields, old.data.fields);
}

#[test]
fn rejected_scalar_observation_preserves_folded_alias_shapes() {
    let mut old = array_measured(10, 4, "items", "unknown", None, "prov:earlier");
    old.data.fields[0]["is_tag"] = json!(true);
    old.data.fields[0]["is_array"] = Value::Null;
    let mut alias = array_measured(10, 9, "#items", "array", Some(true), "prov:newer");
    alias.data.fields[0]["id"] = json!("env:field:alias");
    alias.data.fields[0]["is_tag"] = json!(true);
    old.data.fields.push(alias.data.fields[0].clone());
    old.data.provenance.extend(alias.data.provenance);
    reseal(&mut old);
    let mut incoming = array_measured(10, 7, "items", "string", Some(false), "prov:middle");
    incoming.data.fields[0]["is_tag"] = json!(true);
    reseal(&mut incoming);
    let result = update(&old, &incoming);
    assert!(
        result
            .not_applied
            .iter()
            .any(|entry| { entry.collection == "fields" && entry.reason == "older-observation" })
    );
    assert_eq!(result.pack.data.fields, old.data.fields);
    let mut refresh = array_measured(12, 11, "items", "unknown", None, "prov:refresh");
    refresh.data.fields[0]["is_tag"] = json!(true);
    reseal(&mut refresh);
    let refreshed = update(&result.pack, &refresh);
    assert!(
        refreshed.not_applied.is_empty(),
        "{:?}",
        refreshed.not_applied
    );
    assert_eq!(refreshed.pack.data.fields.len(), 1);
    assert_eq!(refreshed.pack.data.fields[0]["data_type"], "array");
    assert_eq!(refreshed.pack.data.fields[0]["is_array"], true);
}

#[test]
fn compatible_scalar_declarations_enrich_metadata_without_replacing_observations() {
    let old = array_measured(10, 9, "items", "unknown", None, "prov:observed");
    let mut declaration = array_measured(10, 7, "items", "string", Some(false), "prov:declared");
    declaration.data.fields[0]["evidence_kind"] = json!("declared");
    declaration.data.fields[0]["coverage"] = json!({"declared":true});
    declaration.data.fields[0]
        .as_object_mut()
        .unwrap()
        .remove("observation_window");
    declaration.data.provenance[0]["source_type"] = json!("manual-curation");
    declaration.data.provenance[0]["coverage_status"] = json!("declared-only");
    reseal(&mut declaration);
    let result = update(&old, &declaration);
    let mut expected = old.data.fields[0].clone();
    expected["data_type"] = json!("string");
    expected["is_array"] = json!(false);
    assert_eq!(result.pack.data.fields[0], expected);
}

#[test]
fn dated_array_shape_preserves_qualified_true_and_false_without_promoting_declarations() {
    let workflow = Workflow::new();
    let query = "#repo=example_repo #type=example_type | array:length(\"items[]\")";

    // 1. Qualified observed array variants survive newer unknown replacements across both
    //    direct import_update and cumulative workflow round-trip + idempotent replay.
    for (label, old_type, old_flag, expected_type, expected_flag) in [
        ("type-and-true", "array", Some(true), "array", json!(true)),
        ("type-only", "array", None, "array", Value::Null),
        ("true-only", "unknown", Some(true), "unknown", json!(true)),
        (
            "element-type-and-true",
            "string",
            Some(true),
            "string",
            json!(true),
        ),
    ] {
        let old = array_measured(5, 4, "items[]", old_type, old_flag, "prov:old-array");
        let mut incoming = array_measured(8, 7, "items[]", "unknown", None, "prov:fresh-unknown");
        incoming.data.fields[0]["is_array"] = Value::Null;
        reseal(&mut incoming);

        let res = update(&old, &incoming);
        assert!(res.not_applied.is_empty(), "{label}: {:?}", res.not_applied);
        let kept = &res.pack.data.fields[0];
        assert_eq!(kept["data_type"], expected_type, "{label}");
        assert_eq!(kept["is_array"], expected_flag, "{label}");
        strict(&workflow, &res.pack, query, 0, "ready");

        let replay = update(&res.pack, &incoming);
        assert!(
            replay.not_applied.is_empty(),
            "{label}: {:?}",
            replay.not_applied
        );
        assert_eq!(
            replay.pack.content_digest, res.pack.content_digest,
            "{label}"
        );

        // Cumulative CLI import + active pack reload + idempotent replay.
        let cli = Workflow::new();
        cli.confirm();
        cli.import(&old, None);
        let updated = cli.import(&incoming, Some("update"));
        assert_eq!(updated["action"]["pack_updated"], true, "{label}");
        assert_eq!(updated["action"]["not_applied"], json!([]), "{label}");
        let active = Workflow::active(&updated);
        assert_eq!(active.data.fields[0]["data_type"], expected_type, "{label}");
        assert_eq!(active.data.fields[0]["is_array"], expected_flag, "{label}");
        strict(&cli, &active, query, 0, "ready");
        let repeat = cli.import(&incoming, Some("update"));
        assert_eq!(repeat["action"]["pack_updated"], false, "{label}");
        assert_eq!(repeat["action"]["not_applied"], json!([]), "{label}");
    }

    // 2. Explicit is_array: false (observed or declared-only) survives newer unknown replacements
    //    and keeps items[] punctuation from granting strict array credit.
    for (label, old_type, declared_only) in [
        ("observed-unknown-false", "unknown", false),
        ("observed-string-false", "string", false),
        ("declared-unknown-false", "unknown", true),
    ] {
        let mut old = array_measured(5, 4, "items[]", old_type, Some(false), "prov:old-false");
        if declared_only {
            old.data.fields[0]["evidence_kind"] = json!("declared");
            old.data.fields[0]["coverage"] = json!({"declared": true});
            old.data.fields[0]
                .as_object_mut()
                .unwrap()
                .remove("observation_window");
            old.data.provenance[0]["source_type"] = json!("manual-curation");
            old.data.provenance[0]["coverage_status"] = json!("declared-only");
            reseal(&mut old);
        }
        let incoming = array_measured(8, 7, "items[]", "unknown", None, "prov:fresh-unknown");
        let res = update(&old, &incoming);
        assert!(res.not_applied.is_empty(), "{label}: {:?}", res.not_applied);
        let kept = &res.pack.data.fields[0];
        assert_eq!(kept["data_type"], old_type, "{label}");
        assert_eq!(kept["is_array"], false, "{label}");
        strict(&workflow, &res.pack, query, 1, "needs-context");

        let replay = update(&res.pack, &incoming);
        assert!(
            replay.not_applied.is_empty(),
            "{label}: {:?}",
            replay.not_applied
        );
        assert_eq!(
            replay.pack.content_digest, res.pack.content_digest,
            "{label}"
        );
    }

    // 3. Missing/unknown stays missing when both sides are unknown (no invented is_array key).
    let old_missing = array_measured(5, 4, "items[]", "unknown", None, "prov:old-missing");
    let new_missing = array_measured(8, 7, "items[]", "unknown", None, "prov:new-missing");
    let missing_res = update(&old_missing, &new_missing);
    assert!(missing_res.not_applied.is_empty());
    assert_eq!(missing_res.pack.data.fields[0]["data_type"], "unknown");
    assert!(missing_res.pack.data.fields[0].get("is_array").is_none());
    strict(&workflow, &missing_res.pack, query, 0, "ready");

    // 4. Declared-only and other unqualified arrays never promote data_type="array" or
    //    is_array=true onto an incoming observed unknown measurement.
    for reason in [
        "declared-only",
        "documented-only",
        "partial-proof",
        "manual-proof",
        "not-reobserved",
        "observed-false",
        "stale-source",
        "declared-source",
    ] {
        let mut old = array_measured(5, 4, "items[]", "array", Some(true), "prov:old-unqual");
        let mut src_proof = proof("prov:src-obs", 4);
        src_proof["coverage_status"] = json!("observed-only");
        old.data.provenance.push(src_proof);
        old.data.sources[0]["provenance_ids"] = json!(["prov:src-obs"]);
        match reason {
            "declared-only" => {
                old.data.fields[0]["evidence_kind"] = json!("declared");
                old.data.fields[0]["coverage"] = json!({"declared": true});
                old.data.fields[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("observation_window");
                old.data.provenance[0]["source_type"] = json!("manual-curation");
                old.data.provenance[0]["coverage_status"] = json!("declared-only");
            }
            "documented-only" => {
                old.data.fields[0]["evidence_kind"] = json!("documented");
                old.data.fields[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("coverage");
                old.data.fields[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("observation_window");
            }
            "partial-proof" => {
                old.data.provenance[0]["coverage_status"] = json!("partial");
            }
            "manual-proof" => {
                old.data.provenance[0]["source_type"] = json!("manual-curation");
            }
            "not-reobserved" => {
                old.data.fields[0]["refresh_status"] = json!("not-reobserved");
            }
            "observed-false" => {
                old.data.fields[0]["coverage"]["observed"] = json!(false);
            }
            "stale-source" => {
                old.data.sources[0]["inventory_status"] = json!("stale");
            }
            "declared-source" => {
                old.data.sources[0]["inventory_status"] = json!("declared-only");
            }
            _ => unreachable!(),
        }
        reseal(&mut old);

        let mut incoming = array_measured(8, 7, "items[]", "unknown", None, "prov:fresh-obs");
        incoming.data.fields[0]["is_array"] = Value::Null;
        if matches!(reason, "not-reobserved" | "observed-false" | "stale-source") {
            let win = format!("{}/{}", day(6), day(7));
            incoming.data.sources[0]["evidence"]["observation_window"] = json!(win);
            incoming.data.fields[0]["observation_window"] = json!(win);
            incoming.data.provenance[0]["observation_window"] = json!(win);
        }
        reseal(&mut incoming);

        let res = update(&old, &incoming);
        assert!(
            res.not_applied.is_empty(),
            "{reason}: {:?}",
            res.not_applied
        );
        let kept = &res.pack.data.fields[0];
        assert_eq!(kept["data_type"], "unknown", "{reason}: {kept}");
        assert!(kept["is_array"].is_null(), "{reason}: {kept}");
        if reason == "declared-only" {
            assert_eq!(kept["coverage"]["declared"], true, "{reason}: {kept}");
            assert!(
                kept["provenance_ids"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("prov:old-unqual")),
                "{reason}: {kept}"
            );
            let replay = update(&res.pack, &incoming);
            assert!(replay.not_applied.is_empty(), "{reason} replay");
            assert_eq!(replay.pack.content_digest, res.pack.content_digest);
        }
    }

    // 4b. Incoming declared-only array never promotes retained observed unknown (both items[]
    //     and non-bracketed field paths), while qualified non-bracketed array survives unknown.
    let obs_unknown = array_measured(5, 4, "tags", "unknown", None, "prov:obs-unk");
    let mut decl_incoming = array_measured(8, 7, "tags", "array", Some(true), "prov:decl-in");
    decl_incoming.data.fields[0]["evidence_kind"] = json!("declared");
    decl_incoming.data.fields[0]["coverage"] = json!({"declared": true});
    decl_incoming.data.fields[0]
        .as_object_mut()
        .unwrap()
        .remove("observation_window");
    decl_incoming.data.provenance[0]["source_type"] = json!("manual-curation");
    decl_incoming.data.provenance[0]["coverage_status"] = json!("declared-only");
    reseal(&mut decl_incoming);
    let no_promo = update(&obs_unknown, &decl_incoming);
    assert_eq!(no_promo.pack.data.fields[0]["data_type"], "unknown");
    assert!(no_promo.pack.data.fields[0]["is_array"].is_null());

    let qual_tags = array_measured(5, 4, "tags", "array", Some(true), "prov:tags-old");
    let unk_tags = array_measured(8, 7, "tags", "unknown", None, "prov:tags-new");
    let kept_tags = update(&qual_tags, &unk_tags);
    assert!(kept_tags.not_applied.is_empty());
    assert_eq!(kept_tags.pack.data.fields[0]["data_type"], "array");
    assert_eq!(kept_tags.pack.data.fields[0]["is_array"], true);

    // 5. Source identity isolation (including remapped incoming source IDs): shape metadata
    //    never bleeds between distinct sources sharing the same path `items[]`.
    let src_a = "env:repo:alpha";
    let src_b = "env:repo:beta";
    let src_c = "env:repo:gamma";
    let sel_a = json!({"repo":"alpha_repo","type":"alpha_type"});
    let sel_b = json!({"repo":"beta_repo","type":"beta_type"});
    let sel_c = json!({"repo":"gamma_repo","type":"gamma_type"});

    let mut sa = source(src_a, sel_a.clone(), "prov:old-s");
    sa["evidence"] = json!({"observed":true,"observation_window":window(4)});
    let mut sb = source(src_b, sel_b.clone(), "prov:old-s");
    sb["evidence"] = json!({"observed":true,"observation_window":window(4)});
    let mut sc = source(src_c, sel_c.clone(), "prov:old-s");
    sc["evidence"] = json!({"observed":true,"observation_window":window(4)});

    let mut fa = field("env:field:a:items", "items[]", src_a, "prov:old-s");
    fa["data_type"] = json!("array");
    fa["is_array"] = json!(true);
    fa["observation_window"] = json!(window(4));

    let mut fb = field("env:field:b:items", "items[]", src_b, "prov:old-s");
    fb["data_type"] = json!("unknown");
    fb["is_array"] = json!(false);
    fb["observation_window"] = json!(window(4));

    let mut fc = field("env:field:c:items", "items[]", src_c, "prov:decl-c");
    fc["data_type"] = json!("array");
    fc["is_array"] = json!(true);
    fc["evidence_kind"] = json!("declared");
    fc["coverage"] = json!({"declared":true});

    let mut decl_proof = proof("prov:decl-c", 4);
    decl_proof["source_type"] = json!("manual-curation");
    decl_proof["coverage_status"] = json!("declared-only");

    let old_multi = pack(
        5,
        PackData {
            sources: vec![sa, sb, sc],
            fields: vec![fa, fb, fc],
            provenance: vec![proof("prov:old-s", 4), decl_proof],
            ..PackData::default()
        },
    );

    let mut in_sa = source("env:repo:new-a", sel_a, "prov:new-s");
    in_sa["evidence"] = json!({"observed":true,"observation_window":window(7)});
    let mut in_sb = source("env:repo:new-b", sel_b, "prov:new-s");
    in_sb["evidence"] = json!({"observed":true,"observation_window":window(7)});
    let mut in_sc = source("env:repo:new-c", sel_c, "prov:new-s");
    in_sc["evidence"] = json!({"observed":true,"observation_window":window(7)});

    let make_unknown = |id: &str, sid: &str| {
        let mut f = field(id, "items[]", sid, "prov:new-s");
        f["data_type"] = json!("unknown");
        f["is_array"] = Value::Null;
        f["observation_window"] = json!(window(7));
        f
    };
    let incoming_multi = pack(
        8,
        PackData {
            sources: vec![in_sa, in_sb, in_sc],
            fields: vec![
                make_unknown("env:field:new-a:items", "env:repo:new-a"),
                make_unknown("env:field:new-b:items", "env:repo:new-b"),
                make_unknown("env:field:new-c:items", "env:repo:new-c"),
            ],
            provenance: vec![proof("prov:new-s", 7)],
            ..PackData::default()
        },
    );

    let multi = update(&old_multi, &incoming_multi);
    assert!(multi.not_applied.is_empty(), "{:?}", multi.not_applied);
    let out_a = by_id(&multi.pack.data.fields, "env:field:a:items");
    let out_b = by_id(&multi.pack.data.fields, "env:field:b:items");
    let out_c = by_id(&multi.pack.data.fields, "env:field:c:items");
    assert_eq!(out_a["source_id"], src_a);
    assert_eq!(out_a["data_type"], "array");
    assert_eq!(out_a["is_array"], true);
    assert_eq!(out_b["source_id"], src_b);
    assert_eq!(out_b["data_type"], "unknown");
    assert_eq!(out_b["is_array"], false);
    assert_eq!(out_c["source_id"], src_c);
    assert_eq!(out_c["data_type"], "unknown");
    assert!(out_c["is_array"].is_null());
    strict(
        &workflow,
        &multi.pack,
        "#repo=alpha_repo #type=alpha_type | array:length(\"items[]\")",
        0,
        "ready",
    );
    strict(
        &workflow,
        &multi.pack,
        "#repo=beta_repo #type=beta_type | array:length(\"items[]\")",
        1,
        "needs-context",
    );
}

#[test]
fn contradictory_array_shape_resolves_conservatively_and_surfaces_in_update() {
    let workflow = Workflow::new();
    let query = "#repo=example_repo #type=example_type | array:length(\"items[]\")";

    // 1. Self-contradictory incoming (`data_type: "array"` + `is_array: false`) on matched and
    //    unmatched items[] records, plus self-contradictory retained records updated by unknown.
    let old = array_measured(5, 4, "items[]", "unknown", None, "prov:old");
    let incoming = array_measured(8, 7, "items[]", "array", Some(false), "prov:new");
    let res = update(&old, &incoming);
    assert!(
        res.not_applied
            .iter()
            .any(|e| e.collection == "fields" && e.reason == "array-shape-conflict"),
        "array-with-false: {:?}",
        res.not_applied
    );
    let kept = &res.pack.data.fields[0];
    assert_eq!(kept["data_type"], "unknown", "array-with-false: {kept}");
    assert_eq!(kept["is_array"], false, "array-with-false: {kept}");
    strict(&workflow, &res.pack, query, 1, "needs-context");

    let replay = update(&res.pack, &incoming);
    assert_eq!(
        replay.pack.content_digest, res.pack.content_digest,
        "array-with-false"
    );
    assert!(
        replay
            .not_applied
            .iter()
            .any(|e| e.collection == "fields" && e.reason == "array-shape-conflict"),
        "array-with-false replay: {:?}",
        replay.not_applied
    );

    let mut empty_old = array_measured(5, 4, "other", "string", Some(false), "prov:old");
    empty_old.data.fields[0]["id"] = json!("env:field:other");
    reseal(&mut empty_old);
    let added = update(&empty_old, &incoming);
    assert!(
        added
            .not_applied
            .iter()
            .any(|e| e.collection == "fields" && e.reason == "array-shape-conflict"),
        "array-with-false unmatched: {:?}",
        added.not_applied
    );
    let new_rec = by_id(&added.pack.data.fields, FIELD);
    assert_eq!(
        new_rec["data_type"], "unknown",
        "array-with-false unmatched: {new_rec}"
    );
    assert_eq!(
        new_rec["is_array"], false,
        "array-with-false unmatched: {new_rec}"
    );
    strict(&workflow, &added.pack, query, 1, "needs-context");

    let bad_old = array_measured(5, 4, "items[]", "array", Some(false), "prov:old-bad");
    let unknown_new = array_measured(8, 7, "items[]", "unknown", None, "prov:new-unk");
    let from_bad = update(&bad_old, &unknown_new);
    assert!(
        from_bad
            .not_applied
            .iter()
            .any(|e| e.collection == "fields" && e.reason == "array-shape-conflict"),
        "array-with-false retained-bad: {:?}",
        from_bad.not_applied
    );
    assert_eq!(from_bad.pack.data.fields[0]["data_type"], "unknown");
    assert_eq!(from_bad.pack.data.fields[0]["is_array"], false);
    strict(&workflow, &from_bad.pack, query, 1, "needs-context");

    // 2. Retained vs incoming disagreements in both directions (including partial flags/types).
    for (label, old_type, old_flag, new_type, new_flag, expected_type) in [
        (
            "false-vs-array-true",
            "unknown",
            Some(false),
            "array",
            Some(true),
            "unknown",
        ),
        (
            "false-vs-array-null",
            "unknown",
            Some(false),
            "array",
            None,
            "unknown",
        ),
        (
            "string-vs-true",
            "string",
            None,
            "unknown",
            Some(true),
            "unknown",
        ),
        (
            "string-false-vs-array-true",
            "string",
            Some(false),
            "array",
            Some(true),
            "unknown",
        ),
        (
            "string-false-vs-string-true",
            "string",
            Some(false),
            "string",
            Some(true),
            "unknown",
        ),
        (
            "string-true-vs-string-false",
            "string",
            Some(true),
            "string",
            Some(false),
            "string",
        ),
        (
            "array-true-vs-false",
            "array",
            Some(true),
            "unknown",
            Some(false),
            "unknown",
        ),
        (
            "array-true-vs-string-false",
            "array",
            Some(true),
            "string",
            Some(false),
            "string",
        ),
        (
            "true-vs-string-null",
            "unknown",
            Some(true),
            "string",
            None,
            "string",
        ),
        (
            "array-null-vs-false",
            "array",
            None,
            "unknown",
            Some(false),
            "unknown",
        ),
    ] {
        let old = array_measured(5, 4, "items[]", old_type, old_flag, "prov:old");
        let incoming = array_measured(8, 7, "items[]", new_type, new_flag, "prov:new");
        let res = update(&old, &incoming);
        assert!(
            res.not_applied
                .iter()
                .any(|e| e.collection == "fields" && e.reason == "array-shape-conflict"),
            "{label}: {:?}",
            res.not_applied
        );
        let kept = &res.pack.data.fields[0];
        assert_eq!(kept["data_type"], expected_type, "{label}: {kept}");
        assert_eq!(kept["is_array"], false, "{label}: {kept}");
        strict(&workflow, &res.pack, query, 1, "needs-context");

        let replay = update(&res.pack, &incoming);
        assert_eq!(
            replay.pack.content_digest, res.pack.content_digest,
            "{label} replay"
        );
    }

    // 3. Folded retained aliases with conflicting array shapes resolve conservatively.
    let mut folded_old = array_measured(5, 4, "#tags", "array", Some(true), "prov:old-fold");
    folded_old.data.fields[0]["is_tag"] = json!(true);
    let mut alias = folded_old.data.fields[0].clone();
    alias["id"] = json!("env:field:alias");
    alias["path"] = json!("tags");
    alias["data_type"] = json!("unknown");
    alias["is_array"] = json!(false);
    folded_old.data.fields.push(alias);
    reseal(&mut folded_old);
    let mut folded_new = array_measured(8, 7, "tags", "unknown", None, "prov:new-fold");
    folded_new.data.fields[0]["is_tag"] = json!(true);
    reseal(&mut folded_new);
    let folded_res = update(&folded_old, &folded_new);
    assert!(
        folded_res
            .not_applied
            .iter()
            .any(|e| e.collection == "fields" && e.reason == "array-shape-conflict"),
        "{:?}",
        folded_res.not_applied
    );
    assert_eq!(folded_res.pack.data.fields.len(), 1);
    assert_eq!(folded_res.pack.data.fields[0]["data_type"], "unknown");
    assert_eq!(folded_res.pack.data.fields[0]["is_array"], false);
}

#[test]
fn reviewing_an_input_cannot_confirm_other_scopes_or_block_clean_sources() {
    let wf = Workflow::new();
    wf.confirm();
    let mut flagged = simple();
    flagged.data.sources[0]["selectors"]["type"] = json!("alpha, beta");
    reseal(&mut flagged);
    let mut approve = wf.import_action(&flagged, None);
    approve["confirm_selector_digest"] = json!(flagged.content_digest);
    wf.call(approve.clone());
    let clean = pack(
        6,
        PackData {
            sources: vec![source("env:repo:clean", json!({"repo":"other"}), LEGACY)],
            provenance: vec![proof(LEGACY, 4)],
            ..PackData::default()
        },
    );
    let result = wf.import(&clean, None);
    let path = Path::new(result["status"]["active_pack"]["path"].as_str().unwrap());
    let receipt = path.with_extension("selectors.json");
    let check = |query: &str, strict: bool| {
        let mut cmd = wf.command();
        cmd.args(["check", query, "--json", "--inventory-state"])
            .arg(wf.state());
        if strict {
            cmd.arg("--require-observed");
        }
        let output = cmd.output().unwrap();
        serde_json::from_slice::<Value>(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
    };
    let q = "#repo=example_repo | user=*";
    assert_eq!(check(q, true)["outcome"], "ready");
    fs::write(&receipt, b"bad").unwrap();
    assert_eq!(check(q, true)["outcome"], "needs-context");
    let reviewed = check(q, false);
    assert_eq!(reviewed["outcome"], "ready", "{reviewed}");
    assert!(reviewed.to_string().contains("CQL_SELECTOR_REVIEW"));
    assert!(!reviewed.to_string().contains("CQL_UNMAPPED_SOURCE"));
    assert!(
        !check("#repo=other | count()", false)
            .to_string()
            .contains("CQL_SELECTOR_REVIEW")
    );
    assert!(
        check("#repo=absent | count()", false)
            .to_string()
            .contains("CQL_UNMAPPED_SOURCE")
    );
    let mut other = wf.import_action(&clean, None);
    other["confirm_selector_digest"] = json!(flagged.content_digest);
    refusal(wf.run(other, &[]), "PACK_SELECTOR_MISMATCH");
    assert_eq!(check(q, true)["outcome"], "needs-context");
    let mut replay = wf.import_action(&flagged, None);
    replay["confirm_selector_digest"] = json!(flagged.content_digest);
    assert_eq!(wf.call(replay)["action"]["already_imported"], true);
    assert_eq!(check(q, true)["outcome"], "ready");
    let mut invalid = flagged;
    invalid.data.sources[0]["selectors"]["sourcetype"] = json!(" ");
    reseal(&mut invalid);
    refusal(
        wf.run(wf.import_action(&invalid, Some("update")), &[]),
        "PACK_SELECTOR_INVALID",
    );
}

#[test]
fn discovery_requires_the_current_literal_review_and_carries_it_through_promotion() {
    let wf = Workflow::new();
    let mut pack = simple();
    pack.data.sources[0]["selectors"]["type"] = json!("alpha, beta");
    reseal(&mut pack);
    wf.call(json!({"kind":"confirm-target","environment":target(),
        "scope":"selected-sources","context":"Selected literal",
        "expected_sources":[pack.data.sources[0]["selectors"]]}));
    refusal(wf.run(wf.prepare(8, 9), &[]), "PACK_SELECTOR_REVIEW");
    let mut approval = wf.import_action(&pack, None);
    approval["confirm_selector_digest"] = json!(pack.content_digest);
    let imported = wf.call(approval.clone());
    let file = Path::new(imported["status"]["active_pack"]["path"].as_str().unwrap());
    fs::remove_file(file.with_extension("selectors.json")).unwrap();
    refusal(wf.run(wf.prepare(8, 9), &[]), "PACK_SELECTOR_REVIEW");
    wf.call(approval);
    let completed = wf.finish(wf.call(wf.prepare(8, 9)));
    let current = Path::new(completed["status"]["active_pack"]["path"].as_str().unwrap());
    assert_ne!(current, file);
    assert!(current.with_extension("selectors.json").is_file());
    wf.call(wf.prepare(10, 11));
}

#[test]
fn brief_import_refusals_keep_the_full_code_and_the_digest_to_confirm() {
    let wf = Workflow::new();
    let mut flagged = simple();
    flagged.data.sources[0]["selectors"]["type"] = json!("alpha, beta");
    reseal(&mut flagged);
    let mut invalid = flagged.clone();
    invalid.data.sources[0]["selectors"]["type"] = json!(" ");
    reseal(&mut invalid);
    let mut mismatched = wf.import_action(&flagged, None);
    mismatched["confirm_selector_digest"] = json!("0".repeat(64));
    let brief = |action: Value, code: &str| {
        refusal(wf.run(action.clone(), &[]), code);
        let message = refusal(wf.run(action, &["--brief"]), code);
        for private in [SOURCE, "alpha", &target().tenant, wf.0.to_str().unwrap()] {
            assert!(!message.contains(private), "{message}");
        }
        assert!(
            message.contains("Read the full command output"),
            "{message}"
        );
        message
    };

    brief(
        wf.import_action(&flagged, None),
        "PACK_ENVIRONMENT_MISMATCH",
    );
    wf.confirm();
    brief(mismatched, "PACK_SELECTOR_MISMATCH");
    let message = brief(wf.import_action(&invalid, None), "PACK_SELECTOR_INVALID");
    assert!(!message.contains("confirm_selector_digest"), "{message}");

    let message = brief(wf.import_action(&flagged, None), "PACK_SELECTOR_REVIEW");
    let digest = message
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|word| word.len() == 64)
        .unwrap();
    assert_eq!(digest, flagged.content_digest);
    let mut confirmed = wf.import_action(&flagged, None);
    confirmed["confirm_selector_digest"] = json!(digest);
    let reply = success(wf.run(confirmed, &["--brief"]));
    assert_eq!(reply["action"]["not_applied_count"], 0, "{reply}");
}

#[test]
fn every_import_reply_says_when_the_selector_review_was_not_saved() {
    let wf = Workflow::new();
    wf.confirm();
    let mut flagged = simple();
    flagged.data.sources[0]["selectors"]["type"] = json!("alpha, beta");
    reseal(&mut flagged);
    let mut action = wf.import_action(&flagged, None);
    action["confirm_selector_digest"] = json!(flagged.content_digest);
    let saved = wf.call(action.clone());
    assert!(saved["action"].get("selector_review").is_none());
    let file = Path::new(saved["status"]["active_pack"]["path"].as_str().unwrap());
    let receipt = file.with_extension("selectors.json");
    fs::remove_file(&receipt).unwrap();
    // A folder in its place keeps the review from being saved.
    fs::create_dir(&receipt).unwrap();

    let full = wf.call(action.clone());
    let failure = &full["action"]["selector_review"]["diagnostic"];
    assert!(failure["code"].is_string(), "{full}");
    let output = wf.run(action.clone(), &["--brief"]);
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    for private in [SOURCE, "alpha", &target().tenant, wf.0.to_str().unwrap()] {
        assert!(!text.contains(private), "{text}");
    }
    let brief = success(output);
    let diagnostics = brief["action"]["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{brief}");
    assert_eq!(diagnostics[0]["code"], failure["code"]);
    assert_eq!(diagnostics[0]["severity"], failure["severity"]);
    let message = diagnostics[0]["message"].as_str().unwrap();
    assert!(message.contains("Import saved"), "{message}");
    assert!(message.contains("repeat the confirmation"), "{message}");

    fs::remove_dir(&receipt).unwrap();
    let brief = success(wf.run(action, &["--brief"]));
    assert!(brief["action"].get("diagnostics").is_none(), "{brief}");
    assert!(receipt.is_file());
}

#[test]
fn repeating_an_update_that_gave_a_source_its_first_repo_restores_a_lost_confirmation() {
    let wf = Workflow::new();
    wf.confirm();
    let mut unscoped = simple();
    unscoped.data.sources[0]["selectors"] = json!({"sourcetype":"example_sourcetype"});
    reseal(&mut unscoped);
    wf.import(&unscoped, None);
    let mut flagged = simple();
    flagged.data.sources[0]["selectors"]["type"] = json!("alpha, beta");
    reseal(&mut flagged);
    let confirmed = |pack: &Pack| {
        let mut action = wf.import_action(pack, Some("update"));
        action["confirm_selector_digest"] = json!(pack.content_digest);
        action
    };
    let saved = wf.call(confirmed(&flagged));
    assert_eq!(saved["action"]["counts"]["reidentified"]["sources"], 1);
    let active = saved["status"]["active_pack"]["path"].as_str().unwrap();
    let receipt = Path::new(active).with_extension("selectors.json");
    let confirmation = fs::read(&receipt).unwrap();
    fs::remove_file(&receipt).unwrap();
    let before = fs::read(wf.state()).unwrap();

    let repeat = wf.call(confirmed(&flagged));
    assert_eq!(repeat["action"]["pack_updated"], false);
    assert_eq!(repeat["action"]["not_applied"], json!([]));
    assert_eq!(fs::read(&receipt).unwrap(), confirmation);
    assert_eq!(fs::read(wf.state()).unwrap(), before);

    // A changed record under the same ID can mean either retained source.
    flagged.data.sources[0]["name"] = json!("Renamed source");
    reseal(&mut flagged);
    let message = refusal(wf.run(confirmed(&flagged), &[]), "PACK_INTEGRITY");
    assert!(message.contains("ambiguous identity"), "{message}");
    assert_eq!(fs::read(wf.state()).unwrap(), before);
}

#[test]
fn unconfirmed_type_only_placeholder_cannot_hide_an_unknown_repository() {
    let wf = Workflow::new();
    let mut input = simple();
    input.data.sources.push(source(
        "env:source:placeholder",
        json!({"type": "none"}),
        LEGACY,
    ));
    reseal(&mut input);
    let path = wf.0.join("external.json");
    fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
    let result = wf
        .command()
        .args([
            "check",
            "#repo=missing_repo | select([@timestamp])",
            "--json",
            "--pack",
        ])
        .arg(&path)
        .output()
        .unwrap();
    let body: Value =
        serde_json::from_slice(&result.stdout).unwrap_or_else(|_| panic!("{result:?}"));
    assert_eq!(body["outcome"], "needs-fix", "{body}");
    assert!(body.to_string().contains("CQL_UNMAPPED_SOURCE"));
}

#[test]
fn standalone_discovery_rechecks_literal_approval_before_dispatch() {
    let wf = Workflow::new();
    let mut input = simple();
    input.data.sources[0]["selectors"]["type"] = json!("alpha, beta");
    reseal(&mut input);
    let mut request: Value =
        serde_json::from_str(include_str!("../examples/mcp/discover.request.json")).unwrap();
    request["environment"] = json!(target());
    request["sources"] = json!([input.data.sources[0]["selectors"]]);
    fs::write(
        wf.0.join("standalone.json"),
        serde_json::to_vec(&request).unwrap(),
    )
    .unwrap();
    let discover = |args: &[&str], inventory: bool| {
        let mut cmd = wf.command();
        cmd.current_dir(&wf.0).args(["env", "discover"]).args(args);
        if inventory {
            cmd.arg("--inventory-state").arg(wf.state());
        }
        cmd.output().unwrap()
    };
    let init = [
        "--mcp",
        "--state",
        "relay.json",
        "--pack",
        "scratch.json",
        "--receipt",
        "receipt.json",
        "--request",
        "standalone.json",
    ];
    refusal(discover(&init, false), "PACK_SELECTOR_REVIEW");
    assert!(!wf.0.join("relay.json").exists());
    let mut native = init;
    native[0] = "--execute";
    refusal(discover(&native, false), "PACK_SELECTOR_REVIEW");
    assert!(!wf.0.join("relay.json").exists());
    wf.confirm();
    let mut approve = wf.import_action(&input, None);
    approve["confirm_selector_digest"] = json!(input.content_digest);
    let state = wf.call(approve);
    let file = Path::new(state["status"]["active_pack"]["path"].as_str().unwrap());
    let first = discover(&init, true);
    assert_eq!(first.status.code(), Some(3), "{first:?}");
    let body: Value = serde_json::from_slice(&first.stdout).unwrap();
    let probe = body["probes"][0]["probe_id"].as_str().unwrap();
    let checkpoint = fs::read(wf.0.join("relay.json")).unwrap();
    let dispatch = ["--mcp", "--state", "relay.json", "--dispatch", probe];
    refusal(discover(&dispatch, false), "PACK_SELECTOR_REVIEW");
    fs::remove_file(file.with_extension("selectors.json")).unwrap();
    refusal(discover(&dispatch, true), "PACK_SELECTOR_REVIEW");
    assert_eq!(fs::read(wf.0.join("relay.json")).unwrap(), checkpoint);
}
