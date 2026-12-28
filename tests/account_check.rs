#[path = "support/cli.rs"]
mod cli;

use cli::IsolatedProfile;
use serde_json::{Value, json};
use std::fs;

const OWN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BLUE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbb1234";
const GREEN: &str = "cccccccccccccccccccccccccccc5678";

fn invoke(dir: &IsolatedProfile, action: Value, brief: bool) -> std::process::Output {
    let request = dir.path().join("request.json");
    fs::write(
        &request,
        json!({"schema_version":1, "action":action}).to_string(),
    )
    .unwrap();
    let mut command = dir.command();
    command
        .args(["env", "inventory", "--json", "--state"])
        .arg(dir.path().join("inventory/state.json"))
        .arg("--request")
        .arg(request);
    if brief {
        command.arg("--brief");
    }
    command.output().unwrap()
}

fn run(dir: &IsolatedProfile, action: Value, brief: bool) -> Value {
    let output = invoke(dir, action, brief);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reply = String::from_utf8(output.stdout).unwrap();
    assert!(!reply.contains(BLUE) && !reply.contains(GREEN));
    serde_json::from_str(&reply).unwrap()
}

fn scout(tenant: &str, owners: &[&str], brief: bool) -> (Value, Value) {
    let dir = IsolatedProfile::new("scout-owners");
    run(&dir, json!({"kind":"init"}), false);
    scout_into(&dir, tenant, owners, brief)
}

fn scout_into(dir: &IsolatedProfile, tenant: &str, owners: &[&str], brief: bool) -> (Value, Value) {
    let plan = run(
        dir,
        json!({"kind":"prepare-scout","max_seconds":60,
        "environment":{"cloud":"us1","tenant":tenant,"view":"search-all"},
        "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"}),
        false,
    );
    let rows = owners
        .iter()
        .map(|owner| {
            let mut row = json!({"#repo":"example","#type":"pine","events":3});
            if !owner.is_empty() {
                row["#repo.cid"] = json!(owner);
            }
            row
        })
        .collect::<Vec<_>>();
    let file = dir.path().join("scout.json");
    fs::write(&file, json!({"result":rows}).to_string()).unwrap();
    let reply = run(
        dir,
        json!({"kind":"import-scout","result_file":file,
        "retrieved_at":"2026-01-02T00:00:00Z"}),
        brief,
    );
    (plan, reply)
}

#[test]
fn scout_asks_about_a_different_account() {
    let (plan, reply) = scout(OWN, &[BLUE], false);
    let action = reply["action"].to_string();
    assert!(
        action.contains("DISCOVERY_ACCOUNT") && action.contains("1234"),
        "{action}"
    );
    assert!(
        plan["action"]["arguments"]["query_string"]
            .as_str()
            .unwrap()
            .contains("collect([#repo.cid], limit=1000)")
    );
}

#[test]
fn scout_shows_both_member_suffixes_in_a_brief_reply() {
    let (_, reply) = scout(OWN, &[&format!("{BLUE}\n{GREEN}")], true);
    let action = reply["action"].to_string();
    assert!(
        action.contains("1234") && action.contains("5678") && action.contains("Ask"),
        "{action}"
    );
}

#[test]
fn scout_accepts_the_confirmed_cid_or_no_owner_information() {
    for (tenant, owners) in [
        (OWN, vec![OWN]),
        ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-A1", vec![BLUE, OWN]),
        (OWN, vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]),
        (OWN, vec![""]),
    ] {
        let (_, reply) = scout(tenant, &owners, false);
        assert!(!reply.to_string().contains("DISCOVERY_ACCOUNT"));
        assert_eq!(
            reply["status"]["sources"][0]["scouted_events"],
            3 * owners.len()
        );
    }
}

fn prepare(dir: &IsolatedProfile, tenant: &str, depth: &str) {
    prepare_sources(dir, tenant, depth, json!([{"type":"pine"}]));
}

fn prepare_sources(dir: &IsolatedProfile, tenant: &str, depth: &str, sources: Value) {
    run(
        dir,
        json!({"kind":"set-discovery-mode","mode":"quick","quick_depth":depth}),
        false,
    );
    run(
        dir,
        json!({"kind":"confirm-target",
        "environment":{"cloud":"us1","tenant":tenant,"view":"search-all"},
        "scope":"selected-sources","context":"Example account","expected_sources":sources}),
        false,
    );
}

fn request(day: usize) -> Value {
    json!({"kind":"prepare-discovery",
    "start":"2026-01-01T00:00:00Z","end":format!("2026-01-0{day}T00:00:00Z"),
    "max_queries":12,"max_seconds":120})
}

fn start(dir: &IsolatedProfile, day: usize) -> Value {
    run(dir, request(day), false)
}

fn discover(dir: &IsolatedProfile, day: usize, rows: Value) -> (Value, Value) {
    let prepared = start(dir, day);
    let index = prepared["action"]["run_index"].as_u64().unwrap() as usize;
    let probe = run(dir, json!({"kind":"next-probe","run_index":index}), false);
    let file = dir.path().join("volume.json");
    fs::write(&file, json!({"result":rows}).to_string()).unwrap();
    let reply = run(
        dir,
        json!({"kind":"next-probe","run_index":index,
        "answer":{"probe_id":probe["action"]["probe"]["probe_id"],"result_file":file}}),
        true,
    );
    let query = probe["action"]["probe"]["arguments"]["query_string"]
        .as_str()
        .unwrap();
    assert!(
        query.contains("collect([#repo.cid], limit=1000)"),
        "{query}"
    );
    assert_eq!(query.matches("#repo.cid").count(), 1);
    (
        prepared["status"]["discovery_runs"][index].clone(),
        reply["action"].clone(),
    )
}

#[test]
fn the_next_search_waits_for_an_account_check() {
    let dir = IsolatedProfile::new("field-owners");
    prepare(&dir, OWN, "sources-and-fields");
    let (_, step) = discover(
        &dir,
        2,
        json!([{"total":3,"events":3,"#type":"pine","#repo.cid":BLUE}]),
    );
    assert_eq!(step["settled"], true, "{step}");
    assert_eq!(step["dispatched"], false);
    assert_eq!(step["cost"]["searches"]["used"], 1);
    assert_eq!(step["diagnostics"][0]["code"], "DISCOVERY_ACCOUNT");
    assert!(step["next_action"].as_str().unwrap().contains("1234"));
    let next = run(&dir, json!({"kind":"next-probe"}), false);
    assert_eq!(next["action"]["dispatched"], true);
    assert!(
        !next["action"]["next_action"]
            .as_str()
            .unwrap()
            .contains("hook")
    );
    let advice = step["next_action"].as_str().unwrap();
    for expected in [
        "pause-discovery with run_index=0",
        "same window",
        "prepare-discovery",
        "ending aaaa",
        "member account",
    ] {
        assert!(advice.contains(expected), "{advice}");
    }
    assert!(
        next["action"]["probe"]["arguments"]["query_string"]
            .as_str()
            .unwrap()
            .contains("fieldset")
    );
}

#[test]
fn a_change_of_owners_survives_on_the_map_and_receipt() {
    let dir = IsolatedProfile::new("changed-owners");
    prepare(
        &dir,
        &format!("api-client:{}", "0".repeat(64)),
        "sources-only",
    );
    for (day, owner, changed) in [
        (2, BLUE, false),
        (3, GREEN, true),
        (4, GREEN, false),
        (5, "dddddddddddddddddddddddddddd5678", true),
    ] {
        let (paths, step) = discover(&dir, day, json!([{"events":5,"#repo.cid":owner}]));
        assert_eq!(step["state"], "complete", "{step}");
        assert_eq!(
            step.to_string().contains("DISCOVERY_ACCOUNT"),
            changed,
            "{step}"
        );
        for key in ["receipt_path", "pack_path"] {
            let saved = fs::read_to_string(paths[key].as_str().unwrap()).unwrap();
            assert!(!saved.contains(owner));
            assert!(!saved.contains(BLUE) && !saved.contains(GREEN));
            if changed {
                assert!(saved.contains("5678") && saved.contains("Ask"), "{key}");
            }
        }
    }
}

#[test]
fn counts_are_for_the_whole_source_with_one_owner_list() {
    let dir = IsolatedProfile::new("member-counts");
    prepare(&dir, OWN, "sources-only");
    let (paths, step) = discover(
        &dir,
        2,
        json!([{"events":9,"#repo.cid":format!("{BLUE}\n{OWN}")}]),
    );
    assert_eq!(step["state"], "complete", "{step}");
    assert!(!step.to_string().contains("DISCOVERY_ACCOUNT"));
    let pack: Value =
        serde_json::from_slice(&fs::read(paths["pack_path"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(
        pack["data"]["provenance"][0]["event_owners"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let (_, step) = discover(&dir, 3, json!([{"events":7}]));
    assert_eq!(step["state"], "complete", "{step}");
    assert!(!step.to_string().contains("DISCOVERY_ACCOUNT"));
}

#[test]
fn a_new_sign_in_between_sources_is_visible_at_completion() {
    let dir = IsolatedProfile::new("different-second-answer");
    prepare_sources(
        &dir,
        OWN,
        "sources-only",
        json!([{"type":"pine"},{"type":"lake"}]),
    );
    let (paths, first) = discover(&dir, 2, json!([{"events":1,"#repo.cid":OWN}]));
    assert_eq!(first["dispatched"], true, "{first}");
    let file = dir.path().join("other.json");
    fs::write(
        &file,
        json!({"result":[{"events":2,"#repo.cid":GREEN}]}).to_string(),
    )
    .unwrap();
    let reply = run(
        &dir,
        json!({"kind":"next-probe","answer":{
            "probe_id":first["probe"]["probe_id"],"result_file":file
        }}),
        false,
    );
    assert_eq!(reply["action"]["state"], "complete", "{reply}");
    assert_eq!(
        reply["action"]["diagnostics"][0]["code"],
        "DISCOVERY_ACCOUNT"
    );
    assert!(
        reply["action"]["next_action"]
            .as_str()
            .unwrap()
            .contains("5678")
    );
    for key in ["receipt_path", "pack_path"] {
        let saved = fs::read_to_string(paths[key].as_str().unwrap()).unwrap();
        assert!(!saved.contains(GREEN));
        assert!(saved.contains("5678") && saved.contains("Ask"), "{key}");
    }
}

#[test]
fn a_full_collection_cannot_establish_an_account_change() {
    let many = (0..1000)
        .map(|n| format!("{n:032x}"))
        .collect::<Vec<_>>()
        .join("\n");
    let (_, reply) = scout(OWN, &[&many, BLUE], false);
    assert!(!reply.to_string().contains("DISCOVERY_ACCOUNT"));
    let dir = IsolatedProfile::new("full-owner-list");
    prepare(&dir, OWN, "sources-only");
    let (paths, step) = discover(&dir, 2, json!([{"events":5000,"#repo.cid":many}]));
    assert_eq!(step["state"], "complete", "{step}");
    assert!(!step.to_string().contains("DISCOVERY_ACCOUNT"));
    let saved = fs::read_to_string(paths["pack_path"].as_str().unwrap()).unwrap();
    assert!(!saved.contains("event_owners"));
}

#[test]
fn a_confirmed_account_and_known_members_do_not_repeat_the_question() {
    let dir = IsolatedProfile::new("known-members");
    prepare(&dir, OWN, "sources-only");
    let (_, first) = discover(&dir, 2, json!([{"events":3,"#repo.cid":BLUE}]));
    assert!(first.to_string().contains("DISCOVERY_ACCOUNT"));
    let (_, scout) = scout_into(&dir, OWN, &[BLUE], true);
    assert!(
        !scout["action"].to_string().contains("DISCOVERY_ACCOUNT"),
        "{scout}"
    );
    let (paths, same) = discover(&dir, 3, json!([{"events":3,"#repo.cid":BLUE}]));
    assert!(!same.to_string().contains("DISCOVERY_ACCOUNT"), "{same}");
    let receipt = fs::read_to_string(paths["receipt_path"].as_str().unwrap()).unwrap();
    assert!(!receipt.contains("DISCOVERY_ACCOUNT"));
}

#[test]
fn returning_to_the_confirmed_account_silences_a_change_of_owners() {
    let dir = IsolatedProfile::new("confirmed-again");
    prepare(&dir, OWN, "sources-only");
    let (_, first) = discover(&dir, 2, json!([{"events":3,"#repo.cid":BLUE}]));
    let (_, next) = discover(&dir, 3, json!([{"events":3,"#repo.cid":OWN}]));
    assert!(!next.to_string().contains("DISCOVERY_ACCOUNT"), "{next}");
    let advice = first["next_action"].as_str().unwrap();
    assert!(
        advice.contains("map") && advice.contains("measure") && !advice.contains("pause-discovery"),
        "{advice}"
    );
}

fn count_source(dir: &IsolatedProfile, id: &Value, owner: &str) -> Value {
    run(
        dir,
        json!({"kind":"dispatch-discovery","probe_id":id}),
        false,
    );
    let file = dir.path().join("one.json");
    fs::write(
        &file,
        json!({"result":[{"events":3,"#repo.cid":owner}]}).to_string(),
    )
    .unwrap();
    run(
        dir,
        json!({"kind":"discovery-step","answers":[{"probe_id":id,"result_file":file}]}),
        false,
    )
}

#[test]
fn pausing_after_an_answer_without_a_question_still_requires_resume() {
    for owner in [OWN, BLUE] {
        let dir = IsolatedProfile::new("ordinary-pause");
        prepare_sources(
            &dir,
            OWN,
            "sources-only",
            json!([{"type":"pine"},{"type":"lake"},{"type":"ash"}]),
        );
        let prepared = start(&dir, 2);
        let probes = &prepared["action"]["relay"]["probes"];
        let first = count_source(&dir, &probes[1]["probe_id"], BLUE);
        assert!(first["action"].to_string().contains("DISCOVERY_ACCOUNT"));
        let next = count_source(&dir, &probes[0]["probe_id"], owner);
        assert!(!next["action"].to_string().contains("DISCOVERY_ACCOUNT"));
        run(&dir, json!({"kind":"pause-discovery"}), false);
        let duplicate = invoke(&dir, request(2), false);
        assert!(!duplicate.status.success());
        assert!(String::from_utf8_lossy(&duplicate.stderr).contains("resume-discovery"));
    }
}

#[test]
fn each_new_owner_set_asks_once_in_arrival_order_and_is_known_next_run() {
    let dir = IsolatedProfile::new("new-owner-sets");
    prepare_sources(
        &dir,
        OWN,
        "sources-only",
        json!([{"type":"pine"},{"type":"lake"},{"type":"ash"},{"type":"mist"}]),
    );
    for day in [2, 3] {
        let prepared = start(&dir, day);
        let probes = prepared["action"]["relay"]["probes"].as_array().unwrap();
        assert_eq!(probes.len(), 4);
        for (i, owner, ask) in [
            (3, BLUE, true),
            (0, BLUE, false),
            (1, GREEN, true),
            (2, GREEN, false),
        ] {
            let reply = count_source(&dir, &probes[i]["probe_id"], owner);
            let action = &reply["action"];
            let expected = ask && day == 2;
            assert_eq!(
                action.to_string().contains("DISCOVERY_ACCOUNT"),
                expected,
                "{day} {i}: {action}"
            );
            if expected {
                let advice = action["next_action"].as_str().unwrap();
                assert!(
                    advice.contains("dispatch-discovery") && advice.contains("pause-discovery"),
                    "{advice}"
                );
                let poll = run(&dir, json!({"kind":"discovery-step","answers":[]}), false);
                assert!(!poll["action"].to_string().contains("DISCOVERY_ACCOUNT"));
            }
        }
    }
}

fn measure_fields(
    dir: &IsolatedProfile,
    total: u64,
    field: &str,
    switch: Option<&str>,
) -> (Value, Value) {
    let (paths, mut step) = discover(
        dir,
        2,
        json!([{"total":total,"events":total,"#type":"pine","#repo.cid":OWN}]),
    );
    while step["dispatched"] == true {
        let probe = &step["probe"];
        let query = probe["arguments"]["query_string"].as_str().unwrap();
        let rows = if query.contains("fieldset()") {
            json!([{"field":field}])
        } else if query.contains("| head(10) | select([") {
            json!([])
        } else {
            let tag = query.contains("#event_simpleName");
            let kind = if tag { "tag-batch" } else { "population" };
            let mut row = json!({"total":total,"#repo.cid":if Some(kind)==switch {BLUE}else{OWN}});
            for i in 0..query.matches(", as=c").count() {
                row[format!("c{i}")] = json!(if tag { 0 } else { total });
            }
            json!([row])
        };
        let file = dir.path().join("counts.json");
        fs::write(&file, json!({"result":rows}).to_string()).unwrap();
        step = run(
            dir,
            json!({"kind":"next-probe","answer":{"probe_id":probe["probe_id"],"result_file":file}}),
            true,
        )["action"]
            .clone();
    }
    (paths, step)
}

#[test]
fn a_change_during_field_counts_reaches_the_next_action() {
    for switch in ["tag-batch", "population"] {
        let dir = IsolatedProfile::new("field-counts");
        prepare(&dir, OWN, "sources-and-fields");
        let (_, step) = measure_fields(&dir, 3, "browser", Some(switch));
        assert_eq!(
            step["diagnostics"][0]["code"], "DISCOVERY_ACCOUNT",
            "{switch} {step}"
        );
        assert!(step["next_action"].as_str().unwrap().contains("1234"));
    }
}

#[test]
fn a_fresh_run_for_the_same_window_leaves_wrong_account_answers_out_of_the_map() {
    let dir = IsolatedProfile::new("restart-account");
    prepare(&dir, OWN, "sources-and-fields");
    let (old, question) = measure_fields(&dir, 47, "wrong_field", Some("tag-batch"));
    assert_eq!(
        question["diagnostics"][0]["code"], "DISCOVERY_ACCOUNT",
        "{question}"
    );
    let paused = run(&dir, json!({"kind":"pause-discovery","run_index":0}), false);
    assert_eq!(paused["action"]["relay"]["status"], "paused");
    let (new, done) = measure_fields(&dir, 3, "correct_field", None);
    assert_ne!(old["state_path"], new["state_path"]);
    assert_eq!(done["state"], "complete", "{done}");
    let read = |key: &str| -> Value {
        serde_json::from_slice(&fs::read(new[key].as_str().unwrap()).unwrap()).unwrap()
    };
    let pack = read("pack_path");
    let receipt = read("receipt_path");
    assert!(
        pack["data"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "correct_field")
    );
    assert!(!pack.to_string().contains("wrong_field"));
    assert!(!receipt.to_string().contains("wrong_field"));
    let volume = &receipt["captures"][0]["receipt"]["events"][0];
    assert_eq!(volume["events"], 3);
    assert_eq!(volume["total"], 3);
    assert!(!pack.to_string().contains("DISCOVERY_ACCOUNT"));
    assert!(!receipt.to_string().contains("DISCOVERY_ACCOUNT"));
}

#[test]
fn standalone_relay_asks_before_recommending_dispatch() {
    use cqlmatic::mcp::{self, Transport};
    let dir = IsolatedProfile::new("standalone-account");
    let state = dir.path().join("state.json");
    let request = serde_json::from_value(json!({
        "schema_version":1,"environment":{"cloud":"us1","tenant":OWN,"view":"search-all"},
        "start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z","depth":"sources-only",
        "sources":[{"type":"pine"},{"type":"lake"}],"max_queries":3,"max_seconds":60
    }))
    .unwrap();
    let start = mcp::init_resumable(
        request,
        &state,
        &dir.path().join("pack.json"),
        &dir.path().join("receipt.json"),
        Transport::Mcp,
    )
    .unwrap();
    let id = start.probes[0]["probe_id"].as_str().unwrap().to_owned();
    mcp::dispatch(&state, &id).unwrap();
    let file = dir.path().join("one.json");
    fs::write(
        &file,
        json!({"result":[{"events":3,"#repo.cid":BLUE}]}).to_string(),
    )
    .unwrap();
    let step = mcp::step(&state, &[(id, file)]).unwrap().for_relay();
    let advice = step.next_action.unwrap();
    assert!(
        advice.contains("1234") && advice.contains("--dispatch"),
        "{advice}"
    );
}
