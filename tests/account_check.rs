#[path = "support/cli.rs"]
mod cli;

use cli::IsolatedProfile;
use serde_json::{Value, json};
use std::fs;

const OWN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BLUE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbb1234";
const GREEN: &str = "cccccccccccccccccccccccccccc5678";

fn run(dir: &IsolatedProfile, action: Value, brief: bool) -> Value {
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
    let output = command.output().unwrap();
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
    let plan = run(
        &dir,
        json!({"kind":"prepare-scout",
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
        &dir,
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

fn discover(dir: &IsolatedProfile, day: usize, rows: Value) -> (Value, Value) {
    let prepared = run(
        dir,
        json!({"kind":"prepare-discovery",
        "start":"2026-01-01T00:00:00Z","end":format!("2026-01-0{day}T00:00:00Z"),
        "max_queries":12,"max_seconds":120}),
        false,
    );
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
