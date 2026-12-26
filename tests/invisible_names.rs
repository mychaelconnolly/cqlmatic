//! A name can hold a character that nobody can see, such as a no-break space. What CQLmatic prints
//! must show that character, in the form in which a query can hold it.
#[path = "support/cli.rs"]
mod cli_support;

use cli_support::IsolatedProfile;
use cqlmatic::{contracts::*, environment::*, storage::Writer};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
};

const SOURCE: &str = "#repo=synthetic_repo #type=example-parser";
const WINDOW: &str = "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z";
/// Each name, the same name in a query, and how JSON shows its invisible character.
const NAMES: [(&str, &str, &str); 4] = [
    ("user\u{a0}name", r#""user\u00A0name""#, r"user\u00a0name"),
    (
        "\u{feff}Timestamp",
        r#""\uFEFFTimestamp""#,
        r"\ufeffTimestamp",
    ),
    (
        "zero\u{200b}width",
        r#""zero\u200Bwidth""#,
        r"zero\u200bwidth",
    ),
    (
        "right\u{202e}left",
        r#""right\u202Eleft""#,
        r"right\u202eleft",
    ),
];

fn save_pack(folder: &Path) -> PathBuf {
    let mut data = PackData {
        provenance: vec![json!({
            "id": "prov:run", "source_type": "ngsiem-api", "canonical_source": "Synthetic run",
            "retrieved_at": "2026-01-09T00:00:00Z", "redaction_status": "none",
            "coverage_status": "complete", "observation_window": WINDOW
        })],
        ..PackData::default()
    };
    data.sources.push(json!({
        "id": "env:repo:example", "kind": "repo", "name": "example-parser",
        "selectors": {"repo": "synthetic_repo", "type": "example-parser"},
        "inventory_status": "observed-only", "provenance_ids": ["prov:run"],
        "evidence": {"observed": true, "observation_window": WINDOW}
    }));
    for path in NAMES.iter().map(|(name, ..)| *name).chain(["José"]) {
        data.fields.push(json!({
            "id": format!("env:field:example:{path}"), "source_id": "env:repo:example",
            "path": path, "is_tag": false, "data_type": "string", "evidence_kind": "observed",
            "coverage": {"observed": true}, "observation_window": WINDOW,
            "provenance_ids": ["prov:run"]
        }));
    }
    let environment = EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    };
    let pack = Pack::new(environment, "2026-01-10T00:00:00Z".into(), data).unwrap();
    let path = folder.join("pack.json");
    Writer::acquire(&path).unwrap().commit(&pack).unwrap();
    path
}

fn run(profile: &IsolatedProfile, args: &[&str]) -> (String, String) {
    let output = profile.command().args(args).output().unwrap();
    (
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// The text that the hook before a search gives the agent about `query`.
fn search_hook(profile: &IsolatedProfile, query: &str) -> String {
    let call = json!({"hook_event_name":"PreToolUse",
        "tool_name":"mcp__synthetic-server__falcon_search_ngsiem",
        "tool_input":{"repository":"search-all","query_string":query}});
    let mut hook = profile
        .command()
        .args(["env", "capture", "--client", "claude-code"])
        .args(["--server", "synthetic-server"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = hook.stdin.take().unwrap();
    serde_json::to_writer(input, &call).unwrap();
    let answer = hook.wait_with_output().unwrap().stdout;
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    let answer = &answer["hookSpecificOutput"];
    let text = answer["permissionDecisionReason"].as_str();
    let text = text.or(answer["additionalContext"].as_str()).unwrap();
    assert!(text.contains("CQL_UNEXPORTED_FIELD"), "{text}");
    text.to_owned()
}

fn assert_visible(text: &str) {
    for (name, ..) in NAMES {
        assert!(!text.contains(name), "{name:?} is printed raw: {text}");
    }
}

#[test]
fn json_shows_invisible_characters_and_keeps_the_name() {
    let profile = IsolatedProfile::new("invisible-json");
    let pack = save_pack(profile.path());
    let pack = pack.to_str().unwrap();
    for view in [&["--full"][..], &["--source", "synthetic_repo"]] {
        let args = [&["env", "inspect", pack, "--json"], view].concat();
        let (text, _) = run(&profile, &args);
        assert_visible(&text);
        let reply: Value = serde_json::from_str(&text).unwrap();
        let fields = reply["data"]["fields"]
            .as_array()
            .or(reply["fields"].as_array())
            .unwrap();
        for (name, _, shown) in NAMES {
            assert!(text.contains(shown), "{shown}: {text}");
            assert!(fields.iter().any(|f| f["path"] == name), "{name:?}: {text}");
        }
        // Letters that everybody can see stay as they are, except where PowerShell changes them.
        assert_eq!(text.contains("José"), !cfg!(windows), "{text}");
    }
    let query = format!("{SOURCE} {}=* | count()", NAMES[0].1);
    let (text, _) = run(&profile, &["check", "--json", "--pack", pack, &query]);
    assert_visible(&text);
    let reply: Value = serde_json::from_str(&text).unwrap();
    assert!(reply["grounding"].to_string().contains(NAMES[0].0));
}

#[test]
fn a_name_in_a_message_can_be_pasted_into_a_query() {
    let profile = IsolatedProfile::new("invisible-text");
    let pack = save_pack(profile.path());
    let pack = pack.to_str().unwrap();
    let check = |field: &str, options: &[&str]| {
        let query = format!("{SOURCE} {field}=* | count()");
        run(
            &profile,
            &[&["check", "--pack", pack, &query], options].concat(),
        )
        .1
    };
    for (typed, wanted) in [
        ("\"user name\"", NAMES[0].1),
        ("Timestmp", NAMES[1].1),
        ("zerowidth", NAMES[2].1),
        ("rightleft", NAMES[3].1),
    ] {
        let text = check(typed, &[]);
        assert_visible(&text);
        assert!(text.contains(&format!("lists `{wanted}`")), "{text}");
        assert!(!check(wanted, &[]).contains("CQL_UNMAPPED_FIELD"));
    }
    // A name that the map does not have.
    let text = check(r#""user\u00A0nome""#, &["--require-observed"]);
    assert!(!text.contains('\u{a0}'), "{text}");
    assert!(
        text.contains(r"missing context: synthetic_repo:example-parser:user\u00A0nome: "),
        "{text}"
    );
    let query = r#"(#repo="synthetic\u00A0repo" or #repo="other repo") | count()"#;
    let (_, text) = run(&profile, &["check", "--pack", pack, query]);
    assert!(
        text.contains(r#"("other repo"; "synthetic\u00A0repo")"#),
        "{text}"
    );
}

#[test]
fn a_field_to_export_is_named_as_an_include_list_takes_it() {
    let profile = IsolatedProfile::new("invisible-export");
    let query = |include: &str, field: &str| {
        format!(
            r#"correlate(first: {{ #type=example-parser }} include: [{include}], second: {{ #type=other-parser | b <=> first.b }} include: [b], within=1h) | groupBy(["first.{field}"], limit=max)"#
        )
    };
    let correlate =
        |include: &str, field: &str| run(&profile, &["check", &query(include, field)]).1;
    for name in [r"user\u00A0name", "user name"] {
        let text = correlate("b", name);
        for problem in ["exported", "among the known correlate outputs"] {
            let message = format!(r#""first.{name}" is not {problem}"#);
            assert!(text.contains(&message), "{message}: {text}");
        }
        let include = format!(r#"include: ["{name}"]"#);
        assert!(text.contains(&include), "{text}");
        assert!(!text.contains('\u{a0}'), "{text}");
        assert!(!search_hook(&profile, &query("b", name)).contains('\u{a0}'));
        let text = correlate(&format!(r#"b, "{name}""#), name);
        assert!(!text.contains("not exported"), "{text}");
    }
}

#[test]
fn inventory_status_shows_a_source_as_a_query_takes_it() {
    let profile = IsolatedProfile::new("invisible-status");
    let state = profile.path().join("inventory").join("state.json");
    let request = profile.path().join("request.json");
    let environment = json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"});
    let act = |action: Value| {
        let request_text = json!({"schema_version":1,"action":action}).to_string();
        std::fs::write(&request, request_text).unwrap();
        let output = profile
            .command()
            .args(["env", "inventory", "--json", "--state"])
            .arg(&state)
            .arg("--request")
            .arg(&request)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    let source = json!({"repo":"synthetic\u{a0}repo","type":"example\u{200b}parser"});
    act(
        json!({"kind":"confirm-target","environment":environment,"scope":"selected-sources",
        "context":"Synthetic target","expected_sources":[source]}),
    );
    let (text, _) = run(&profile, &["status", "--state", state.to_str().unwrap()]);
    let shown = r#"[#repo="synthetic\u00A0repo" #type="example\u200Bparser"]"#;
    assert!(text.contains(shown), "{text}");
}
