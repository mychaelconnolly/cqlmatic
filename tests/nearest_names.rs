//! What the message about an unknown field says about the names that the map does have.
#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{app, contracts::*, environment::*, storage::Writer};
use serde_json::json;

const SOURCE: &str = "#repo=synthetic_repo #type=example-parser";

/// Two sources with these fields. A name that starts with `-` was measured and not observed.
fn pack(fields: &[&str], other: &[&str]) -> Pack {
    let window = "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z";
    let mut data = PackData {
        provenance: vec![json!({
            "id": "prov:run", "source_type": "ngsiem-api", "canonical_source": "Synthetic run",
            "retrieved_at": "2026-01-09T00:00:00Z", "redaction_status": "none",
            "coverage_status": "complete", "observation_window": window
        })],
        ..PackData::default()
    };
    for (type_, names) in [("example-parser", fields), ("other-parser", other)] {
        data.sources.push(json!({
            "id": format!("env:repo:{type_}"), "kind": "repo", "name": type_,
            "selectors": {"repo": "synthetic_repo", "type": type_},
            "inventory_status": "observed-only", "provenance_ids": ["prov:run"],
            "evidence": {"observed": true, "observation_window": window}
        }));
        for name in names {
            let path = name.trim_start_matches('-');
            data.fields.push(json!({
                "id": format!("env:field:{type_}:{path}"), "source_id": format!("env:repo:{type_}"),
                "path": path.trim_start_matches('#'), "is_tag": path.starts_with('#'),
                "data_type": "string", "evidence_kind": "observed",
                "coverage": {"observed": !name.starts_with('-')},
                "observation_window": window, "provenance_ids": ["prov:run"]
            }));
        }
    }
    let environment = EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    };
    Pack::new(environment, "2026-01-10T00:00:00Z".into(), data).unwrap()
}

const FIELDS: [&str; 9] = [
    "CommandLine",
    "UserName",
    "destination.port",
    "event.outcome",
    "source.ip",
    "user.name",
    "-file.hash",
    "#type",
    "#repo",
];

fn message(field: &str) -> String {
    message_from(&pack(&FIELDS, &["command.line", "process.nome"]), field)
}

fn message_from(pack: &Pack, field: &str) -> String {
    let query = format!("{SOURCE} {field}=* | count()");
    let result = app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query,
            context: Context::default(),
        },
        Some(pack),
    );
    let found = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_UNMAPPED_FIELD");
    found
        .unwrap_or_else(|| panic!("{field}: {:?}", result.diagnostics))
        .message
        .clone()
}

#[test]
fn the_message_names_the_nearest_field_of_the_same_source() {
    for (field, nearest) in [
        ("commandline", "CommandLine"),
        ("USERNAME", "UserName"),
        ("user.nme", "user.name"),
        ("source.pi", "source.ip"),
        ("outcome", "event.outcome"),
        ("Vendor.user.name", "user.name"),
        ("Event.Outcome", "event.outcome"),
    ] {
        let message = message(field);
        assert!(
            message.contains(&format!("`{nearest}`")),
            "{field}: {message}"
        );
        assert!(!message.contains("env inspect"), "{field}: {message}");
    }
}

#[test]
fn a_spelling_correction_beats_the_unqualified_field_name() {
    let pack = pack(
        &["name", "process.name", "ip", "source.ip", "user.name"],
        &[],
    );
    for (typed, expected) in [
        ("proces.name", "process.name"),
        ("prces.name", "process.name"),
        ("sorce.ip", "source.ip"),
        ("Vendor.user.name", "user.name"),
    ] {
        let message = message_from(&pack, typed);
        assert!(
            message.contains(&format!("lists `{expected}`")),
            "{message}"
        );
    }
}

#[test]
fn a_name_without_a_near_one_gets_a_lookup_that_finds_something() {
    for (field, lookup) in [
        ("dst_port", " --field port`"),
        ("src_ip", " --field ip`"),
        ("processName", " --field Name`"),
        ("zebra", "--source env:repo:example-parser`"),
    ] {
        let message = message(field);
        let start = "`cqlmatic env inspect PACK_FILE --source env:repo:example-parser";
        assert!(message.contains(start), "{field}: {message}");
        assert!(message.contains(lookup), "{field}: {message}");
    }
}

#[test]
fn only_names_that_the_selected_source_has_are_offered() {
    // Another source has this name, or a run did not find it, or it names the parser.
    for (field, wrong) in [
        ("process.name", "process.nome"),
        ("command_line", "command.line"),
        ("file.hsh", "file.hash"),
        ("typ", "#type"),
        ("type", "#type"),
        ("rep", "#repo"),
    ] {
        let message = message(field);
        assert!(
            !message.contains(&format!("`{wrong}`")),
            "{field}: {message}"
        );
    }
}

#[test]
fn text_and_brief_checks_show_when_the_map_has_no_sampled_values() {
    let profile = cli_support::IsolatedProfile::new("unchecked-values");
    let folder = profile.path();
    let path = folder.join("pack.json");
    Writer::acquire(&path)
        .unwrap()
        .commit(&pack(&FIELDS, &[]))
        .unwrap();
    let query = format!("{SOURCE} UserName=Alice | count()");
    let response = |format: &[&str]| {
        let output = cli_support::command_in(folder)
            .args(["check", &query, "--pack"])
            .arg(&path)
            .args(format)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        output
    };
    let text = response(&[]);
    assert!(
        String::from_utf8_lossy(&text.stderr)
            .contains("No sampled values to compare for UserName.")
    );
    let json = response(&["--json", "--brief"]);
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(
        json["grounding"]["values_not_compared"],
        json!(["UserName"])
    );
}

#[test]
fn measured_index_and_sourcetype_are_ordinary_event_fields() {
    let query = format!("{SOURCE} index=harbor sourcetype=ShipLog | count()");
    for fields in [&["index", "sourcetype"][..], &["#index", "#sourcetype"][..]] {
        let result = app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.clone(),
                context: Context::default(),
            },
            Some(&pack(fields, &[])),
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FOREIGN_STEP"),
            fields[0].starts_with('#'),
            "{:?}",
            result.diagnostics
        );
    }
}
