//! `#type` is the name of the parser. A map from before a parser change lists the old name.
#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
    storage::Writer,
};
use serde_json::{Value, json};
use std::process::Output;

const WINDOW: &str = "2026-01-01T00:00:00Z/2026-01-08T00:00:00Z";
const OBSERVED: &str = "2026-01-08T00:00:00Z";

fn source(repo: &str, type_: &str) -> Value {
    json!({
        "id": format!("env:repo:{repo}:{type_}"),
        "kind": "repo",
        "name": type_,
        "inventory_status": "observed-only",
        "selectors": {"repo": repo, "type": type_},
        "relationship": {"datasets": []},
        "evidence": {"observed": true, "observation_window": WINDOW},
        "provenance_ids": ["prov:synthetic"]
    })
}

fn field(source: &Value, path: &str) -> Value {
    let id = source["id"].as_str().unwrap();
    json!({
        "id": format!("env:field:{id}:{path}"),
        "source_id": id,
        "path": path.trim_start_matches('#'),
        "data_type": "string",
        "is_tag": path.starts_with('#'),
        "evidence_kind": "observed",
        "coverage": {"observed": true},
        "provenance_ids": ["prov:synthetic"]
    })
}

fn proof(id: &str, source_type: &str, status: &str, window: Option<&str>, at: &str) -> Value {
    json!({
        "id": id,
        "source_type": source_type,
        "canonical_source": "Synthetic measurement",
        "retrieved_at": at,
        "redaction_status": "none",
        "coverage_status": status,
        "observation_window": window
    })
}

fn pack_from(sources: Vec<Value>, extra_fields: Vec<Value>, extra_proofs: Vec<Value>) -> Pack {
    let mut fields: Vec<_> = sources.iter().map(|s| field(s, "user.name")).collect();
    fields.extend(extra_fields);
    let mut provenance = vec![proof(
        "prov:synthetic",
        "mcp-observation",
        "complete",
        Some(WINDOW),
        "2026-01-08T00:05:00Z",
    )];
    provenance.extend(extra_proofs);
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic-view".into(),
        },
        "2026-06-01T00:00:00Z".into(),
        PackData {
            sources,
            fields,
            provenance,
            ..PackData::default()
        },
    )
    .unwrap()
}

/// One repository with one parser, and a second repository with another.
fn pack() -> Pack {
    pack_from(
        vec![
            source("example", "example-parser"),
            source("other", "other-parser"),
        ],
        vec![],
        vec![],
    )
}

fn check(query: &str, pack: Option<&Pack>, require_observed: bool) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed,
                ..Context::default()
            },
        },
        pack,
    )
}

fn unmapped_source(query: &str, pack: &Pack, require_observed: bool) -> String {
    let result = check(query, Some(pack), require_observed);
    assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    let found: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_UNMAPPED_SOURCE")
        .collect();
    assert_eq!(found.len(), 1, "{query}: {result:?}");
    assert_eq!(found[0].severity, Severity::Warning, "{query}");
    found[0].message.clone()
}

/// The selector the finding offers to a reader whose parser changed.
fn offered(message: &str) -> &str {
    let rest = message
        .split_once("use a selector that does not name it: `")
        .unwrap_or_else(|| panic!("{message}"))
        .1;
    rest.split_once('`').unwrap().0
}

fn mapped_sources(result: &Analysis) -> Value {
    serde_json::to_value(result).unwrap()["grounding"]["mapped_sources"].take()
}

#[test]
fn an_unmapped_type_dates_the_map_and_allows_for_a_parser_change() {
    let query = "#repo=example #type=new-parser | count()";
    let message = unmapped_source(query, &pack(), false);
    assert_eq!(
        message,
        "#type=new-parser matches no mapped source. Types in the map for #repo=example and when it last observed each: example-parser (2026-01-08T00:00:00Z). Check the spelling against these. #type is the name of the parser, so a parser change after the last observation looks exactly like this. If the parser changed, use a selector that does not name it: `#repo=example`. To add the new type to the map, scout again and then run discovery for the new source."
    );
    assert_eq!(message, unmapped_source(query, &pack(), true));
    assert_eq!(
        check("#repo=example | count()", Some(&pack()), false).outcome,
        Outcome::Ready
    );
}

#[test]
fn a_type_mapped_only_for_another_repository_gets_the_same_advice() {
    let message = unmapped_source("#repo=example #type=other-parser | count()", &pack(), false);
    assert!(
        message.starts_with(
            "#repo=example #type=other-parser matches no mapped source. Types in the map for #repo=example and when it last observed each: example-parser (2026-01-08T00:00:00Z)."
        ),
        "{message}"
    );
    assert!(
        message.contains("The map has #type=other-parser for: #repo=other."),
        "{message}"
    );
    assert_eq!(offered(&message), "#repo=example");
}

#[test]
fn the_offered_selector_names_a_known_dataset_or_module_and_passes_a_check() {
    let with = |change: &dyn Fn(&mut Value), fields: &[&str]| {
        let mut example = source("example", "example-parser");
        change(&mut example);
        let fields = fields.iter().map(|path| field(&example, path)).collect();
        pack_from(
            vec![example, source("other", "other-parser")],
            fields,
            vec![],
        )
    };
    let datasets = |names: &[&str]| {
        let names = json!(names);
        with(
            &move |s| s["relationship"]["datasets"] = names.clone(),
            &["#event.dataset"],
        )
    };
    let kind = |field: &str, values: &[&str]| {
        let kinds = json!([{"field": field, "values": values, "truncated": false}]);
        with(
            &move |s| s["relationship"]["record_kinds"] = kinds.clone(),
            &[field],
        )
    };
    let plain = with(&|_| {}, &[]);
    let lists_dataset = with(&|_| {}, &["#event.dataset"]);
    let both = with(
        &|s| {
            s["relationship"]["datasets"] = json!(["a.b"]);
            s["relationship"]["record_kinds"] =
                json!([{"field": "#event.module", "values": ["a"], "truncated": false}]);
        },
        &["#event.dataset", "#event.module"],
    );
    let new = "#repo=example #type=new-parser";
    for (pack, query, expected) in [
        // What the map knows.
        (
            &datasets(&["a.b"]),
            new.to_owned(),
            "#repo=example #event.dataset=a.b",
        ),
        (
            &datasets(&["a b"]),
            new.to_owned(),
            "#repo=example #event.dataset=\"a b\"",
        ),
        (
            &kind("#event.dataset", &["k.d"]),
            new.to_owned(),
            "#repo=example #event.dataset=k.d",
        ),
        (
            &kind("#event.module", &["mod"]),
            new.to_owned(),
            "#repo=example #event.module=mod",
        ),
        (&both, new.to_owned(), "#repo=example #event.dataset=a.b"),
        (&plain, new.to_owned(), "#repo=example"),
        // What the query already has, as long as the map lists the field.
        (
            &datasets(&["a.b", "c.d"]),
            format!("{new} #event.dataset=\"c.d\""),
            "#repo=example #event.dataset=c.d",
        ),
        (
            &lists_dataset,
            format!("{new} | in(#event.dataset, values=[\"x.y\"])"),
            "#repo=example #event.dataset=x.y",
        ),
        (&plain, format!("{new} #event.dataset=x.y"), "#repo=example"),
        // A value the query rules out, or has for another source, is not one to use.
        (
            &lists_dataset,
            format!("{new} #event.dataset!=x.y"),
            "#repo=example",
        ),
        (
            &lists_dataset,
            format!("{new} NOT #event.dataset=x.y"),
            "#repo=example",
        ),
        (
            &lists_dataset,
            format!(
                "#repo=other #type=other-parser #event.dataset=x.y | join({{{new}}}, field=user.name, max=10)"
            ),
            "#repo=example",
        ),
        (
            &lists_dataset,
            format!(
                "#repo=other #type=other-parser #event.dataset=x.y | join({{{new} #event.dataset=z.w}}, field=user.name, max=10)"
            ),
            "#repo=example",
        ),
    ] {
        for strict in [false, true] {
            let result = check(&format!("{query} | count()"), Some(pack), strict);
            let message = result
                .diagnostics
                .iter()
                .find(|d| d.code == "CQL_UNMAPPED_SOURCE")
                .unwrap_or_else(|| panic!("{query}: {result:?}"))
                .message
                .clone();
            let selector = offered(&message);
            if !strict {
                assert_eq!(selector, expected, "{query}: {message}");
            }
            let followed = check(&format!("{selector} | count()"), Some(pack), strict);
            assert_eq!(
                followed.outcome,
                Outcome::Ready,
                "{selector} (strict={strict}): {followed:?}"
            );
        }
    }
    // A check that requires observed fields refuses a field that is only declared.
    let mut example = source("example", "example-parser");
    example["relationship"]["datasets"] = json!(["a.b"]);
    let mut declared = field(&example, "#event.dataset");
    declared["evidence_kind"] = json!("declared");
    declared["coverage"] = json!({"declared": true});
    let pack = pack_from(vec![example], vec![declared], vec![]);
    for (strict, expected) in [
        (false, "#repo=example #event.dataset=a.b"),
        (true, "#repo=example"),
    ] {
        assert_eq!(offered(&unmapped_source(new, &pack, strict)), expected);
    }
    let message = unmapped_source(new, &datasets(&["a.b", "c.d", "e.f"]), false);
    assert!(
        message.contains(
            "does not name it: `#repo=example #event.dataset=a.b` (other #event.dataset values in the map: c.d; e.f), or `#repo=example` alone if that finds nothing."
        ),
        "{message}"
    );
}

#[test]
fn an_unknown_repository_or_a_type_alone_keeps_its_answer() {
    let pack = pack();
    let all = "#repo=example #type=example-parser; #repo=other #type=other-parser";
    for (query, expected) in [
        (
            "#repo=exmaple #type=example-parser",
            "#repo=exmaple matches no mapped source. Mapped sources with the same #repo or #type: #repo=example #type=example-parser.".to_owned(),
        ),
        (
            "#repo=exmaple #type=new-parser",
            format!("#repo=exmaple and #type=new-parser match no mapped source. Mapped selectors: {all}."),
        ),
        (
            "#type=new-parser",
            format!("#type=new-parser matches no mapped source. Mapped selectors: {all}."),
        ),
        (
            "#repo=exmaple",
            format!("#repo=exmaple matches no mapped source. Mapped selectors: {all}."),
        ),
    ] {
        assert_eq!(unmapped_source(query, &pack, false), expected, "{query}");
    }
    for query in [
        "#repo=example #type=new* | count()",
        "#repo=example #type=* | count()",
    ] {
        let result = check(query, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(result.diagnostics.is_empty(), "{query}: {result:?}");
        // Which types a partial name selects is not known. `#type=*` leaves the whole repository.
        let dated = !mapped_sources(&result).is_null();
        assert_eq!(dated, query.contains("#type=*"), "{query}: {result:?}");
    }
    let unmapped = check("#repo=example #type=new-parser | count()", None, false);
    assert_eq!(unmapped.outcome, Outcome::Ready, "{unmapped:?}");
    assert_eq!(mapped_sources(&unmapped), Value::Null);
}

#[test]
fn a_long_type_list_starts_with_the_nearest_spelling_and_counts_the_rest() {
    let sources = (0..30)
        .map(|n| source("example", &format!("parser-{n:02}")))
        .chain([source("example", "vendor-syslog")])
        .collect();
    let message = unmapped_source(
        "#repo=example #type=vendor-sysolg",
        &pack_from(sources, vec![], vec![]),
        false,
    );
    assert!(
        message.contains(
            "last observed each: vendor-syslog (2026-01-08T00:00:00Z); parser-00 (2026-01-08T00:00:00Z);"
        ),
        "{message}"
    );
    assert!(message.contains("; 21 more."), "{message}");
    assert!(!message.contains("parser-09"), "{message}");
}

#[test]
fn a_check_that_used_mapped_sources_says_when_the_map_last_observed_them() {
    let mut later = source("example", "later-parser");
    later["evidence"]["observation_window"] = json!("2026-02-01T00:00:00Z/2026-02-02T00:00:00Z");
    // An import without a window: the newest retrieval of an observation counts, a parser
    // declaration or a search without a complete answer does not.
    let mut undated = source("example", "undated-parser");
    undated["evidence"] = json!({"observed": true});
    undated["provenance_ids"] = json!(["prov:old", "prov:new", "prov:declared", "prov:incomplete"]);
    let mut quiet = source("example", "quiet-parser");
    quiet["evidence"]["observed"] = json!(false);
    let pack = pack_from(
        vec![
            later,
            source("example", "example-parser"),
            undated,
            quiet,
            source("other", "other-parser"),
        ],
        vec![],
        vec![
            proof(
                "prov:old",
                "console-export",
                "observed-only",
                None,
                "2026-01-02",
            ),
            proof(
                "prov:new",
                "console-export",
                "observed-only",
                None,
                "2026-01-04T00:00:00Z",
            ),
            proof(
                "prov:declared",
                "manual-curation",
                "complete",
                None,
                "2026-05-01T00:00:00Z",
            ),
            proof(
                "prov:incomplete",
                "ngsiem-api",
                "incomplete",
                None,
                "2026-05-02T00:00:00Z",
            ),
        ],
    );
    let entry = |type_: &str, at: Option<&str>| json!({"selector": format!("#repo=example #type={type_}"), "last_observed": at});
    let example = entry("example-parser", Some(OBSERVED));
    for strict in [false, true] {
        for (query, expected) in [
            (
                "#repo=example #type=example-parser | count()",
                json!([example]),
            ),
            (
                "#type=example-parser | user.name=* | count()",
                json!([example]),
            ),
            (
                "#repo=example #type=quiet-parser | count()",
                json!([entry("quiet-parser", None)]),
            ),
            (
                "#repo=example #type=undated-parser | count()",
                json!([entry("undated-parser", Some("2026-01-04T00:00:00Z"))]),
            ),
            // The query names no source, so none is reported as the one it relied on.
            ("user.name=* | count()", Value::Null),
        ] {
            let result = check(query, Some(&pack), strict);
            assert_eq!(mapped_sources(&result), expected, "{query}: {result:?}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .all(|d| !d.message.contains("last observed")),
                "{query}: {result:?}"
            );
        }
    }
    let whole_repository = check("#repo=example | count()", Some(&pack), false);
    assert_eq!(
        mapped_sources(&whole_repository),
        json!([
            entry("quiet-parser", None),
            entry("undated-parser", Some("2026-01-04T00:00:00Z")),
            example,
            entry("later-parser", Some("2026-02-02T00:00:00Z")),
        ])
    );
    let joined = check(
        "#repo=example #type=example-parser | join({#repo=other #type=other-parser}, field=user.name, max=10)",
        Some(&pack),
        false,
    );
    assert_eq!(
        mapped_sources(&joined),
        json!([
            example,
            {"selector": "#repo=other #type=other-parser", "last_observed": OBSERVED},
        ])
    );
}

#[test]
fn a_source_without_a_repository_is_not_listed_for_a_repository() {
    let mut type_only = source("example", "loose-parser");
    type_only["selectors"] = json!({"type": "loose-parser"});
    let pack = pack_from(
        vec![source("example", "example-parser"), type_only],
        vec![],
        vec![],
    );
    let result = check("#repo=example | count()", Some(&pack), false);
    assert_eq!(
        mapped_sources(&result),
        json!([{"selector": "#repo=example #type=example-parser", "last_observed": OBSERVED}]),
        "{result:?}"
    );
}

struct Cli {
    profile: cli_support::IsolatedProfile,
    pack: String,
}

impl Cli {
    fn new(pack: &Pack) -> Self {
        let profile = cli_support::IsolatedProfile::new("cqlmatic-parser-change");
        let path = profile.path().join("pack.json");
        Writer::acquire(&path).unwrap().commit(pack).unwrap();
        Self {
            pack: path.to_str().unwrap().into(),
            profile,
        }
    }
    fn run(&self, args: &[&str]) -> (Option<i32>, String, String) {
        let Output {
            status,
            stdout,
            stderr,
        } = self
            .profile
            .command()
            .args(args)
            .args(["--pack", &self.pack])
            .output()
            .unwrap();
        (
            status.code(),
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }
}

#[test]
fn json_brief_and_text_show_the_date_without_changing_the_result() {
    let cli = Cli::new(&pack());
    let query = "#repo=example #type=example-parser | count()";
    let line = "#repo=example #type=example-parser at 2026-01-08T00:00:00Z";

    let (code, stdout, _) = cli.run(&["check", query, "--json", "--fail-on-warning"]);
    let full: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((code, &full["outcome"]), (Some(0), &json!("ready")));
    assert_eq!(full["diagnostics"], json!([]));
    assert_eq!(
        full["grounding"]["mapped_sources"][0]["last_observed"],
        OBSERVED
    );

    let (code, stdout, _) = cli.run(&["check", query, "--json", "--brief"]);
    let brief: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((code, &brief["outcome"]), (Some(0), &json!("ready")));
    assert_eq!(brief["grounding"]["map_last_observed"], line);

    let (code, stdout, stderr) = cli.run(&["check", query, "--fail-on-warning"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.starts_with("accepted (") && stdout.lines().count() == 1,
        "{stdout}"
    );
    assert_eq!(stderr, format!("map last observed: {line}\n"));

    // Generated CQL stays alone on standard output.
    let plan = cli.profile.path().join("plan.json");
    std::fs::write(
        &plan,
        json!({"source": {"repo": "example", "type": "example-parser"}, "filters": [], "steps": [{"op": "count", "as": "_count"}]}).to_string(),
    )
    .unwrap();
    let (code, stdout, stderr) = cli.run(&["generate", "--plan", plan.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stdout.contains("last observed"), "{stdout}");
    assert_eq!(stderr, format!("map last observed: {line}\n"));
}

#[test]
fn brief_and_text_name_five_sources_and_count_the_rest() {
    let sources = (0..40)
        .map(|n| source("example", &format!("parser-{n:02}")))
        .collect();
    let cli = Cli::new(&pack_from(sources, vec![], vec![]));
    let query = "#repo=example | count()";
    let (_, stdout, _) = cli.run(&["check", query, "--json", "--brief"]);
    let brief: Value = serde_json::from_str(&stdout).unwrap();
    let line = brief["grounding"]["map_last_observed"].as_str().unwrap();
    assert_eq!(line.matches("#type=").count(), 5, "{line}");
    assert!(line.ends_with("; 35 more"), "{line}");
    let (_, _, stderr) = cli.run(&["check", query]);
    assert!(
        stderr.contains(&format!("map last observed: {line}\n")),
        "{stderr}"
    );
    let (_, stdout, _) = cli.run(&["check", query, "--json"]);
    let full: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        full["grounding"]["mapped_sources"]
            .as_array()
            .unwrap()
            .len(),
        40
    );
}
