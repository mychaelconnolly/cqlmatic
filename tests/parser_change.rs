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
            parameters: Default::default(),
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
    if !require_observed {
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    }
    let found: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_UNMAPPED_SOURCE")
        .collect();
    assert_eq!(found.len(), 1, "{query}: {result:?}");
    assert_eq!(found[0].severity, Severity::Warning, "{query}");
    found[0].message.clone()
}

/// Every text the finding puts in backquotes, in order.
fn offers(message: &str) -> Vec<&str> {
    message.split('`').skip(1).step_by(2).collect()
}

const SETTLE: &str = "#repo=example | groupBy([#type], limit=max)";

fn mapped_sources(result: &Analysis) -> Value {
    serde_json::to_value(result).unwrap()["grounding"]["mapped_sources"].take()
}

#[test]
fn an_unmapped_type_dates_the_map_and_allows_for_a_parser_change() {
    let query = "#repo=example #type=new-parser | count()";
    let message = unmapped_source(query, &pack(), false);
    assert_eq!(
        message,
        "#type=new-parser matches no mapped source. Types in the map for #repo=example: example-parser (searched until 2026-01-08T00:00:00Z). Check the spelling against these. #type is the name of the parser, so a parser change after these times looks exactly like this. If the parser changed, use a selector that does not name it: `#repo=example`. `#repo=example | groupBy([#type], limit=max)` shows which types the repository holds now. To add the new type to the map, scout again, submit confirm-target with expected_sources that holds the new source and every source to keep, and then submit prepare-discovery."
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
            "#repo=example #type=other-parser matches no mapped source. Types in the map for #repo=example: example-parser (searched until 2026-01-08T00:00:00Z)."
        ),
        "{message}"
    );
    assert!(
        message.contains("The map has #type=other-parser for: #repo=other."),
        "{message}"
    );
    assert_eq!(offers(&message), ["#repo=example", SETTLE]);
}

/// `example` with one parser that sends these datasets, and `other` with another.
fn with_datasets(names: &[&str]) -> Pack {
    let mut example = source("example", "example-parser");
    example["relationship"]["datasets"] = json!(names);
    let dataset = field(&example, "#event.dataset");
    pack_from(
        vec![example, source("other", "other-parser")],
        vec![dataset],
        vec![],
    )
}

fn with_kinds(datasets: &[&str], modules: &[&str]) -> Pack {
    let mut example = source("example", "example-parser");
    example["relationship"]["record_kinds"] =
        [("#event.dataset", datasets), ("#event.module", modules)]
            .iter()
            .filter(|(_, values)| !values.is_empty())
            .map(|(field, values)| json!({"field": field, "values": values, "truncated": false}))
            .collect();
    let fields = vec![
        field(&example, "#event.dataset"),
        field(&example, "#event.module"),
    ];
    pack_from(
        vec![example, source("other", "other-parser")],
        fields,
        vec![],
    )
}

#[test]
fn every_offer_passes_a_check_and_names_only_a_value_the_map_has_and_the_query_allows() {
    let two = with_datasets(&["audit", "traffic"]);
    let new = "#repo=example #type=new-parser";
    let whole = "#repo=example";
    for (pack, query, expected, other_conditions) in [
        // Without a condition of the query's own: a value the map knows.
        (
            &two,
            new.to_owned(),
            "#repo=example #event.dataset=audit",
            false,
        ),
        (
            &with_datasets(&["a b"]),
            new.to_owned(),
            "#repo=example #event.dataset=\"a b\"",
            false,
        ),
        (
            &with_kinds(&["audit"], &["mod"]),
            new.to_owned(),
            "#repo=example #event.dataset=audit",
            false,
        ),
        (
            &with_kinds(&[], &["mod"]),
            new.to_owned(),
            "#repo=example #event.module=mod",
            false,
        ),
        (&pack(), new.to_owned(), whole, false),
        // Quotes do not stop a star from being a wildcard.
        (
            &with_datasets(&["prod.*", "prod.web"]),
            new.to_owned(),
            "#repo=example #event.dataset=prod.web",
            false,
        ),
        (&with_datasets(&["prod.*"]), new.to_owned(), whole, false),
        // One plain equality with a value the map has.
        (
            &two,
            format!("{new} #event.dataset=\"traffic\""),
            "#repo=example #event.dataset=traffic",
            false,
        ),
        (
            &two,
            format!("{new} | in(#event.dataset, values=[\"traffic\"])"),
            "#repo=example #event.dataset=traffic",
            false,
        ),
        (
            &with_kinds(&["audit"], &["mod"]),
            format!("{new} #event.module=mod"),
            "#repo=example #event.module=mod",
            false,
        ),
        // Any other condition: the query may rule out what the map knows.
        (&two, format!("{new} #event.dataset!=audit"), whole, true),
        (&two, format!("{new} NOT #event.dataset=audit"), whole, true),
        (&two, format!("{new} #event.dataset=/^aud/"), whole, true),
        (&two, format!("{new} #event.dataset=aud*"), whole, true),
        (&two, format!("{new} #event.dataset=typo"), whole, true),
        (
            &two,
            format!("{new} (#event.dataset=audit OR #event.dataset=traffic)"),
            whole,
            true,
        ),
        (
            &two,
            format!("{new} (#event.dataset=audit OR user.name=a)"),
            whole,
            true,
        ),
        (
            &two,
            format!("{new} | in(#event.dataset, values=[\"audit\", \"traffic\"])"),
            whole,
            true,
        ),
        (
            &two,
            format!("{new} #event.dataset=audit | #event.dataset!=audit"),
            whole,
            true,
        ),
        // Two such equalities: the offer keeps both.
        (
            &with_kinds(&["audit"], &["mod"]),
            format!("{new} #event.module=mod #event.dataset=audit"),
            "#repo=example #event.dataset=audit #event.module=mod",
            false,
        ),
        (
            &with_kinds(&["audit"], &["mod"]),
            format!("{new} #event.dataset=audit #event.module!=mod"),
            whole,
            true,
        ),
        // The condition of another repository's read says nothing about this one.
        (
            &two,
            format!(
                "#repo=other #type=other-parser #event.dataset!=audit | join({{{new}}}, field=user.name, max=10)"
            ),
            "#repo=example #event.dataset=audit",
            false,
        ),
        (
            &two,
            format!(
                "#repo=other #type=other-parser #event.dataset=audit | join({{{new} #event.dataset!=audit}}, field=user.name, max=10)"
            ),
            whole,
            true,
        ),
    ] {
        for strict in [false, true] {
            let message = &unmapped_source(&format!("{query} | count()"), pack, strict);
            let offers = offers(message);
            if !strict {
                assert_eq!(offers, [expected, SETTLE], "{query}: {message}");
                assert_eq!(
                    message.contains("`, and keep your other conditions."),
                    other_conditions,
                    "{query}: {message}"
                );
            }
            assert!(!offers.is_empty(), "{query}: {message}");
            for offer in offers {
                let followed = check(offer, Some(pack), strict);
                assert_eq!(
                    followed.outcome,
                    Outcome::Ready,
                    "{query} (strict={strict}) offers {offer}: {followed:?}"
                );
            }
        }
    }
    let message = unmapped_source(new, &with_datasets(&["a.b", "c.d", "e.f"]), false);
    assert!(
        message.contains(
            "does not name it: `#repo=example #event.dataset=a.b` (other #event.dataset values in the map: c.d; e.f). `#repo=example | groupBy("
        ),
        "{message}"
    );
}

#[test]
fn a_check_that_requires_observed_fields_offers_only_what_passes_it() {
    let new = "#repo=example #type=new-parser";
    // A field that is only declared is not enough for this check.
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
        let message = unmapped_source(new, &pack, strict);
        assert_eq!(offers(&message), [expected, SETTLE]);
    }
    // Two datasets and a condition on them: the search groups by both fields.
    let pack = with_datasets(&["audit", "traffic"]);
    let message = unmapped_source(&format!("{new} #event.dataset!=audit"), &pack, true);
    assert_eq!(
        offers(&message),
        ["#repo=example | groupBy([#type, #event.dataset], limit=max)"],
        "{message}"
    );
    // Two types in the repository: only a search that groups by type tells them apart.
    let pack = pack_from(
        vec![source("example", "type-a"), source("example", "type-b")],
        vec![],
        vec![],
    );
    let message = unmapped_source(new, &pack, true);
    assert_eq!(offers(&message), [SETTLE], "{message}");
    assert!(
        message.contains(
            "If the parser changed, use a selector that does not name it. `#repo=example | groupBy("
        ),
        "{message}"
    );
}

#[test]
fn a_type_alone_gets_parser_advice_and_an_unknown_repository_does_not() {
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
            format!("#type=new-parser matches no mapped source. Mapped selectors: {all}. Check the spelling. A parser change can also change #type. Run scout again, then submit confirm-target with the new source and every source to keep in expected_sources, followed by prepare-discovery."),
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
        if query.contains("#type=new*") {
            assert!(result.diagnostics.iter().any(|d| d.code == "CQL_INCOMPLETE_MAP" && d.message.contains("example-parser")));
        } else {
            assert!(result.diagnostics.is_empty(), "{query}: {result:?}");
        }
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
            "for #repo=example: vendor-syslog (searched until 2026-01-08T00:00:00Z); parser-00 (searched until 2026-01-08T00:00:00Z);"
        ),
        "{message}"
    );
    assert!(message.contains("; 21 more."), "{message}");
    assert!(!message.contains("parser-09"), "{message}");
}

#[test]
fn a_check_that_used_mapped_sources_says_until_when_the_map_searched_them() {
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
    let entry = |type_: &str, at: Option<&str>| json!({"selector": format!("#repo=example #type={type_}"), "searched_until": at});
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
                    .all(|d| !d.message.contains("searched until")),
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
            {"selector": "#repo=other #type=other-parser", "searched_until": OBSERVED},
        ])
    );
}

#[test]
fn a_date_needs_events_and_is_the_end_of_the_newest_window() {
    let early = "2026-02-01T00:00:00Z/2026-02-02T00:00:00Z";
    let late = "2026-03-01T00:00:00Z/2026-03-02T00:00:00Z";
    let proofs = || {
        vec![
            proof(
                "prov:early",
                "ngsiem-api",
                "complete",
                Some(early),
                "2026-02-02T00:05:00Z",
            ),
            proof(
                "prov:late",
                "ngsiem-api",
                "observed-only",
                Some(late),
                "2026-03-02T00:05:00Z",
            ),
            proof(
                "prov:undated",
                "console-export",
                "complete",
                None,
                "2026-04-01T00:00:00Z",
            ),
            proof(
                "prov:incomplete",
                "ngsiem-api",
                "incomplete",
                Some(late),
                "2026-03-02T00:05:00Z",
            ),
            proof(
                "prov:contract",
                "manual-curation",
                "declared-only",
                None,
                "2026-05-01T00:00:00Z",
            ),
        ]
    };
    for (what, status, evidence, ids, expected) in [
        (
            "a newer linked observation",
            "observed-only",
            json!({"observed": true, "observation_window": early}),
            json!(["prov:early", "prov:late"]),
            Some("2026-03-02T00:00:00Z"),
        ),
        (
            "a newer window of the source itself",
            "observed-only",
            json!({"observed": true, "observation_window": late}),
            json!(["prov:early"]),
            Some("2026-03-02T00:00:00Z"),
        ),
        (
            "a later retrieval without a window",
            "observed-only",
            json!({"observed": true}),
            json!(["prov:early", "prov:undated"]),
            Some("2026-02-02T00:00:00Z"),
        ),
        (
            "an offset",
            "observed-only",
            json!({"observed": true, "observation_window": "2026-02-01T00:00:00+02:00/2026-02-08T01:30:00+02:00"}),
            json!(["prov:early"]),
            Some("2026-02-07T23:30:00Z"),
        ),
        (
            "a contract next to an observation",
            "reconciled",
            json!({"declared": true, "observed": true, "observation_window": early}),
            json!(["prov:early", "prov:contract"]),
            Some("2026-02-02T00:00:00Z"),
        ),
        (
            "an incomplete search that saw events",
            "observed-only",
            json!({"observed": true, "observation_window": early}),
            json!(["prov:incomplete"]),
            Some("2026-02-02T00:00:00Z"),
        ),
        (
            "an incomplete search that saw none",
            "incomplete",
            json!({"observation_window": late}),
            json!(["prov:incomplete"]),
            None,
        ),
        (
            "a declared-only source",
            "declared-only",
            json!({"declared": true, "observation_window": early}),
            json!(["prov:early", "prov:contract"]),
            None,
        ),
        (
            "a declaration without an observation",
            "reconciled",
            json!({"declared": true, "observed": true, "observation_window": early}),
            json!(["prov:contract"]),
            None,
        ),
    ] {
        let mut example = source("example", "example-parser");
        example["inventory_status"] = json!(status);
        example["evidence"] = evidence;
        example["provenance_ids"] = ids;
        let pack = pack_from(vec![example], vec![], proofs());
        let result = check(
            "#repo=example #type=example-parser | count()",
            Some(&pack),
            false,
        );
        assert_eq!(
            mapped_sources(&result)[0]["searched_until"],
            json!(expected),
            "{what}"
        );
        let message = unmapped_source("#repo=example #type=new-parser", &pack, false);
        let date = match expected {
            Some(date) => format!("searched until {date}"),
            None => "no dated observation".into(),
        };
        assert!(
            message.contains(&format!("example-parser ({date}).")),
            "{what}: {message}"
        );
    }
}

#[test]
fn only_types_the_query_can_select_are_listed() {
    let types = ["type-a", "type-b", "type-c", "type-d", "type-e", "type-f"];
    let pack = pack_from(types.map(|t| source("example", t)).to_vec(), vec![], vec![]);
    for (query, expected) in [
        (
            "#repo=example | in(#type, values=[\"type-f\"])",
            &types[5..],
        ),
        ("#repo=example (#type=type-e OR #type=type-f)", &types[4..]),
        (
            "#repo=example | #type=type-e OR #type=type-f | count()",
            &types[4..],
        ),
        (
            "#repo=example (#type=type-e OR #type=type-f) (#type=type-f OR #type=type-a)",
            &types[5..],
        ),
        // Every filter at the start of the query counts.
        (
            "#repo=example | in(#type, values=[\"type-d\", \"type-e\", \"type-f\"]) | in(#type, values=[\"type-f\"])",
            &types[5..],
        ),
        (
            "#repo=example | in(#type, values=[\"type-e\", \"type-f\"]) | user.name=/(?<who>a)/ | #type=type-f",
            &types[5..],
        ),
        (
            "#repo=example | in(#type, values=[\"type-e\", \"type-f\"]) | #type!=type-e",
            &types[5..],
        ),
        (
            "#repo=example | !in(#type, values=[\"type-a\", \"type-b\"])",
            &types[2..],
        ),
        // A condition that does not name the types it selects.
        ("#repo=example | in(#type, values=[\"type-*\"])", &types[..]),
        (
            "#repo=example | in(#type, values=[\"type-e\", \"type-f\"]) | #type=type-*",
            &types[4..],
        ),
        (
            "#repo=example | groupBy([#type]) | in(#type, values=[\"type-f\"])",
            &types[..],
        ),
        // The two reads share a repository. Only one of them has the condition.
        (
            "#repo=example | in(#type, values=[\"type-f\"]) | join({#repo=example}, field=user.name, max=10)",
            &types[..],
        ),
        // Each query of a join has its own condition, and a query over the same events adds none.
        (
            "#repo=example | in(#type, values=[\"type-f\"]) | join({#repo=example #type=type-e}, field=user.name, max=10)",
            &types[4..],
        ),
        (
            "#repo=example #type=type-f | join({#repo=example | in(#type, values=[\"type-e\"])}, field=user.name, max=10)",
            &types[4..],
        ),
        (
            "#repo=example | in(#type, values=[\"type-f\"]) | groupBy(host.name, function={user.name=a | count()})",
            &types[5..],
        ),
        (
            "#repo=example | in(#type, values=[\"type-f\"]) | groupBy(host.name, function={in(#type, values=[\"type-a\", \"type-f\"]) | count()})",
            &types[5..],
        ),
        (
            "#repo=example | in(#type, values=[\"type-e\", \"type-f\"]) | case { #type=type-e | x := 1; * | x := 2 } | groupBy(user.name)",
            &types[4..],
        ),
    ] {
        let result = check(query, Some(&pack), false);
        let listed = mapped_sources(&result);
        let listed: Vec<_> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["selector"].as_str().unwrap())
            .collect();
        let expected: Vec<_> = expected
            .iter()
            .map(|t| format!("#repo=example #type={t}"))
            .collect();
        assert_eq!(listed, expected, "{query}");
    }
}

#[test]
fn a_listed_selector_is_a_query_that_selects_the_source() {
    let pack = pack_from(
        vec![
            source("mail logs", "old parser"),
            source("mail logs", "parser*"),
        ],
        vec![],
        vec![],
    );
    let listed = mapped_sources(&check("#repo=\"mail logs\" | count()", Some(&pack), false));
    assert_eq!(
        listed,
        json!([
            {"selector": "#repo=\"mail logs\" #type=\"old parser\"", "searched_until": OBSERVED},
            {"selector": "#repo=\"mail logs\" #type=/\\Aparser\\*\\z/", "searched_until": OBSERVED},
        ])
    );
    let selector = listed[0]["selector"].as_str().unwrap();
    let followed = check(selector, Some(&pack), false);
    assert_eq!(
        mapped_sources(&followed),
        json!([listed[0]]),
        "{followed:?}"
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
        json!([{"selector": "#repo=example #type=example-parser", "searched_until": OBSERVED}]),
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
    let line = "#repo=example #type=example-parser (searched until 2026-01-08T00:00:00Z)";

    let (code, stdout, _) = cli.run(&["check", query, "--json", "--fail-on-warning"]);
    let full: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((code, &full["outcome"]), (Some(0), &json!("ready")));
    assert_eq!(full["diagnostics"], json!([]));
    assert_eq!(
        full["grounding"]["mapped_sources"][0]["searched_until"],
        OBSERVED
    );

    let (code, stdout, _) = cli.run(&["check", query, "--json", "--brief"]);
    let brief: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((code, &brief["outcome"]), (Some(0), &json!("ready")));
    assert_eq!(brief["grounding"]["map_dates"], line);

    let (code, stdout, stderr) = cli.run(&["check", query, "--fail-on-warning"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.starts_with("accepted (") && stdout.lines().count() == 1,
        "{stdout}"
    );
    assert_eq!(stderr, format!("map dates: {line}\n"));

    // Generated CQL stays alone on standard output.
    let plan = cli.profile.path().join("plan.json");
    std::fs::write(
        &plan,
        json!({"source": {"repo": "example", "type": "example-parser"}, "filters": [], "steps": [{"op": "count", "as": "_count"}]}).to_string(),
    )
    .unwrap();
    let (code, stdout, stderr) = cli.run(&["generate", "--plan", plan.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stdout.contains("map dates"), "{stdout}");
    assert_eq!(stderr, format!("map dates: {line}\n"));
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
    let line = brief["grounding"]["map_dates"].as_str().unwrap();
    assert_eq!(line.matches("#type=").count(), 5, "{line}");
    assert!(line.ends_with("; 35 more"), "{line}");
    let (_, _, stderr) = cli.run(&["check", query]);
    assert!(stderr.contains(&format!("map dates: {line}\n")), "{stderr}");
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

/// One repository with several parsers. Each has its datasets and one field of its own.
fn shared(parsers: &[(&str, &[&str], &str)]) -> Pack {
    let (mut sources, mut fields) = (vec![], vec![]);
    for (type_, datasets, own) in parsers {
        let mut source = source("example", type_);
        source["relationship"]["datasets"] = json!(datasets);
        fields.extend([field(&source, "#event.dataset"), field(&source, own)]);
        sources.push(source);
    }
    pack_from(sources, fields, vec![])
}

#[test]
fn the_offer_names_a_dataset_of_the_nearest_parser_that_has_the_fields_of_the_query() {
    let lease: (&str, &[&str], &str) = ("dhcp", &["dhcp.lease"], "client.mac");
    let traffic: (&str, &[&str], &str) =
        ("firewall-old", &["fw.threat", "fw.traffic"], "source.ip");
    let audit: (&str, &[&str], &str) = ("firewall-audit", &["fw.audit"], "actor.name");
    let whole = "#repo=example";
    for (parsers, type_, read, expected) in [
        // Not the first dataset of the repository.
        (
            vec![lease, traffic],
            "firewall-new",
            "source.ip",
            "#repo=example #event.dataset=fw.threat",
        ),
        (
            vec![lease, traffic],
            "firewall-new",
            "user.name",
            "#repo=example #event.dataset=fw.threat",
        ),
        (
            vec![lease, traffic],
            "dhcpd",
            "client.mac",
            "#repo=example #event.dataset=dhcp.lease",
        ),
        // The nearest parser never sent this field, and another one did.
        (vec![lease, traffic], "firewall-new", "client.mac", whole),
        // No parser is near, or two are equally near.
        (vec![lease, traffic], "web", "user.name", whole),
        (
            vec![("fw-a", &["a"], "x"), ("fw-b", &["b"], "y")],
            "fw-c",
            "user.name",
            whole,
        ),
        // The only parser of the repository.
        (
            vec![audit],
            "web",
            "actor.name",
            "#repo=example #event.dataset=fw.audit",
        ),
        (
            vec![audit],
            "web",
            "actor.nome",
            "#repo=example #event.dataset=fw.audit",
        ),
    ] {
        let query = format!("#repo=example #type={type_} | {read}=* | count()");
        let message = unmapped_source(&query, &shared(&parsers), false);
        assert_eq!(offers(&message), [expected, SETTLE], "{query}: {message}");
        assert!(
            !message.contains("dhcp.lease") || expected.contains("dhcp.lease"),
            "{message}"
        );
    }
}

#[test]
fn the_nearest_types_come_first_in_a_long_list() {
    let names: Vec<_> = (0..25).map(|n| format!("kind{n:02}-parser")).collect();
    let pack = pack_from(
        names.iter().map(|name| source("example", name)).collect(),
        vec![],
        vec![],
    );
    for (type_, nearest) in [
        ("knd17-parser", "kind17-parser"),
        ("KIND17-PARSER", "kind17-parser"),
        ("kind1-parser", "kind10-parser"),
        ("ind23-parser", "kind23-parser"),
    ] {
        let message = unmapped_source(&format!("#repo=example #type={type_}"), &pack, false);
        let list = message.split(" for #repo=example: ").nth(1).unwrap();
        assert!(
            list.starts_with(&format!("{nearest} (")),
            "{type_}: {message}"
        );
        assert!(list.contains("; 15 more"), "{type_}: {message}");
    }
}

#[test]
fn longer_parser_names_list_the_shared_beginning_first_without_choosing_it() {
    let alpha: Vec<_> = (0..12).map(|n| format!("alpha-parser-{n:02}")).collect();
    let mut parsers: Vec<(&str, &[&str], &str)> = alpha
        .iter()
        .map(|name| (name.as_str(), &[][..], "example.detail"))
        .collect();
    parsers.extend([
        ("dhcp", &["dhcp.lease"][..], "example.detail"),
        (
            "examplecorp-cloudtrail",
            &["cloud.audit"][..],
            "example.detail",
        ),
        (
            "fw-paloalto-ngfw",
            &["firewall.traffic"][..],
            "example.detail",
        ),
    ]);
    let pack = shared(&parsers);
    for (type_, nearest) in [
        ("examplecorp-cloudtrail-v2", "examplecorp-cloudtrail"),
        ("FW-PALOALTO-NGFW-v2", "fw-paloalto-ngfw"),
    ] {
        let message = unmapped_source(&format!("#repo=example #type={type_}"), &pack, false);
        let list = message.split(" for #repo=example: ").nth(1).unwrap();
        assert!(list.starts_with(&format!("{nearest} (")), "{message}");
        assert!(list.contains("; 5 more."), "{message}");
        assert_eq!(offers(&message), ["#repo=example", SETTLE], "{message}");
    }
}

#[test]
fn names_that_are_not_plain_words_stand_in_quotes() {
    let forged = "x (2026-01-08T00:00:00Z); real-parser";
    let mut odd = source("third party", "palo alto");
    odd["name"] = json!("odd");
    let pack = pack_from(
        vec![
            source("example", "trail "),
            source("example", forged),
            source("example", "plain"),
            odd,
        ],
        vec![],
        vec![],
    );
    let message = unmapped_source("#repo=example #type=trail", &pack, false);
    for part in [
        "\"trail \" (searched until 2026",
        &format!("\"{forged}\" (searched until 2026"),
        " plain (searched until 2026",
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
    let result = check(
        "#repo=\"third party\" #type=\"palo alto\" | \"a c\"=* | count()",
        Some(&pack),
        false,
    );
    let found = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_UNMAPPED_FIELD");
    let message = &found.unwrap_or_else(|| panic!("{result:?}")).message;
    let start = "\"a c\" is not observed, documented or declared in the map for #repo=\"third party\" #type=\"palo alto\".";
    assert!(message.starts_with(start), "{message}");
    let message = unmapped_source("#repo=\"no such\" | count()", &pack, false);
    assert!(
        message.starts_with("#repo=\"no such\" matches no mapped source."),
        "{message}"
    );
}
