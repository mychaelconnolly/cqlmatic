use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
    inventory::{InventorySource, InventoryState, TargetScope},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

const ALPHA: &str = "#repo=alpha_repo #type=alpha-json";
const BETA: &str = "#repo=beta_repo #type=beta-syslog";
const WINDOW: &str = "2026-01-01T00:00:00Z/2026-01-01T00:15:00Z";

fn source(id: &str, repo: &str, type_: &str) -> Value {
    json!({
        "id": id,
        "kind": "repo",
        "name": repo,
        "inventory_status": "observed-only",
        "selectors": {"repo": repo, "type": type_},
        "evidence": {"observed": true},
        "provenance_ids": ["prov:synthetic"]
    })
}

fn field(source: &str, path: &str, observed: bool) -> Value {
    json!({
        "id": format!("env:field:{source}:{path}"),
        "source_id": source,
        "path": path.trim_start_matches('#'),
        "data_type": "string",
        "is_tag": path.starts_with('#'),
        "evidence_kind": if observed { "observed" } else { "documented" },
        "coverage": {"observed": if observed { json!(true) } else { Value::Null }},
        "provenance_ids": ["prov:synthetic"]
    })
}

/// A field the map measured in alpha's sample window and did not observe.
fn measured_absent(path: &str, declared: bool) -> Value {
    json!({
        "id": format!("env:field:alpha:{path}"),
        "source_id": "env:repo:alpha",
        "path": path,
        "data_type": "unknown",
        "is_tag": false,
        "evidence_kind": "observed",
        "observation_window": WINDOW,
        "coverage": {"declared": declared, "observed": false, "rate": 0},
        "provenance_ids": ["prov:synthetic"]
    })
}

fn sources() -> Vec<Value> {
    vec![
        source("env:repo:alpha", "alpha_repo", "alpha-json"),
        source("env:repo:beta", "beta_repo", "beta-syslog"),
    ]
}

/// One observed field, a documented field, a tag and an array element in alpha, and
/// documented fields only in beta.
fn fields() -> Vec<Value> {
    vec![
        field("env:repo:alpha", "src.ip", true),
        field("env:repo:alpha", "#Vendor", true),
        field("env:repo:alpha", "user.name", false),
        field("env:repo:alpha", "event.category[0]", false),
        field("env:repo:beta", "host.name", false),
        field("env:repo:beta", "process.name", false),
    ]
}

fn pack() -> Pack {
    pack_from(sources(), fields(), "synthetic-view")
}

fn pack_from(sources: Vec<Value>, fields: Vec<Value>, view: &str) -> Pack {
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: view.into(),
        },
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources,
            fields,
            provenance: vec![json!({
                "id": "prov:synthetic",
                "source_type": "mcp-observation",
                "canonical_source": "synthetic unmapped grounding regression",
                "retrieved_at": "2026-01-01T00:00:00Z",
                "redaction_status": "none",
                "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap()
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

fn warnings<'a>(result: &'a Analysis, code: &str) -> Vec<&'a str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == code && d.severity == Severity::Warning)
        .map(|d| d.message.as_str())
        .collect()
}

#[test]
fn a_grounding_warning_at_one_stage_has_a_position() {
    let pack = pack();
    for (query, code, line, text) in [
        (
            "#repo=alpha_repo\n| dest.made_up=x",
            "CQL_UNMAPPED_FIELD",
            2,
            "dest.made_up=x",
        ),
        (
            "// source selection\n#repo=unknown_repo\n| count()",
            "CQL_UNMAPPED_SOURCE",
            2,
            "#repo=unknown_repo",
        ),
    ] {
        let result = check(query, Some(&pack), false);
        let diagnostic = result.diagnostics.iter().find(|d| d.code == code).unwrap();
        let span = diagnostic
            .span
            .as_ref()
            .unwrap_or_else(|| panic!("{query}: {diagnostic:?}"));
        assert_eq!((span.line, &query[span.start..span.end]), (line, text));
    }
}

#[test]
fn a_grounding_warning_across_stages_has_no_single_position() {
    let result = check(
        "#repo=alpha_repo | made.up=a | made.up=b",
        Some(&pack()),
        false,
    );
    let warnings: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_UNMAPPED_FIELD")
        .collect();
    assert_eq!(warnings.len(), 1, "{result:?}");
    assert!(warnings[0].span.is_none(), "{warnings:?}");
}

#[test]
fn match_guard_reads_require_field_grounding() {
    let query = "#repo=alpha_repo | made.up match { in(values=[a]) => y:=1; * => y:=2 }";
    let mapped = pack();
    let ordinary = check(query, Some(&mapped), false);
    assert_eq!(ordinary.outcome, Outcome::NeedsFix, "{ordinary:?}");
    assert!(one_warning(&ordinary, "CQL_UNMAPPED_FIELD").contains("made.up"));
    let strict = check(query, Some(&mapped), true);
    assert_eq!(strict.outcome, Outcome::NeedsContext, "{strict:?}");
    assert_eq!(strict.grounding.missing, ["alpha_repo:*:made.up"]);
}

fn assert_no_warning(query: &str, pack: &Pack) {
    let result = check(query, Some(pack), false);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{query}: {:?}",
        result.diagnostics
    );
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| d.severity != Severity::Warning),
        "{query}: {:?}",
        result.diagnostics
    );
    assert_eq!(result.exit_code(true), 0, "{query}");
}

#[test]
fn a_field_the_selected_source_lacks_warns_and_names_the_source() {
    let result = check(
        r#"#repo=alpha_repo | dest.made_up="x" | count()"#,
        Some(&pack()),
        false,
    );
    assert_eq!(
        result.outcome,
        Outcome::NeedsFix,
        "{:?}",
        result.diagnostics
    );
    assert_eq!(result.exit_code(false), 1);
    let found = warnings(&result, "CQL_UNMAPPED_FIELD");
    assert_eq!(found.len(), 1, "{:?}", result.diagnostics);
    assert!(found[0].contains("dest.made_up"), "{}", found[0]);
    assert!(found[0].contains(ALPHA), "{}", found[0]);
    assert!(!found[0].contains(BETA), "{}", found[0]);
    assert_eq!(
        result.grounding.basis["alpha_repo:*:dest.made_up"],
        "query-supplied; not measured in selected pack"
    );
    assert_eq!(result.exit_code(true), 1);
}

#[test]
fn a_field_no_mapped_source_has_names_every_source_when_the_query_selects_none() {
    let result = check(r#"audit.made_up_id=4624 | count()"#, Some(&pack()), false);
    let found = warnings(&result, "CQL_UNMAPPED_FIELD");
    assert_eq!(found.len(), 1, "{:?}", result.diagnostics);
    assert!(found[0].contains("audit.made_up_id"), "{}", found[0]);
    assert!(
        found[0].contains(ALPHA) && found[0].contains(BETA),
        "{}",
        found[0]
    );
    assert_no_warning(r#"process.name="x" | count()"#, &pack());
}

fn assert_quiet(query: &str, pack: &Pack, key: &str, basis: &str) {
    let result = check(query, Some(pack), false);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{query}: {:?}",
        result.diagnostics
    );
    assert_eq!(
        result.grounding.basis.get(key).map(String::as_str),
        Some(basis),
        "{query}: {:?}",
        result.grounding.basis
    );
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.code.starts_with("CQL_UNMAPPED_") && d.code != "CQL_GROUNDING_LENIENT"),
        "{query}: {:?}",
        result.diagnostics
    );
}

#[test]
fn documented_produced_tag_array_and_metadata_fields_are_quiet() {
    let unmeasured = "query-supplied; not measured in selected pack";
    let array =
        format!("{unmeasured}; CQL_UNMAPPED_FIELD skipped: covered by array element record");
    let metadata = format!("{unmeasured}; CQL_UNMAPPED_FIELD skipped: metadata field");
    let listed = "listed field namespace; population not measured";
    for (query, key, basis) in [
        (
            r#"#repo=alpha_repo | user.name="x" | count()"#,
            "alpha_repo:*:user.name",
            listed,
        ),
        (
            r#"#repo=alpha_repo | n := length(src.ip) | n > 3 | count()"#,
            "alpha_repo:*:n",
            "query-produced; conditional; incoming field unverified",
        ),
        (
            r#"#repo=alpha_repo | #Vendor="x" | count()"#,
            "alpha_repo:*:#Vendor",
            "observed in a bounded sample",
        ),
        (
            r#"#repo=alpha_repo | event.category[0]="network" | count()"#,
            "alpha_repo:*:event.category[0]",
            listed,
        ),
        (
            r#"#repo=alpha_repo | array:contains(array="event.category[]", value="network") | count()"#,
            "alpha_repo:*:event.category[]",
            array.as_str(),
        ),
        (
            r#"#repo=alpha_repo | @ingesttimestamp > 0 | count()"#,
            "alpha_repo:*:@ingesttimestamp",
            metadata.as_str(),
        ),
    ] {
        assert_quiet(query, &pack(), key, basis);
    }
}

#[test]
fn a_correct_query_with_a_map_gets_no_grounding_warning() {
    assert_no_warning(
        r#"#repo=alpha_repo | src.ip="10.0.0.1" | groupBy([user.name], limit=max)"#,
        &pack(),
    );
    assert_no_warning(
        r#"#repo=beta_repo #type=beta-syslog | host.name="h" | count()"#,
        &pack(),
    );
}

#[test]
fn a_repository_no_mapped_source_has_warns_and_names_the_mapped_selectors() {
    let result = check(
        r#"#repo=gamma_repo | src.ip=* | count()"#,
        Some(&pack()),
        false,
    );
    assert_eq!(
        result.outcome,
        Outcome::NeedsFix,
        "{:?}",
        result.diagnostics
    );
    let found = warnings(&result, "CQL_UNMAPPED_SOURCE");
    assert_eq!(found.len(), 1, "{:?}", result.diagnostics);
    assert!(found[0].contains("#repo=gamma_repo"), "{}", found[0]);
    assert!(
        found[0].contains(ALPHA) && found[0].contains(BETA),
        "{}",
        found[0]
    );
    assert!(!found[0].contains("view"), "{}", found[0]);
    assert!(
        warnings(&result, "CQL_UNMAPPED_FIELD").is_empty(),
        "{:?}",
        result.diagnostics
    );
    assert_eq!(result.exit_code(true), 1);

    let result = check(
        r#"#repo=alpha_repo #type=beta-syslog | src.ip=* | count()"#,
        Some(&pack()),
        false,
    );
    let found = warnings(&result, "CQL_UNMAPPED_SOURCE");
    assert_eq!(found.len(), 1, "{:?}", result.diagnostics);
    assert!(
        found[0].contains("#repo=alpha_repo #type=beta-syslog"),
        "{}",
        found[0]
    );
}

#[test]
fn the_target_view_name_used_as_a_repository_is_called_the_view() {
    for query in [
        r#"#repo=synthetic-view | src.ip="10.0.0.1" | count()"#,
        r#"#repo="synthetic-view" | dest.made_up="x" | count()"#,
    ] {
        let result = check(query, Some(&pack()), false);
        let found = warnings(&result, "CQL_UNMAPPED_SOURCE");
        assert_eq!(found.len(), 1, "{query}: {:?}", result.diagnostics);
        assert!(found[0].contains("#repo=synthetic-view"), "{}", found[0]);
        assert!(found[0].contains("target view"), "{}", found[0]);
        assert!(
            found[0].contains(ALPHA) && found[0].contains(BETA),
            "{}",
            found[0]
        );
        assert_eq!(
            !warnings(&result, "CQL_UNMAPPED_FIELD").is_empty(),
            query.contains("dest.made_up"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let result = check(
        r#"#repo=synthetic-view #type=beta-syslog | host.name=* | count()"#,
        Some(&pack()),
        false,
    );
    let found = warnings(&result, "CQL_UNMAPPED_SOURCE");
    assert_eq!(found.len(), 1, "{:?}", result.diagnostics);
    assert!(found[0].contains("target view"), "{}", found[0]);
    assert!(found[0].contains(BETA), "{}", found[0]);
    assert!(!found[0].contains(ALPHA), "{}", found[0]);
}

#[test]
fn strict_mode_reports_missing_fields_and_keeps_selector_warnings() {
    for (query, missing) in [
        (
            r#"#repo=alpha_repo | dest.made_up="x" | count()"#,
            vec!["alpha_repo:*:dest.made_up"],
        ),
        (
            r#"#repo=synthetic-view | src.ip="10.0.0.1" | count()"#,
            vec!["synthetic-view:*:src.ip"],
        ),
        (
            r#"#repo=alpha_repo | user.name="x" | count()"#,
            vec!["alpha_repo:*:user.name"],
        ),
    ] {
        let result = check(query, Some(&pack()), true);
        assert_eq!(result.outcome, Outcome::NeedsContext, "{query}");
        assert_eq!(result.grounding.missing, missing, "{query}");
        let codes: Vec<_> = result.diagnostics.iter().map(|d| d.code.as_str()).collect();
        if query.contains("synthetic-view") {
            assert_eq!(
                codes,
                ["CQL_CONTEXT_REQUIRED", "CQL_UNMAPPED_SOURCE"],
                "{query}"
            );
        } else {
            assert_eq!(codes, ["CQL_CONTEXT_REQUIRED"], "{query}");
        }
    }
    let result = check(
        r#"#repo=alpha_repo | src.ip="10.0.0.1" | count()"#,
        Some(&pack()),
        true,
    );
    assert_eq!(result.outcome, Outcome::Ready);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
}

#[test]
fn without_a_map_check_adds_no_grounding_warning() {
    let result = check("groupBy([user], function=count(), limit=max)", None, false);
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    let codes: Vec<_> = result
        .diagnostics
        .iter()
        .map(|d| (d.code.as_str(), d.severity.clone()))
        .collect();
    assert_eq!(codes, [("CQL_GROUPBY_LIMIT", Severity::Info)]);
    assert_eq!(result.exit_code(true), 0);
    assert_eq!(
        result.grounding.basis["*:*:user"],
        "query-supplied; deployment unverified"
    );
}

fn one_warning(result: &Analysis, code: &str) -> String {
    let found = warnings(result, code);
    assert_eq!(found.len(), 1, "{code}: {:?}", result.diagnostics);
    found[0].to_string()
}

fn no_warning(result: &Analysis, code: &str) {
    assert!(
        warnings(result, code).is_empty(),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn a_drop_pattern_and_the_name_it_matches_use_the_map_alike() {
    let mapped = pack();
    let named = "drop(src.ip)";
    for query in [
        "#repo=alpha_repo | drop(src.ip) | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | user.name=* | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | parseJson(field=user.name) | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | x := 1 | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | src.ip := 1 | src.ip=1",
        "#repo=alpha_repo | src.ip := 1 | drop(src.ip) | src.ip=1",
        "#repo=alpha_repo | groupBy([src.ip, user.name]) | drop(src.ip) | sort(src.ip)",
        "#repo=alpha_repo | case { user.name=a | drop(src.ip); * } | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | user.name=*",
        "#repo=alpha_repo | drop(src.ip) | not_mapped=*",
    ] {
        for require_observed in [false, true] {
            let by_name = check(query, Some(&mapped), require_observed);
            let pattern = query.replace(named, r#"drop(["src.*"], mode=glob)"#);
            let by_pattern = check(&pattern, Some(&mapped), require_observed);
            assert_eq!(by_pattern.outcome, by_name.outcome, "{pattern}");
            let codes = |result: &Analysis| {
                result
                    .diagnostics
                    .iter()
                    .filter(|d| !d.message.contains("documented from version"))
                    .map(|d| (d.code.clone(), d.message.clone()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(codes(&by_pattern), codes(&by_name), "{pattern}");
            assert_eq!(by_pattern.grounding.basis, by_name.grounding.basis);
        }
    }
    // The pattern itself is not looked up as a field.
    let result = check(
        r#"#repo=alpha_repo | drop(["src.*"], mode=glob) | user.name=*"#,
        Some(&mapped),
        false,
    );
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("src.*"))
    );
}

#[test]
fn reading_a_field_an_earlier_step_removed_warns_with_or_without_a_map() {
    let mapped = pack();
    for query in [
        "#repo=alpha_repo | drop(src.ip) | src.ip=*",
        "#repo=alpha_repo | rename(field=src.ip, as=source_ip) | src.ip=*",
    ] {
        for pack in [Some(&mapped), None] {
            let result = check(query, pack, false);
            assert_eq!(result.outcome, Outcome::NeedsFix, "{query}");
            let message = one_warning(&result, "CQL_DROPPED_FIELD");
            assert!(message.starts_with("'src.ip' "), "{message}");
            let diagnostic = result
                .diagnostics
                .iter()
                .find(|d| d.code == "CQL_DROPPED_FIELD")
                .unwrap();
            let span = diagnostic
                .span
                .as_ref()
                .unwrap_or_else(|| panic!("{query}: {diagnostic:?}"));
            assert_eq!(&query[span.start..span.end], "src.ip=*");
            assert_eq!(result.exit_code(true), 1, "{query}");
        }
    }
    assert_no_warning(
        "#repo=alpha_repo | rename(field=src.ip, as=source_ip) | source_ip=*",
        &mapped,
    );
    // Filters, other removals and steps that write other named fields do not bring the field back.
    for query in [
        "#repo=alpha_repo | drop(src.ip) | user.name=* | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | drop(user.name) | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | x := src.ip",
        r#"#repo=alpha_repo | drop(src.ip) | "login" | src.ip=*"#,
        "#repo=alpha_repo | drop(src.ip) | /login/ | src.ip=*",
        r#"#repo=alpha_repo | drop(src.ip) | text:contains(string=user.name, substring="a") | src.ip=*"#,
        r#"#repo=alpha_repo | drop(src.ip) | test(user.name != "a") | src.ip=*"#,
        r#"#repo=alpha_repo | drop(src.ip) | !test(user.name == "a") | src.ip=*"#,
        "#repo=alpha_repo | drop(src.ip) | x := 1 | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | rename(field=user.name, as=person) | src.ip=*",
        "#repo=alpha_repo | rename(field=src.ip, as=old_ip) | x := old_ip | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | sort(user.name, limit=5) | src.ip=*",
        r#"#repo=alpha_repo | drop(src.ip) | format("%s", field=user.name, as=y) | src.ip=*"#,
        r#"#repo=alpha_repo | drop(src.ip) | parseJson(field=user.name, prefix="dst.") | src.ip=*"#,
        "#repo=alpha_repo | drop(src.ip) | user.name=/(?<k>x)/ | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | /(?<k>x)/ | src.ip=*",
        "#repo=alpha_repo | case { user.name=a | drop(src.ip); * | select([user.name]) } | x := 1 | src.ip=*",
        // A removal after a parser counts even when an earlier step removed the same name.
        "#repo=alpha_repo | rename(field=src.ip, as=old_ip) | parseJson(field=user.name) | drop(src.ip) | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | parseJson(field=user.name) | rename(field=src.ip, as=new_ip) | src.ip=*",
    ] {
        let message = one_warning(&check(query, Some(&mapped), false), "CQL_DROPPED_FIELD");
        assert!(message.starts_with("'src.ip' "), "{query}: {message}");
    }
    // A parser in between may write the field again, also in one branch, and so does a step that names it.
    for query in [
        r#"#repo=alpha_repo | payload := "{\"ip\":\"192.0.2.1\"}" | drop(src.ip) | parseJson(field=payload,prefix="src.") | src.ip=*"#,
        "#repo=alpha_repo | drop(src.ip) | parseJson(field=user.name) | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | x := 1 | kvParse(user.name) | y := 1 | src.ip=*",
        "#repo=alpha_repo | case { user.name=a | drop(src.ip) | kvParse(user.name); * | drop(src.ip) } | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | src.ip := user.name | src.ip=*",
        r#"#repo=alpha_repo | drop(src.ip) | format("%s", field=user.name, as=src.ip) | src.ip=*"#,
        "#repo=alpha_repo | drop(src.ip) | rename(field=user.name, as=src.ip) | src.ip=*",
        // So may a function whose result has columns that nobody can know from the query.
        "#repo=alpha_repo | drop(src.ip) | transpose() | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | worldMap(ip=user.name) | src.ip=*",
    ] {
        let result = check(query, Some(&mapped), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        no_warning(&result, "CQL_DROPPED_FIELD");
    }
    let result = check(
        "#repo=alpha_repo | select([src.ip]) | user.name=*",
        Some(&mapped),
        false,
    );
    one_warning(&result, "CQL_DROPPED_FIELD");
    let result = check(
        "#repo=alpha_repo | drop(src.ip) | src.ip=*",
        Some(&mapped),
        true,
    );
    let codes: Vec<_> = result.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert_eq!(codes, ["CQL_IMPLICIT_TAIL", "CQL_CONTEXT_REQUIRED"]);
}

#[test]
fn a_field_that_one_branch_still_has_is_not_called_removed() {
    let array = r#"#repo=alpha_repo | splitString(user.name, by="-", as=x)"#;
    for steps in [
        r#"select([a, user.name]) | splitString(user.name, by="-", as=x) | case { a=v0; * | drop([x[1]]) } | x[1]=x"#,
        r#"table([user.name, x[0]], limit=max) | splitString(user.name, by="-", as=x) | case { user.name=v0 | select([x[0], "a?"]); * } | x[2]=x"#,
        "drop(src.ip) | case { user.name=a | src.ip := user.name; * } | src.ip=*",
        "case { user.name=a | drop(src.ip); * } | src.ip=*",
        "rename(field=src.ip, as=a) | case { user.name=v0 | rename(field=a, as=ab); * } | a=x",
        r#"splitString(user.name, by="-", as=x) | case { a=v0 | array:drop("x[]"); * | select([x[0]]) } | x[0]=x"#,
        r#"splitString(user.name, by="-", as=x) | case { a=v0 | array:drop("x[]"); * | select([x[0]]) } | array:contains("x[]", value=x)"#,
        r#"table([user.name], limit=max) | kvParse(user.name) | select(["a?"]) | ab=x"#,
    ] {
        let result = check(&format!("#repo=alpha_repo | {steps}"), None, false);
        assert_eq!(result.outcome, Outcome::Ready, "{steps}: {result:?}");
        no_warning(&result, "CQL_DROPPED_FIELD");
    }
    for (steps, field) in [
        (
            "case { a=v0 | drop([x[1]]); * | drop([x[1]]) } | x[1]=x",
            "x[1]",
        ),
        (
            r#"case { a=v0 | array:drop("x[]"); * | array:drop("x[]") } | x[2]=x"#,
            "x[2]",
        ),
        (
            r#"case { a=v0 | array:drop("x[]"); * | select([a]) } | y := 1 | x[2]=x"#,
            "x[2]",
        ),
        (
            "rename(field=src.ip, as=a) | case { a=v0 | rename(field=a, as=ab) } | a=x",
            "a",
        ),
    ] {
        let result = check(&format!("{array} | {steps}"), None, false);
        let message = one_warning(&result, "CQL_DROPPED_FIELD");
        assert!(
            message.starts_with(&format!("'{field}' ")),
            "{steps}: {message}"
        );
    }
    // What a projection with a pattern leaves out is gone, also after a parser that may have written it.
    for (query, field) in [
        (
            r#"table([user.name], limit=max) | kvParse(user.name) | case { a=v0 | select(["a?"]); * | drop([c]) } | c=x"#,
            "c",
        ),
        (
            "correlate(first: { kind=a | drop(user) } include: *, second: { kind=b | host <=> first.host }, within=5m) | first.user=x",
            "first.user",
        ),
    ] {
        let message = one_warning(&check(query, None, false), "CQL_DROPPED_FIELD");
        assert!(
            message.starts_with(&format!("'{field}' ")),
            "{query}: {message}"
        );
    }
}

#[test]
fn membership_filters_compare_fields_with_the_selected_sources() {
    let result = check(
        r##"in(field="#repo", values=["alpha_repo"]) | host.name=*"##,
        Some(&pack()),
        false,
    );
    assert_eq!(result.outcome, Outcome::NeedsFix);
    let note = one_warning(&result, "CQL_UNMAPPED_FIELD");
    assert!(
        note.contains("alpha_repo") && note.contains("host.name"),
        "{note}"
    );
    for query in [
        r##"in(field="#repo", values=["alpha_repo"]) | made.up=*"##,
        r##"made.up=* | in(field="#type", values=["alpha-json"])"##,
        r##"in(field="#repo", values=["alpha_repo", "beta_repo"]) | made.up=*"##,
    ] {
        let result = check(query, Some(&pack()), false);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}");
        assert!(one_warning(&result, "CQL_UNMAPPED_FIELD").contains("made.up"));
    }
    assert_no_warning(r#"#repo=~in(values=["alpha_repo"]) | count()"#, &pack());
    let result = check(
        r##"#repo=alpha_repo | in(field="#type", values=["alpha-json", "gamma-json"]) | made.up=*"##,
        Some(&pack()),
        false,
    );
    assert!(one_warning(&result, "CQL_UNMAPPED_FIELD").contains("made.up"));
}

#[test]
fn only_wildcard_membership_relaxes_fields_listed_elsewhere_in_its_own_query() {
    let pack = pack();
    for (query, expected) in [
        (
            r#"#repo=alpha_repo outer.missing=* | join({host.name=* | in(#repo, values=["alpha_repo"])}, field=src.ip, max=10)"#,
            "outer.missing",
        ),
        (
            r##"#repo=alpha_repo outer.missing=* | join({in(field="#repo", values=["alpha_repo"]) | host.name=*}, field=src.ip, max=10)"##,
            "outer.missing",
        ),
        (
            r##"defineTable(name="local_table", query={host.name=* | in(field="#repo", values=["alpha_repo"])}, include=[src.ip]) | #repo=alpha_repo outer.missing=* | match(file=local_table, field=src.ip, strict=true)"##,
            "outer.missing",
        ),
        (
            r#"in(#repo, values=["alpha_repo"]) | host.name=* | join({#repo=alpha_repo inner.missing=*}, field=src.ip, max=10)"#,
            "inner.missing",
        ),
        (
            r#"correlate(A:{in(#repo, values=["alpha_repo"]) | host.name=*}, B:{#repo=alpha_repo b.missing=* | src.ip <=> A.src.ip}, within=5m)"#,
            "b.missing",
        ),
    ] {
        let result = check(query, Some(&pack), false);
        let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
        assert!(
            message.contains(expected) && message.contains("host.name"),
            "{query}: {message}"
        );
        let query = query.replace("\"alpha_repo\"", "\"alpha_*\"");
        let result = check(&query, Some(&pack), false);
        let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
        assert!(
            message.contains(expected) && !message.contains("host.name"),
            "{query}: {message}"
        );
        assert!(
            one_warning(&result, "CQL_INCOMPLETE_MAP").contains("host.name"),
            "{query}"
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    }
}

#[test]
fn strict_mode_applies_in_selectors_through_the_filter_block() {
    for repo in ["alpha_repo", "beta_repo"] {
        let membership = format!(r##"in(field="#repo",values=["{repo}"])"##);
        for query in [
            format!("src.ip=* | {membership} | count()"),
            format!("{membership} | src.ip=* | count()"),
        ] {
            let result = check(&query, Some(&pack()), true);
            if repo == "alpha_repo" {
                assert_eq!(result.outcome, Outcome::Ready, "{query}");
                assert_eq!(
                    result.grounding.basis["*:*:src.ip"],
                    "observed in a bounded sample"
                );
            } else {
                assert_eq!(result.outcome, Outcome::NeedsContext, "{query}");
                assert_eq!(result.grounding.missing, ["*:*:src.ip"]);
            }
        }
    }
    let result = check(
        r##"in(field="#repo", values=["alpha_repo"]) | host.name=*"##,
        Some(&pack()),
        true,
    );
    assert_eq!(result.grounding.missing, ["*:*:host.name"]);
}

#[test]
fn a_literal_selector_is_checked_when_the_other_selector_is_not_literal() {
    for query in [
        "#repo=synthetic-view #type=/alpha/ | count()",
        "#repo=synthetic-view #type=alpha* | count()",
        "#repo=synthetic-view #type!=alpha-json | count()",
        r##"#repo=synthetic-view | in(field="#type", values=["alpha-json", "beta-syslog"]) | count()"##,
    ] {
        let message = one_warning(&check(query, Some(&pack()), false), "CQL_UNMAPPED_SOURCE");
        assert!(
            message.starts_with("#repo=synthetic-view matches no mapped source."),
            "{query}: {message}"
        );
        assert!(message.contains("target view"), "{query}: {message}");
    }
    let message = one_warning(
        &check(
            r##"#repo=gamma_repo | in(field="#type", values=["alpha-json", "beta-syslog"]) | count()"##,
            Some(&pack()),
            false,
        ),
        "CQL_UNMAPPED_SOURCE",
    );
    assert!(
        message.starts_with("#repo=gamma_repo matches no mapped source."),
        "{message}"
    );
    assert_no_warning(
        "#repo=alpha_repo #type=alpha* | src.ip=* | count()",
        &pack(),
    );
}

#[test]
fn tag_and_data_namespaces_and_member_paths_stay_distinct() {
    for (query, field, other_form) in [
        (
            "#repo=alpha_repo | Vendor=* | count()",
            "Vendor",
            Some("#Vendor"),
        ),
        (
            "#repo=alpha_repo | #src.ip=* | count()",
            "#src.ip",
            Some("src.ip"),
        ),
        (
            "#repo=alpha_repo | src.ip.octet=* | count()",
            "src.ip.octet",
            None,
        ),
        // The map lists event.category[0]; this reads element 0 of an `event` array.
        (
            "#repo=alpha_repo | event[0].category=* | count()",
            "event[0].category",
            None,
        ),
        // Only a documented object or array parent covers an unlisted member.
        (
            "#repo=alpha_repo | seen.inner=* | count()",
            "seen.inner",
            None,
        ),
    ] {
        let mut fields = fields();
        fields.push(json!({
            "id": "env:field:alpha:seen",
            "source_id": "env:repo:alpha",
            "path": "seen",
            "data_type": "object",
            "is_tag": false,
            "evidence_kind": "observed",
            "coverage": {"observed": true},
            "provenance_ids": ["prov:synthetic"]
        }));
        let pack = pack_from(sources(), fields, "synthetic-view");
        let message = one_warning(&check(query, Some(&pack), false), "CQL_UNMAPPED_FIELD");
        assert!(message.starts_with(&format!("{field} ")), "{message}");
        if let Some(other_form) = other_form {
            assert!(
                message.contains(&format!("form `{other_form}`")),
                "{message}"
            );
        }
    }
    let mut fields = fields();
    fields.push(json!({
        "id": "env:field:alpha:obj",
        "source_id": "env:repo:alpha",
        "path": "obj",
        "data_type": "object",
        "is_tag": false,
        "evidence_kind": "documented",
        "provenance_ids": ["prov:synthetic"]
    }));
    fields.push(field("env:repo:alpha", "items[0].name", true));
    let pack = pack_from(sources(), fields, "synthetic-view");
    // A read of a whole array is covered by the records of its elements.
    for query in [
        "#repo=alpha_repo | items[3].name=* | count()",
        r#"#repo=alpha_repo | objectArray:exists("items[]",var=x,condition={x.name=*}) | count()"#,
    ] {
        let result = check(query, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        no_warning(&result, "CQL_UNMAPPED_FIELD");
    }
    let unmeasured = "query-supplied; not measured in selected pack";
    // A member of a listed object, and an array position the sample did not show, stay quiet.
    assert_quiet(
        "#repo=alpha_repo | obj.inner=* | count()",
        &pack,
        "alpha_repo:*:obj.inner",
        &format!("{unmeasured}; CQL_UNMAPPED_FIELD skipped: covered by documented parent"),
    );
    assert_quiet(
        "#repo=alpha_repo | event.category[9]=* | count()",
        &pack,
        "alpha_repo:*:event.category[9]",
        &format!("{unmeasured}; CQL_UNMAPPED_FIELD skipped: covered by array element record"),
    );
}

#[test]
fn recorded_datasets_and_record_kind_fields_count_as_mapped() {
    let mut sources = sources();
    sources[0]["relationship"] = json!({
        "datasets": ["audit", "auth"],
        "record_kinds": [{"field": "#event.kind", "values": ["login", "logout"], "truncated": false}]
    });
    let mut fields = fields();
    fields.push(field("env:repo:alpha", "event.kind", true));
    let pack = pack_from(sources, fields, "synthetic-view");
    for query in [
        "#repo=alpha_repo | #event.dataset=auth | count()",
        "#repo=alpha_repo | #event.kind=login | count()",
    ] {
        let result = check(query, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        no_warning(&result, "CQL_UNMAPPED_FIELD");
    }
    assert_quiet(
        "#repo=alpha_repo | #event.dataset=auth | count()",
        &pack,
        "alpha_repo:*:#event.dataset",
        "query-supplied; not measured in selected pack; CQL_UNMAPPED_FIELD skipped: recorded kind field",
    );
    let result = check(
        "#repo=beta_repo | #event.dataset=auth | count()",
        Some(&pack),
        false,
    );
    no_warning(&result, "CQL_UNMAPPED_FIELD");
    let message = one_warning(&result, "CQL_INCOMPLETE_MAP");
    assert!(
        message.contains("cannot confirm #event.dataset"),
        "{message}"
    );
}

#[test]
fn arrays_the_query_creates_are_not_reported() {
    for query in [
        r#"#repo=alpha_repo | splitString(by="[.]", field=src.ip, as=picked) | concatArray(picked)"#,
        r#"#repo=alpha_repo | "picked[0]" := "network" | concatArray(picked)"#,
        r#"#repo=alpha_repo | eval("picked[0]"="network") | concatArray(picked)"#,
        r#"#repo=alpha_repo | "picked[0]" := "network" | array:contains(array="picked[]", value="network")"#,
        r#"#repo=alpha_repo | "picked[0].k" := "network" | array:contains(array="picked[]", value="network")"#,
    ] {
        let result = check(query, Some(&pack()), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        no_warning(&result, "CQL_UNMAPPED_FIELD");
        assert!(
            result.grounding.basis["alpha_repo:*:picked[]"].starts_with("query-produced"),
            "{query}: {:?}",
            result.grounding.basis
        );
    }
    let result = check(
        r#"#repo=alpha_repo | "picked[0]" := "network" | array:contains(array="picked[]", value="network")"#,
        Some(&pack()),
        true,
    );
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.grounding);
    let result = check(
        r#"#repo=alpha_repo | concatArray(picked)"#,
        Some(&pack()),
        false,
    );
    let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
    assert!(message.starts_with("\"picked[]\" "), "{message}");
}

#[test]
fn flat_bindings_use_direct_indexed_writes() {
    let pack = pack();
    for call in [
        r#"array:exists("picked[]", condition=test(x>1), var=x)"#,
        r#"array:filter("picked[]", function=test(x>1), var=x)"#,
        r#"array:reduceAll("picked[]", function=sum(x), var=x)"#,
    ] {
        let query = format!(r#"#repo=alpha_repo | "picked[0]" := "a" | {call}"#);
        for strict in [false, true] {
            let result = check(&query, Some(&pack), strict);
            assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
            no_warning(&result, "CQL_UNMAPPED_FIELD");
            assert_eq!(
                result.grounding.basis["alpha_repo:*:picked[]"],
                "query-produced"
            );
        }
    }
    for (setup, array) in [
        ("", "picked[]"),
        (r#""picked[0]" := src.ip | "#, "picked[]"),
        (r#""batch[0].picked[0]" := 1 | "#, "batch[1].picked[]"),
        (r#""picked[0].name" := "a" | "#, "picked[]"),
    ] {
        let query = format!(
            r#"#repo=alpha_repo | {setup}array:exists("{array}", condition=test(x>1), var=x)"#
        );
        let result = check(&query, Some(&pack), true);
        assert_eq!(result.outcome, Outcome::NeedsContext, "{query}: {result:?}");
        assert!(
            result
                .grounding
                .missing
                .contains(&format!("alpha_repo:*:{array}"))
        );
    }
}

#[test]
fn a_source_without_selectors_is_compared_when_the_query_selects_none() {
    let mut sources = sources();
    sources[1].as_object_mut().unwrap().remove("selectors");
    let pack = pack_from(sources, fields(), "synthetic-view");
    assert_no_warning("host.name=* | count()", &pack);
    let message = one_warning(
        &check("made.up=* | count()", Some(&pack), false),
        "CQL_UNMAPPED_FIELD",
    );
    assert!(
        message.contains(ALPHA) && message.contains("beta_repo"),
        "{message}"
    );
}

#[test]
fn the_view_name_as_a_repository_warns_where_a_source_records_no_repository() {
    let mut sources = sources();
    sources[1]["selectors"] = json!({"type": "beta-syslog"});
    let pack = pack_from(sources, fields(), "synthetic-view");
    let message = one_warning(
        &check("#repo=synthetic-view | count()", Some(&pack), false),
        "CQL_UNMAPPED_SOURCE",
    );
    assert!(message.contains("target view"), "{message}");
    // Beta records no repository, so another repository name is not compared.
    assert_no_warning("#repo=gamma_repo | count()", &pack);
}

#[test]
fn the_view_hint_appears_only_when_no_mapped_selector_has_the_value() {
    let view_is_repo = pack_from(sources(), fields(), "alpha_repo");
    let message = one_warning(
        &check(
            "#repo=alpha_repo #type=missing | count()",
            Some(&view_is_repo),
            false,
        ),
        "CQL_UNMAPPED_SOURCE",
    );
    assert!(
        message.starts_with("#type=missing matches no mapped source."),
        "{message}"
    );
    assert!(!message.contains("target view"), "{message}");
    let message = one_warning(
        &check("#type=synthetic-view | count()", Some(&pack()), false),
        "CQL_UNMAPPED_SOURCE",
    );
    assert!(message.contains("target view"), "{message}");
}

#[test]
fn a_field_measured_absent_warns_with_its_window_and_a_declared_field_is_quiet() {
    let mut fields = fields();
    fields.push(measured_absent("zero_only", false));
    fields.push(measured_absent("decl.absent", true));
    fields.push(json!({
        "id": "env:field:alpha:decl.field",
        "source_id": "env:repo:alpha",
        "path": "decl.field",
        "data_type": "unknown",
        "is_tag": false,
        "evidence_kind": "declared",
        "coverage": {"declared": true},
        "provenance_ids": ["prov:synthetic"]
    }));
    // The exact record wins over a documented parent object.
    fields.push(measured_absent("obj.zero_only", false));
    fields.push(json!({
        "id": "env:field:alpha:obj",
        "source_id": "env:repo:alpha",
        "path": "obj",
        "data_type": "object",
        "is_tag": false,
        "evidence_kind": "documented",
        "provenance_ids": ["prov:synthetic"]
    }));
    let pack = pack_from(sources(), fields, "synthetic-view");
    for field in ["zero_only", "obj.zero_only"] {
        let result = check(
            &format!("#repo=alpha_repo | {field}=* | count()"),
            Some(&pack),
            false,
        );
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{:?}",
            result.diagnostics
        );
        let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
        assert!(message.starts_with(&format!("{field} ")), "{message}");
        assert!(
            message.contains(ALPHA) && message.contains(WINDOW),
            "{message}"
        );
        assert_eq!(result.exit_code(true), 1);
    }
    for query in [
        "#repo=alpha_repo | decl.field=1 | count()",
        "#repo=alpha_repo | decl.absent=1 | count()",
    ] {
        let result = check(query, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        no_warning(&result, "CQL_UNMAPPED_FIELD");
    }
    let message = one_warning(
        &check(
            r#"#repo=alpha_repo | dest.made_up="x" | count()"#,
            Some(&pack),
            false,
        ),
        "CQL_UNMAPPED_FIELD",
    );
    assert!(
        message.contains("not observed, documented or declared"),
        "{message}"
    );
}

#[test]
fn each_selected_source_is_judged_by_its_own_records() {
    let documented_obj = |source: &str| {
        json!({
            "id": format!("env:field:{source}:obj"),
            "source_id": source,
            "path": "obj",
            "data_type": "object",
            "is_tag": false,
            "evidence_kind": "documented",
            "provenance_ids": ["prov:synthetic"]
        })
    };
    let mut fields = fields();
    fields.push(measured_absent("obj.zero_only", false));
    fields.push(documented_obj("env:repo:alpha"));
    fields.push(documented_obj("env:repo:beta"));
    fields.push(measured_absent("zero_only", false));
    let pack = pack_from(sources(), fields, "synthetic-view");
    // Beta documents the parent object, so alpha's measurement does not warn for both.
    let result = check("obj.zero_only=* | count()", Some(&pack), false);
    no_warning(&result, "CQL_UNMAPPED_FIELD");
    let result = check("zero_only=* | count()", Some(&pack), false);
    let found = warnings(&result, "CQL_UNMAPPED_FIELD");
    assert_eq!(found.len(), 2, "{:?}", result.diagnostics);
    let measured = found.iter().find(|m| m.contains(WINDOW)).unwrap();
    assert!(
        measured.contains(ALPHA) && !measured.contains(BETA),
        "{measured}"
    );
    let unlisted = found.iter().find(|m| !m.contains(WINDOW)).unwrap();
    assert!(
        unlisted.contains(BETA) && !unlisted.contains(ALPHA),
        "{unlisted}"
    );
}

#[test]
fn strict_check_retains_the_literal_source_warning() {
    let pack = pack();
    let typo = "#repo=alpah_repo | count()";
    let lenient = check(typo, Some(&pack), false);
    let strict = check(typo, Some(&pack), true);
    assert_eq!(strict.outcome, Outcome::NeedsFix);
    assert_eq!(
        one_warning(&strict, "CQL_UNMAPPED_SOURCE"),
        one_warning(&lenient, "CQL_UNMAPPED_SOURCE")
    );
    assert_eq!(strict.exit_code(false), lenient.exit_code(false));
    assert_eq!(strict.exit_code(true), lenient.exit_code(true));
    for require_observed in [false, true] {
        let correct = check("#repo=alpha_repo | count()", Some(&pack), require_observed);
        assert!(correct.diagnostics.is_empty(), "{correct:?}");
    }
}

#[test]
fn a_bare_comparison_with_a_mapped_field_name_needs_a_fix() {
    let mut sources = sources();
    sources.push(json!({
        "id": "env:source:gamma",
        "kind": "source",
        "name": "gamma-json",
        "inventory_status": "observed-only",
        "selectors": {"type": "gamma-json"},
        "evidence": {"observed": true},
        "provenance_ids": ["prov:synthetic"]
    }));
    let mut fields = fields();
    fields.extend(
        [
            "dest.ip",
            "UserName",
            "TargetUserName",
            "status",
            "error",
            "FileName",
            "domain",
        ]
        .map(|path| field("env:repo:alpha", path, true)),
    );
    fields.push(field("env:source:gamma", "OtherUserName", true));
    fields.push(field("env:repo:beta", "src.ip", true));
    fields.push(json!({
        "id": "env:field:env:repo:alpha:example",
        "source_id": "env:repo:alpha",
        "path": "example",
        "data_type": "object",
        "is_tag": false,
        "evidence_kind": "documented",
        "provenance_ids": ["prov:synthetic"]
    }));
    let pack = pack_from(sources, fields, "synthetic-view");
    for query in [
        "#repo=alpha_repo | src.ip = dest.ip",
        "#repo=alpha_repo | UserName = TargetUserName",
        "#repo=alpha_repo | UserName = TargetUserName | table([TargetUserName])",
        "#repo=alpha_repo | a := 1 | a = dest.ip",
        "#repo=beta_repo src.ip=* | join({#repo=alpha_repo src.ip=dest.ip}, field=src.ip, max=10)",
        "#repo=alpha_repo | select([src.ip, dest.ip]) | src.ip=dest.ip",
        r##"#repo=alpha_repo | src.ip=dest.ip | join({in(field="#repo", values=["beta_repo"])}, field=src.ip, max=10)"##,
        r##"in(field="#repo", values=["alpha_repo"]) | src.ip=dest.ip"##,
        r#"in(#type, values=["alpha-json", "beta-syslog"]) | src.ip=dest.ip"#,
        r#"!in(#repo, values=["beta_repo"]) | src.ip=dest.ip"#,
    ] {
        let result = check(query, Some(&pack), false);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            warnings(&result, "CQL_FIELD_COMPARE_LITERAL").len(),
            1,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let strict = check("#repo=alpha_repo | src.ip = dest.ip", Some(&pack), true);
    assert!(
        warnings(&strict, "CQL_FIELD_COMPARE_LITERAL").is_empty(),
        "{:?}",
        strict.diagnostics
    );
    for query in [
        "#repo=alpha_repo | status=error",
        "#repo=alpha_repo | FileName=cmd.exe",
        "#repo=alpha_repo | UserName = OtherUserName",
        r#"#repo=alpha_repo | UserName = "TargetUserName""#,
        "#repo=alpha_repo | test(UserName == TargetUserName)",
        "#repo=alpha_repo | domain=example.com",
        "#repo!=alpha_repo | src.ip=dest.ip",
        "#repo=alpha_repo src.ip=* | join({#repo=beta_repo src.ip=dest.ip}, field=src.ip, max=10)",
        "#repo=alpha_repo | drop([dest.ip]) | src.ip=dest.ip",
        "#repo=alpha_repo | rename(dest.ip, as=old.ip) | src.ip=dest.ip",
        "#repo=alpha_repo | select([src.ip]) | src.ip=dest.ip",
        "#repo=alpha_repo | groupBy([src.ip], function=count()) | src.ip=dest.ip",
        r##"in(field="#repo", values=["beta_repo"]) | src.ip=dest.ip"##,
        r#"!in(#repo, values=["alpha_repo"]) | src.ip=dest.ip"#,
    ] {
        assert_no_warning(query, &pack);
    }
}

#[test]
fn field_comparison_matches_named_selectors_and_prefers_fielded_exact_pairs() {
    let mut sources = sources();
    sources[0]["selectors"] = json!({"repo":"alpha_repo"});
    sources[1]["selectors"] = json!({"type":"beta-syslog"});
    let mut legacy = source("env:source:legacy", "legacy", "legacy-json");
    legacy.as_object_mut().unwrap().remove("selectors");
    sources.push(legacy);
    let mut fields = vec![field("env:repo:alpha", "user", true)];
    let pack = pack_from(sources.clone(), fields.clone(), "synthetic-view");
    let result = check("#repo=alpha_repo | missing=*", Some(&pack), false);
    let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
    assert!(
        message.contains("#repo=alpha_repo") && !message.contains("beta-syslog"),
        "{message}"
    );
    let unknown = check("#repo=unknown | missing=*", Some(&pack), false);
    assert!(one_warning(&unknown, "CQL_UNMAPPED_FIELD").contains("missing"));

    let type_pack = pack_from(
        sources.clone(),
        vec![field("env:repo:beta", "host", true)],
        "synthetic-view",
    );
    one_warning(
        &check("#type=beta-syslog | missing=*", Some(&type_pack), false),
        "CQL_UNMAPPED_FIELD",
    );

    fields.push(field("env:repo:beta", "host", true));
    let mut child = source("env:source:child", "alpha_repo", "beta-syslog");
    child["kind"] = json!("source");
    sources.push(child);
    fields.push(field("env:source:child", "device", true));
    let pack = pack_from(sources, fields, "synthetic-view");
    one_warning(
        &check(
            "#repo=alpha_repo #type=beta-syslog | user=*",
            Some(&pack),
            false,
        ),
        "CQL_UNMAPPED_FIELD",
    );
}

#[test]
fn fieldless_sources_only_veto_comparison_when_their_scope_lacks_field_evidence() {
    let mut sources = sources();
    sources[0]["selectors"] = json!({"repo":"alpha_repo"});
    let mut child = source("env:source:child", "alpha_repo", "alpha-json");
    child["kind"] = json!("source");
    sources.push(child);
    let fields = vec![field("env:repo:alpha", "user", true)];
    let pack = pack_from(sources.clone(), fields.clone(), "synthetic-view");
    one_warning(
        &check(&format!("{ALPHA} | missing=*"), Some(&pack), false),
        "CQL_UNMAPPED_FIELD",
    );
    assert_quiet(
        "missing=*",
        &pack,
        "*:*:missing",
        "query-supplied; not measured in selected pack; CQL_UNMAPPED_FIELD skipped: selected source has no field records (#repo=beta_repo #type=beta-syslog)",
    );
    sources[1]["evidence"]["observed"] = json!(false);
    let pack = pack_from(sources.clone(), fields, "synthetic-view");
    one_warning(
        &check("missing=*", Some(&pack), false),
        "CQL_UNMAPPED_FIELD",
    );

    let pack = pack_from(sources, vec![], "synthetic-view");
    assert_quiet(
        "#repo=beta_repo | missing=*",
        &pack,
        "beta_repo:*:missing",
        "query-supplied; not measured in selected pack; CQL_UNMAPPED_FIELD skipped: selected source has no field records (#repo=beta_repo #type=beta-syslog)",
    );
}

#[test]
fn source_membership_names_the_source_that_lacks_the_field() {
    let result = check(
        r##"in(field="#repo", values=["alpha_repo"]) | missing=*"##,
        Some(&pack()),
        false,
    );
    let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
    assert!(
        message.contains("missing")
            && message.contains("alpha_repo")
            && !message.contains("beta_repo")
    );
}

#[test]
fn case_advisory_checks_literal_filters_against_scoped_samples() {
    let mut data = pack().data;
    for (source, value) in [("alpha", "Sample.exe"), ("beta", "sample.exe")] {
        data.fields
            .push(field(&format!("env:repo:{source}"), "FileName", true));
        data.values.push(json!({
            "id": format!("env:value:{source}:filename"),
            "field_id": format!("env:field:env:repo:{source}:FileName"),
            "value_kind": "sample", "vocabulary": "sampled", "evidence_kind": "observed",
            "value": value, "provenance_ids": ["prov:synthetic"]
        }));
    }
    let pack = Pack::new(pack().environment, "2026-01-02T00:00:00Z".into(), data).unwrap();
    for filter in [
        r#"FileName="sample.exe""#,
        "FileName=sample.exe",
        "FileName!=sample.exe",
        r#"in(field=FileName, values=["sample.exe", "SAMPLE.EXE"])"#,
        r#"FileName=sample.exe | FileName!=SAMPLE.EXE"#,
    ] {
        let result = check(&format!("{ALPHA} | {filter}"), Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{filter}: {result:?}");
        let message = one_warning(&result, "CQL_VALUE_CASE");
        assert!(message.contains("FileName"), "{message}");
        for value in ["Sample.exe", "sample.exe", "SAMPLE.EXE"] {
            assert!(!message.contains(value), "{message}");
        }
    }
    for query in [
        "FileName=sample.exe",
        "#repo=alpha_repo | FileName=Sample.exe",
        "#repo=alpha_repo | FileName=sample.*",
        "#repo=alpha_repo | FileName=/sample.exe/i",
        r#"#repo=alpha_repo | in(field=FileName, values=["sample.exe"], ignoreCase=true)"#,
        r#"#repo=alpha_repo | in(field=FileName, values=["Sample.exe"])"#,
        r#"#repo=alpha_repo | FileName := "sample.exe" | FileName=sample.exe"#,
        r#"#repo=alpha_repo | case { FileName=* | FileName := "sample.exe"; * } | FileName=sample.exe"#,
        "(#repo=alpha_repo OR #repo=beta_repo) | FileName=sample.exe",
    ] {
        let result = check(query, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        no_warning(&result, "CQL_VALUE_CASE");
    }
    no_warning(
        &check("#repo=alpha_repo | FileName=sample.exe", Some(&pack), true),
        "CQL_VALUE_CASE",
    );
}

#[test]
fn the_second_comparison_on_the_same_field_can_trigger_a_case_warning() {
    let mut data = pack().data;
    let field_id = "env:field:env:repo:alpha:user.name";
    for value in ["ok", "failure"] {
        data.values.push(json!({
            "id": format!("env:value:alpha:{value}"), "field_id": field_id,
            "value_kind": "sample", "vocabulary": "sampled", "evidence_kind": "observed",
            "value": value, "provenance_ids": ["prov:synthetic"]
        }));
    }
    let pack = Pack::new(pack().environment, "2026-01-02T00:00:00Z".into(), data).unwrap();
    let result = check(
        &format!("{ALPHA} | user.name=ok or user.name=Failure"),
        Some(&pack),
        false,
    );
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert!(one_warning(&result, "CQL_VALUE_CASE").contains("user.name"));
    let result = check(
        &format!("{ALPHA} | user.name=ok or user.name=failure"),
        Some(&pack),
        false,
    );
    no_warning(&result, "CQL_VALUE_CASE");
}

#[test]
fn a_value_that_the_map_cannot_check_is_named_in_the_grounding() {
    let mut data = pack().data;
    for name in ["event.action", "event.outcome", "source.address"] {
        data.fields.push(field("env:repo:alpha", name, true));
    }
    data.values.push(json!({
        "id": "env:value:alpha:outcome", "field_id": "env:field:env:repo:alpha:event.outcome",
        "value_kind": "sample", "vocabulary": "sampled", "evidence_kind": "observed",
        "value": "failure", "provenance_ids": ["prov:synthetic"]
    }));
    let pack = Pack::new(pack().environment, "2026-01-02T00:00:00Z".into(), data).unwrap();
    for (filter, expected) in [
        ("event.action=Deny", vec!["event.action"]),
        (
            "event.action!=Deny event.outcome=failure",
            vec!["event.action"],
        ),
        (
            "in(event.action, values=[Deny, Allow])",
            vec!["event.action"],
        ),
        // The map has values of this one, whether they match or not.
        ("event.outcome=other", vec![]),
        // Letter case makes no difference to these.
        ("source.address=192.0.2.1", vec![]),
        ("event.action=*", vec![]),
        ("event.action=/deny/i", vec![]),
        // The warning about the field says more.
        ("event.actoin=Deny", vec![]),
        ("event.action := \"Deny\" | event.action=Deny", vec![]),
    ] {
        for strict in [false, true] {
            let result = check(&format!("{ALPHA} | {filter}"), Some(&pack), strict);
            let grounding = serde_json::to_value(&result.grounding).unwrap();
            let fields = grounding["values_not_compared"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            assert_eq!(fields, expected, "{filter}, {strict}");
            no_warning(&result, "CQL_VALUE_CASE");
        }
    }
}

#[test]
fn a_text_that_is_not_among_the_listed_kinds_needs_an_answer() {
    let mut sources = sources();
    let kinds = |values: &[&str], truncated: bool| json!({"record_kinds": [{"field": "event.action", "values": values, "truncated": truncated}]});
    let listed = [
        "FLOW/CONNECT",
        "PROCESS/CREATE",
        "FILE/CREATE",
        "USER_SESSION/LOGIN",
    ];
    sources[0]["relationship"] = kinds(&listed, false);
    let mut fields = fields();
    fields.push(field("env:repo:alpha", "event.action", true));
    let pack = pack_from(sources.clone(), fields.clone(), "synthetic-view");
    let mut data = pack.data.clone();
    let mut listing = data.provenance[0].clone();
    listing["id"] = json!("prov:mcp:20260101T000100Z:beta:fieldset:1");
    data.provenance.push(listing);
    let pack = Pack::new(pack.environment, pack.created_at, data).unwrap();
    for (filter, first) in [
        (
            "event.action=LOGIN",
            "event.action=LOGIN. It lists \"USER_SESSION/LOGIN\"; \"FLOW/CONNECT\"; \"PROCESS/CREATE\"; \"FILE/CREATE\" for event.action.",
        ),
        (
            "event.action=logon",
            "event.action=logon. It lists \"USER_SESSION/LOGIN\"; ",
        ),
        (
            "event.action=file_create",
            "event.action=file_create. It lists ",
        ),
        (
            "event.action=CREATE | groupBy(event.action, limit=max)",
            "It lists \"PROCESS/CREATE\"; \"FILE/CREATE\"; \"FLOW/CONNECT\"; ",
        ),
        (
            "event.action=\"flow/connect\"",
            "It lists \"FLOW/CONNECT\"; ",
        ),
        (
            "event.action=\"*logon*\"",
            "It lists \"USER_SESSION/LOGIN\"; ",
        ),
        (
            "event.action=start or event.action=stop",
            "event.action=start; stop.",
        ),
        (
            "in(event.action, values=[start, stop])",
            "event.action=start; stop.",
        ),
        ("not event.action!=start", "event.action=start."),
    ] {
        for strict in [false, true] {
            let result = check(&format!("{ALPHA} | {filter}"), Some(&pack), strict);
            let message = one_warning(&result, "CQL_UNLISTED_VALUE");
            assert!(message.contains(first), "{filter}: {message}");
            no_warning(&result, "CQL_VALUE_CASE");
            assert!(strict || result.outcome == Outcome::Ready, "{filter}");
        }
    }
    let quiet = |query: &str, pack: &Pack| {
        no_warning(&check(query, Some(pack), false), "CQL_UNLISTED_VALUE");
    };
    for filter in [
        "event.action=\"USER_SESSION/LOGIN\"",
        "event.action=\"*/LOGIN\"",
        "event.action=*",
        "event.action!=LOGIN",
        "not event.action=LOGIN",
        "not in(event.action, values=[start, stop])",
        // One of the alternatives is listed.
        "event.action=LOGIN or event.action=\"PROCESS/CREATE\"",
        "in(event.action, values=[LOGIN, \"PROCESS/CREATE\"])",
        // A number is a known code more often than a guess. No other source lists it either.
        "event.action=4624",
        "event.action := \"LOGIN\" | event.action=LOGIN",
        "event.action=/login/i",
    ] {
        quiet(&format!("{ALPHA} | {filter}"), &pack);
    }
    // The listed values also show another letter case, and no sample is missing.
    let mixed = check(
        &format!("{ALPHA} | in(event.action, values=[\"process/create\", \"FILE/CREATE\"])"),
        Some(&pack),
        false,
    );
    no_warning(&mixed, "CQL_UNLISTED_VALUE");
    one_warning(&mixed, "CQL_VALUE_CASE");
    assert!(mixed.grounding.values_not_compared.is_empty());
    // The list of a source that also has the field is needed. One without the field does not count.
    let mut more = fields.clone();
    more.push(field("env:repo:beta", "event.action", true));
    let open = pack_from(sources.clone(), more, "synthetic-view");
    for both in [
        "(#repo=alpha_repo or #repo=beta_repo) | event.action=LOGIN",
        "in(#repo, values=[alpha_repo, beta_repo]) | event.action=LOGIN",
        "event.action=LOGIN | in(#type, values=[\"alpha-json\", \"beta-syslog\"])",
    ] {
        one_warning(&check(both, Some(&pack), false), "CQL_UNLISTED_VALUE");
        quiet(both, &open);
    }
    one_warning(
        &check(
            "in(#repo, values=[alpha_repo]) | event.action=LOGIN",
            Some(&open),
            false,
        ),
        "CQL_UNLISTED_VALUE",
    );
    // The source that lists the value is named, also for a number.
    sources[1]["relationship"] = kinds(&["4624", "LOGIN"], false);
    let mut more = fields.clone();
    more.push(field("env:repo:beta", "event.action", true));
    let elsewhere = pack_from(sources.clone(), more, "synthetic-view");
    for value in ["4624", "LOGIN"] {
        let result = check(
            &format!("{ALPHA} | event.action={value}"),
            Some(&elsewhere),
            false,
        );
        let message = one_warning(&result, "CQL_UNLISTED_VALUE");
        assert!(
            message.ends_with("Another source lists it: #repo=beta_repo #type=beta-syslog. Select the source that you mean, use a listed value, or keep yours if it is rare or new."),
            "{message}"
        );
        quiet(
            &format!("#repo=beta_repo | event.action={value}"),
            &elsewhere,
        );
    }
    quiet(&format!("{ALPHA} | event.action=4625"), &elsewhere);
    sources[0]["relationship"] = kinds(&listed, true);
    quiet(
        &format!("{ALPHA} | event.action=LOGIN"),
        &pack_from(sources, fields, "synthetic-view"),
    );
}

#[test]
fn membership_selectors_preserve_case_and_unmapped_warnings_in_the_parent_query() {
    let mut data = pack().data;
    for (name, value) in [("FileName", "Sample.exe"), ("OtherName", "Another.exe")] {
        data.fields.push(field("env:repo:alpha", name, true));
        data.values.push(json!({
            "id": format!("env:value:alpha:{name}"),
            "field_id": format!("env:field:env:repo:alpha:{name}"),
            "value_kind": "sample", "vocabulary": "sampled", "evidence_kind": "observed",
            "value": value, "provenance_ids": ["prov:synthetic"]
        }));
    }
    let pack = Pack::new(pack().environment, "2026-01-02T00:00:00Z".into(), data).unwrap();
    for selector in [
        r#"in(#repo, values=["alpha_repo"])"#,
        r##"in(field="#repo", values=["alpha_repo"])"##,
    ] {
        let query = format!(
            "#repo=alpha_repo FileName=sample.exe outer.missing=* | join({{#repo=alpha_repo OtherName=another.exe inner.missing=* | {selector}}}, field=src.ip, max=10)"
        );
        let result = check(&query, Some(&pack), false);
        let case = warnings(&result, "CQL_VALUE_CASE");
        assert!(
            matches!(case.as_slice(), [outer, inner]
                if outer.contains("FileName") && inner.contains("OtherName")),
            "{query}: {case:?}"
        );
        let unmapped = one_warning(&result, "CQL_UNMAPPED_FIELD");
        assert!(
            unmapped.contains("outer.missing") && unmapped.contains("inner.missing"),
            "{query}: {unmapped}"
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    }
}

#[test]
fn short_deployment_provenance_ids_do_not_panic_and_keep_six_part_fieldset_rules() {
    let make_prov = |id: &str, source_type: &str, coverage: &str, retrieved_at: &str| {
        json!({
            "id": id,
            "source_type": source_type,
            "canonical_source": "synthetic provenance regression",
            "retrieved_at": retrieved_at,
            "redaction_status": "none",
            "coverage_status": coverage
        })
    };

    // Admissible short IDs from 2 through 5 parts, including a 4-part ID linked only to beta.
    let short_cases = [
        (
            "two-part",
            "prov:other",
            "console-export",
            "observed-only",
            false,
        ),
        (
            "three-part",
            "prov:mcp:extra",
            "mcp-observation",
            "observed-only",
            false,
        ),
        (
            "four-part-unlinked",
            "prov:mcp:import:0123456789abcdef",
            "mcp-observation",
            "observed-only",
            false,
        ),
        (
            "four-part-linked-to-other-source",
            "prov:mcp:import:fedcba9876543210",
            "mcp-observation",
            "observed-only",
            true,
        ),
        (
            "five-part-fieldset-short",
            "prov:mcp:20260101T000000Z:alpha:fieldset",
            "mcp-observation",
            "partial",
            false,
        ),
        (
            "manual-short",
            "prov:manual:short",
            "manual-curation",
            "observed-only",
            false,
        ),
    ];

    for (label, pid, source_type, coverage, link_beta) in short_cases {
        let mut src = sources();
        if link_beta {
            src[1]["provenance_ids"] = json!(["prov:synthetic", pid]);
        }
        let mut data = PackData {
            sources: src,
            fields: fields(),
            provenance: vec![
                make_prov(
                    "prov:synthetic",
                    "mcp-observation",
                    "complete",
                    "2026-01-01T00:00:00Z",
                ),
                make_prov(pid, source_type, coverage, "2026-01-01T00:05:00Z"),
            ],
            ..PackData::default()
        };
        if link_beta {
            data.fields.push(json!({
                "id": "env:field:beta:extra_linked",
                "source_id": "env:repo:beta",
                "path": "extra_linked",
                "data_type": "string",
                "is_tag": false,
                "evidence_kind": "observed",
                "coverage": {"observed": true},
                "provenance_ids": [pid]
            }));
        }
        let pack = Pack::new(
            EnvironmentId {
                cloud: Cloud::Us1,
                tenant: "0".repeat(32),
                view: "synthetic-view".into(),
            },
            "2026-01-02T00:00:00Z".into(),
            data,
        )
        .unwrap();

        // Unknown field returns NeedsFix + CQL_UNMAPPED_FIELD (exit 1), never panics.
        let unknown = check(
            "#repo=alpha_repo | missing.field=* | count()",
            Some(&pack),
            false,
        );
        assert_eq!(unknown.outcome, Outcome::NeedsFix, "{label}: {unknown:?}");
        assert_eq!(unknown.exit_code(false), 1, "{label}");
        let msg = one_warning(&unknown, "CQL_UNMAPPED_FIELD");
        assert!(msg.contains("missing.field"), "{label}: {msg}");

        // Known field stays ready.
        assert_no_warning("#repo=alpha_repo | src.ip=* | count()", &pack);

        // Accepted warning stays ready with info diagnostic.
        let accepted = check(
            "// cqlmatic accept CQL_UNMAPPED_FIELD: intentional unmapped probe\n#repo=alpha_repo | missing.field=* | count()",
            Some(&pack),
            false,
        );
        assert_eq!(accepted.outcome, Outcome::Ready, "{label}: {accepted:?}");
        assert!(
            accepted
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNMAPPED_FIELD" && d.severity == Severity::Info),
            "{label}: {:?}",
            accepted.diagnostics
        );

        // Strict mode stays NeedsContext.
        let strict = check(
            "#repo=alpha_repo | missing.field=* | count()",
            Some(&pack),
            true,
        );
        assert_eq!(strict.outcome, Outcome::NeedsContext, "{label}: {strict:?}");
        assert_eq!(strict.grounding.missing, ["alpha_repo:*:missing.field"]);

        // Generation withholds query on unknown field and succeeds on known field.
        let gen_missing = app::generate(
            GenerateRequest {
                schema_version: 1,
                id: None,
                input: GenerateInput::Plan {
                    plan: Plan {
                        source: Scope {
                            repo: Some("alpha_repo".into()),
                            ..Scope::default()
                        },
                        filters: vec![Predicate::Exists {
                            field: "missing.field".into(),
                            present: true,
                        }],
                        steps: vec![],
                    },
                },
                context: Context::default(),
            },
            Some(&pack),
        );
        assert_eq!(
            gen_missing.outcome,
            Outcome::NeedsFix,
            "{label}: {gen_missing:?}"
        );
        assert!(gen_missing.query.is_none(), "{label}");
        one_warning(&gen_missing, "CQL_UNMAPPED_FIELD");
    }

    // Valid 6-part unlinked main and kind fieldset proofs still govern partial vs complete coverage.
    let partial_main = "prov:mcp:20260101T000100Z:alpha:fieldset:1";
    let complete_kind = "prov:mcp:20260101T000200Z:alpha:kind-fieldset:2";
    let complete_main = "prov:mcp:20260101T000300Z:alpha:fieldset:3";

    let partial_pack = Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic-view".into(),
        },
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources: sources(),
            fields: fields(),
            provenance: vec![
                make_prov(
                    "prov:synthetic",
                    "mcp-observation",
                    "complete",
                    "2026-01-01T00:00:00Z",
                ),
                make_prov(
                    partial_main,
                    "mcp-observation",
                    "partial",
                    "2026-01-01T00:01:00Z",
                ),
                make_prov(
                    complete_kind,
                    "mcp-observation",
                    "complete",
                    "2026-01-01T00:02:00Z",
                ),
                make_prov(
                    "prov:mcp:extra",
                    "mcp-observation",
                    "observed-only",
                    "2026-01-01T00:02:30Z",
                ),
            ],
            ..PackData::default()
        },
    )
    .unwrap();
    // A newer complete kind-fieldset does NOT clear an earlier partial main fieldset.
    let advised = check(
        "#repo=alpha_repo | missing.field=* | count()",
        Some(&partial_pack),
        false,
    );
    assert_eq!(advised.outcome, Outcome::Ready, "{:?}", advised.diagnostics);
    one_warning(&advised, "CQL_INCOMPLETE_MAP");
    no_warning(&advised, "CQL_UNMAPPED_FIELD");

    // A strictly newer complete main 6-part fieldset DOES supersede the earlier partial main fieldset.
    let mut completed_data = partial_pack.data.clone();
    completed_data.provenance.push(make_prov(
        complete_main,
        "mcp-observation",
        "complete",
        "2026-01-01T00:03:00Z",
    ));
    let completed_pack = Pack::new(
        partial_pack.environment.clone(),
        "2026-01-02T00:00:00Z".into(),
        completed_data,
    )
    .unwrap();
    let blocked = check(
        "#repo=alpha_repo | missing.field=* | count()",
        Some(&completed_pack),
        false,
    );
    assert_eq!(
        blocked.outcome,
        Outcome::NeedsFix,
        "{:?}",
        blocked.diagnostics
    );
    one_warning(&blocked, "CQL_UNMAPPED_FIELD");
    no_warning(&blocked, "CQL_INCOMPLETE_MAP");
}

#[test]
fn empty_and_unscoped_selectors_cannot_validate_constrained_sources_or_leak_view_names() {
    let base_pack = pack();

    // Every selectorless / empty / restriction-only shape added alongside real mapped sources
    // must behave identically to the base pack stripped of unscoped rows.
    let unscoped_variants: Vec<(&str, Value)> = vec![
        (
            "view-null-repo",
            json!({
                "id": "env:view:synthetic-view",
                "kind": "view",
                "name": "synthetic-view",
                "inventory_status": "observed-only",
                "selectors": {"repo": Value::Null},
                "evidence": {"observed": true},
                "relationship": {"datasets": ["view_ds_a", "view_ds_b"]},
                "provenance_ids": ["prov:synthetic"]
            }),
        ),
        (
            "view-empty-object",
            json!({
                "id": "env:view:synthetic-view",
                "kind": "view",
                "name": "synthetic-view",
                "inventory_status": "observed-only",
                "selectors": {},
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            }),
        ),
        (
            "view-null-selectors",
            json!({
                "id": "env:view:synthetic-view",
                "kind": "view",
                "name": "synthetic-view",
                "inventory_status": "observed-only",
                "selectors": Value::Null,
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            }),
        ),
        (
            "view-absent-selectors",
            json!({
                "id": "env:view:synthetic-view",
                "kind": "view",
                "name": "synthetic-view",
                "inventory_status": "observed-only",
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            }),
        ),
        (
            "source-empty-object",
            json!({
                "id": "env:source:empty",
                "kind": "source",
                "name": "empty-source",
                "inventory_status": "observed-only",
                "selectors": {},
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            }),
        ),
        (
            "source-restriction-only-sourcetype",
            json!({
                "id": "env:source:restricted-st",
                "kind": "source",
                "name": "restricted-st",
                "inventory_status": "observed-only",
                "selectors": {"sourcetype": "raw:syslog"},
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            }),
        ),
        (
            "source-restriction-only-event-family",
            json!({
                "id": "env:source:restricted-ev",
                "kind": "source",
                "name": "restricted-ev",
                "inventory_status": "observed-only",
                "selectors": {"event_family": "ProcessEvent"},
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            }),
        ),
    ];

    let constrained_queries = [
        // Built-in @timestamp and ordinary field tested independently on unknown repo.
        ("#repo=missing_repo | select([@timestamp])", true, false),
        ("#repo=missing_repo | src.ip=* | count()", true, false),
        ("#repo=missing_repo | select([@timestamp])", true, true),
        ("#type=missing_type | select([@timestamp])", true, false),
        ("#type=synthetic-view | count()", true, false),
        ("#repo=synthetic-view | count()", true, false),
        (
            "#repo=alpha_repo #type=beta-syslog | src.ip=* | count()",
            true,
            false,
        ),
        ("#repo=alpha_repo | src.ip=* | count()", false, false),
        ("#repo=alpha_repo | src.ip=* | count()", false, true),
        (
            "#repo=alpha_repo | src.ip=* | join({#repo=missing_repo | select([@timestamp])}, field=src.ip, max=10)",
            true,
            false,
        ),
    ];

    for (label, extra_source) in &unscoped_variants {
        let mut src = sources();
        src.push(extra_source.clone());
        let with_extra = pack_from(src, fields(), "synthetic-view");

        for (query, expect_unmapped_source, strict) in constrained_queries {
            let baseline = check(query, Some(&base_pack), strict);
            let actual = check(query, Some(&with_extra), strict);
            assert_eq!(
                actual.outcome, baseline.outcome,
                "{label} | {query} (strict={strict}): actual={actual:?} baseline={baseline:?}"
            );
            assert_eq!(
                actual.exit_code(false),
                baseline.exit_code(false),
                "{label} | {query}"
            );
            assert_eq!(
                warnings(&actual, "CQL_UNMAPPED_SOURCE"),
                warnings(&baseline, "CQL_UNMAPPED_SOURCE"),
                "{label} | {query}"
            );
            assert_eq!(
                !warnings(&actual, "CQL_UNMAPPED_SOURCE").is_empty(),
                expect_unmapped_source,
                "{label} | {query}: {:?}",
                actual.diagnostics
            );
            // Unscoped view datasets must never leak record-kind notices into constrained repos.
            assert!(
                actual
                    .diagnostics
                    .iter()
                    .all(|d| d.code != "CQL_RECORD_KIND_NOTICE"
                        && d.code != "CQL_RECORD_KIND_AMBIGUOUS"),
                "{label} | {query}: {:?}",
                actual.diagnostics
            );
            // Target view name must never be listed as a mapped selector.
            for msg in warnings(&actual, "CQL_UNMAPPED_SOURCE") {
                assert!(
                    !msg.contains("Mapped selectors: #repo=alpha_repo #type=alpha-json; #repo=beta_repo #type=beta-syslog; synthetic-view"),
                    "{label} | {query}: {msg}"
                );
                assert!(
                    !msg.contains("empty-source")
                        && !msg.contains("restricted-st")
                        && !msg.contains("restricted-ev"),
                    "{label} | {query}: {msg}"
                );
            }
        }

        // Generation must withhold queries for unknown repo identically to baseline.
        let generated = app::generate(
            GenerateRequest {
                schema_version: 1,
                id: None,
                input: GenerateInput::Plan {
                    plan: Plan {
                        source: Scope {
                            repo: Some("missing_repo".into()),
                            ..Scope::default()
                        },
                        filters: vec![Predicate::Exists {
                            field: "src.ip".into(),
                            present: true,
                        }],
                        steps: vec![],
                    },
                },
                context: Context::default(),
            },
            Some(&with_extra),
        );
        assert_eq!(
            generated.outcome,
            Outcome::NeedsFix,
            "{label}: {generated:?}"
        );
        assert!(generated.query.is_none(), "{label}");
        one_warning(&generated, "CQL_UNMAPPED_SOURCE");
    }

    // View-only pack has no basis to reject an arbitrary repo (whether selectors is null, {}, or {repo:null}),
    // while #repo=<target-view> still emits the target-view warning without inventing a mapped selector.
    for selectors in [Value::Null, json!({}), json!({"repo": Value::Null})] {
        let view_only = pack_from(
            vec![json!({
                "id": "env:view:synthetic-view",
                "kind": "view",
                "name": "synthetic-view",
                "inventory_status": "observed-only",
                "selectors": selectors,
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            })],
            vec![field("env:view:synthetic-view", "view_field", true)],
            "synthetic-view",
        );
        let arbitrary = check(
            "#repo=any_repo | select([@timestamp])",
            Some(&view_only),
            false,
        );
        assert_eq!(
            arbitrary.outcome,
            Outcome::Ready,
            "{selectors}: {arbitrary:?}"
        );
        no_warning(&arbitrary, "CQL_UNMAPPED_SOURCE");

        let view_as_repo = check("#repo=synthetic-view | count()", Some(&view_only), false);
        assert_eq!(
            view_as_repo.outcome,
            Outcome::NeedsFix,
            "{selectors}: {view_as_repo:?}"
        );
        let msg = one_warning(&view_as_repo, "CQL_UNMAPPED_SOURCE");
        assert!(msg.contains("target view"), "{selectors}: {msg}");
        assert!(!msg.contains("Mapped selectors:"), "{selectors}: {msg}");

        // Valid view-wide evidence applies to unscoped queries only, never to constrained ones.
        let strict_unscoped = check("view_field=* | count()", Some(&view_only), true);
        if selectors.is_object() {
            assert_eq!(
                strict_unscoped.outcome,
                Outcome::Ready,
                "{selectors}: {strict_unscoped:?}"
            );
        }
        let strict_constrained = check(
            "#repo=any_repo | view_field=* | count()",
            Some(&view_only),
            true,
        );
        assert_eq!(
            strict_constrained.outcome,
            Outcome::NeedsContext,
            "{selectors}: {strict_constrained:?}"
        );
    }

    // Empty object {} on a non-view source CANNOT establish strict coverage even for unscoped queries,
    // and CANNOT silence fieldless-source veto for scoped children.
    let empty_non_view = pack_from(
        vec![json!({
            "id": "env:source:empty",
            "kind": "source",
            "name": "empty-source",
            "inventory_status": "observed-only",
            "selectors": {},
            "evidence": {"observed": true},
            "provenance_ids": ["prov:synthetic"]
        })],
        vec![field("env:source:empty", "shared_field", true)],
        "synthetic-view",
    );
    let strict_empty = check("shared_field=* | count()", Some(&empty_non_view), true);
    assert_eq!(
        strict_empty.outcome,
        Outcome::NeedsContext,
        "{strict_empty:?}"
    );
    assert_eq!(strict_empty.grounding.missing, ["*:*:shared_field"]);

    // Explicit supported selector on a view (kind: "view" with selectors.type) is retained.
    let typed_view = pack_from(
        vec![json!({
            "id": "env:view:typed",
            "kind": "view",
            "name": "typed-view",
            "inventory_status": "observed-only",
            "selectors": {"repo": Value::Null, "type": "view-type"},
            "evidence": {"observed": true},
            "provenance_ids": ["prov:synthetic"]
        })],
        vec![field("env:view:typed", "host.name", true)],
        "synthetic-view",
    );
    for strict in [false, true] {
        let matched = check(
            "#type=view-type | host.name=* | count()",
            Some(&typed_view),
            strict,
        );
        assert_eq!(
            matched.outcome,
            Outcome::Ready,
            "strict={strict}: {matched:?}"
        );
        no_warning(&matched, "CQL_UNMAPPED_SOURCE");
    }
    let wrong_type = check("#type=other-type | count()", Some(&typed_view), false);
    assert_eq!(wrong_type.outcome, Outcome::NeedsFix);
    one_warning(&wrong_type, "CQL_UNMAPPED_SOURCE");

    // Assess coverage checks share meaningful repo/type matching and work with typed views & empty sources.
    let mut assess_sources = sources();
    assess_sources.push(json!({
        "id": "env:view:synthetic-view",
        "kind": "view",
        "name": "synthetic-view",
        "inventory_status": "observed-only",
        "selectors": {"repo": Value::Null},
        "evidence": {"observed": true},
        "provenance_ids": ["prov:synthetic"]
    }));
    assess_sources.push(json!({
        "id": "env:view:typed",
        "kind": "view",
        "name": "typed-view",
        "inventory_status": "observed-only",
        "selectors": {"type": "view-type"},
        "evidence": {"observed": true},
        "provenance_ids": ["prov:synthetic"]
    }));
    let assess_pack = pack_from(
        assess_sources,
        vec![json!({
            "id": "env:field:view:user.name",
            "source_id": "env:view:typed",
            "path": "user.name",
            "data_type": "string",
            "is_tag": false,
            "evidence_kind": "observed",
            "coverage": {"observed": true, "rate": 0.25},
            "provenance_ids": ["prov:synthetic"]
        })],
        "synthetic-view",
    );
    let assessed = cqlmatic::assess::assess(
        cqlmatic::assess::AssessRequest {
            schema_version: 1,
            id: None,
            query: "#type=view-type | groupBy([user.name], limit=max)".into(),
            result: json!({"result": [{"user.name": "alice", "_count": "1"}]}),
            context: Context {
                environment: Some(assess_pack.environment.clone()),
                ..Context::default()
            },
        },
        Some(&assess_pack),
    );
    assert!(
        assessed
            .findings
            .iter()
            .any(|f| f.code == "RESULT_KEY_COVERAGE" && f.message.contains("user.name")),
        "{assessed:?}"
    );
}

#[test]
fn partial_selector_overlap_explains_quoted_candidates_without_denial_or_strict_proof() {
    let mut srcs = sources();
    srcs.push(json!({
        "id": "env:source:shared_type",
        "kind": "source",
        "name": "shared-type-source",
        "inventory_status": "observed-only",
        "selectors": {"type": "shared type"},
        "evidence": {"observed": true},
        "provenance_ids": ["prov:synthetic"]
    }));
    srcs.push(json!({
        "id": "env:view:typed",
        "kind": "view",
        "name": "typed-view",
        "inventory_status": "observed-only",
        "selectors": {"type": "view-type"},
        "evidence": {"observed": true},
        "provenance_ids": ["prov:synthetic"]
    }));
    let mut flds = fields();
    flds.push(field("env:source:shared_type", "shared.host", true));
    flds.push(field("env:view:typed", "view.host", true));
    let pack = pack_from(srcs, flds, "synthetic-view");

    // Unknown repo overlapping type-only candidates: stays Ready, no CQL_UNMAPPED_SOURCE,
    // emits informational CQL_PARTIAL_SOURCE_MATCH with quoted candidates, no strict proof.
    let res = check(
        "#repo=missing_repo | select([@timestamp])",
        Some(&pack),
        false,
    );
    assert_eq!(res.outcome, Outcome::Ready, "{:?}", res.diagnostics);
    assert_eq!(res.exit_code(true), 0, "{:?}", res.diagnostics);
    no_warning(&res, "CQL_UNMAPPED_SOURCE");
    let info: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_PARTIAL_SOURCE_MATCH" && d.severity == Severity::Info)
        .collect();
    assert_eq!(info.len(), 1, "{:?}", res.diagnostics);
    assert!(
        info[0].message.contains(r#"#repo="missing_repo""#)
            && info[0].message.contains(r#"#type="shared type""#)
            && info[0].message.contains(r#"#type="view-type""#),
        "{}",
        info[0].message
    );

    // Combined unknown repo + known type-only source retains valid lenient field credit
    // while explaining the partial repo overlap and refusing strict proof.
    let combined = check(
        r#"#repo=missing_repo #type="shared type" | shared.host=* | count()"#,
        Some(&pack),
        false,
    );
    assert_eq!(
        combined.outcome,
        Outcome::Ready,
        "{:?}",
        combined.diagnostics
    );
    no_warning(&combined, "CQL_UNMAPPED_FIELD");
    no_warning(&combined, "CQL_UNMAPPED_SOURCE");
    assert!(
        combined
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_PARTIAL_SOURCE_MATCH" && d.severity == Severity::Info),
        "{:?}",
        combined.diagnostics
    );
    let combined_strict = check(
        r#"#repo=missing_repo #type="shared type" | shared.host=* | count()"#,
        Some(&pack),
        true,
    );
    assert_eq!(
        combined_strict.outcome,
        Outcome::NeedsContext,
        "{:?}",
        combined_strict.diagnostics
    );

    // Exact match (#repo=alpha_repo) does NOT emit CQL_PARTIAL_SOURCE_MATCH.
    let exact = check("#repo=alpha_repo | src.ip=* | count()", Some(&pack), false);
    assert_eq!(exact.outcome, Outcome::Ready);
    assert!(
        exact
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_PARTIAL_SOURCE_MATCH"),
        "{:?}",
        exact.diagnostics
    );

    // Unknown #type overlapping repo-only source explains #repo candidate without inventing a type.
    let repo_only_pack = pack_from(
        vec![json!({
            "id": "env:repo:only",
            "kind": "repo",
            "name": "only_repo",
            "inventory_status": "observed-only",
            "selectors": {"repo": "only_repo"},
            "evidence": {"observed": true},
            "provenance_ids": ["prov:synthetic"]
        })],
        vec![field("env:repo:only", "src.ip", true)],
        "synthetic-view",
    );
    let unknown_type = check(
        "#type=missing_type | select([@timestamp])",
        Some(&repo_only_pack),
        false,
    );
    assert_eq!(
        unknown_type.outcome,
        Outcome::Ready,
        "{:?}",
        unknown_type.diagnostics
    );
    let type_info: Vec<_> = unknown_type
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_PARTIAL_SOURCE_MATCH" && d.severity == Severity::Info)
        .collect();
    assert_eq!(type_info.len(), 1, "{:?}", unknown_type.diagnostics);
    assert!(
        type_info[0].message.contains(r#"#type="missing_type""#)
            && type_info[0].message.contains(r#"#repo="only_repo""#),
        "{}",
        type_info[0].message
    );

    // Wide partial candidates are bounded with an omitted count and inspection hint.
    let wide_types: Vec<Value> = (0..12)
        .map(|i| {
            json!({
                "id": format!("env:source:t{i:02}"),
                "kind": "source",
                "name": format!("type-{i:02}"),
                "inventory_status": "observed-only",
                "selectors": {"type": format!("type-{i:02}")},
                "evidence": {"observed": true},
                "provenance_ids": ["prov:synthetic"]
            })
        })
        .collect();
    let wide_pack = pack_from(wide_types, vec![], "synthetic-view");
    let bounded = check(
        "#repo=missing_repo | select([@timestamp])",
        Some(&wide_pack),
        false,
    );
    assert_eq!(bounded.outcome, Outcome::Ready);
    let bounded_msg = &bounded
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_PARTIAL_SOURCE_MATCH")
        .expect("partial source match info")
        .message;
    assert!(bounded_msg.contains("7 omitted"), "{bounded_msg}");
    assert!(bounded_msg.contains("env inspect"), "{bounded_msg}");
    assert!(!bounded_msg.contains("type-11"), "{bounded_msg}");
}

#[test]
fn stale_type_only_row_and_unrelated_datasets_do_not_pollute_known_repo_and_notices_stay_bounded() {
    // 1. Stale type-only row with unrelated datasets must not contradict or emit record-kind notices
    //    for a known repo, while still applying when that type itself is queried.
    let mut srcs = vec![
        json!({
            "id": "env:repo:alpha",
            "kind": "repo",
            "name": "alpha_repo",
            "inventory_status": "observed-only",
            "selectors": {"repo": "alpha_repo"},
            "evidence": {"observed": true},
            "provenance_ids": ["prov:synthetic"]
        }),
        json!({
            "id": "env:source:stale_type",
            "kind": "source",
            "name": "stale_type",
            "inventory_status": "stale",
            "selectors": {"type": "unrelated-type"},
            "evidence": {"observed": true},
            "relationship": {"datasets": ["unrelated.ds.a", "unrelated.ds.b"]},
            "provenance_ids": ["prov:synthetic"]
        }),
    ];
    let flds = vec![
        field("env:repo:alpha", "src.ip", true),
        field("env:source:stale_type", "src.ip", true),
    ];
    let pack = pack_from(srcs.clone(), flds.clone(), "synthetic-view");
    let evidence = app::GroundingEvidence {
        environment: &pack.environment,
        active_pack: Some(&pack),
        query_observations: &[],
        captured_observations: &[],
        capabilities: None,
        inventory: None,
    };

    for strict in [false, true] {
        let known = app::check_with_evidence(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: "#repo=alpha_repo | src.ip=* | count()".into(),
                context: Context {
                    require_observed: strict,
                    ..Context::default()
                },
            },
            Some(&pack),
            Some(evidence),
        );
        assert_eq!(known.outcome, Outcome::Ready, "strict={strict}: {known:?}");
        assert_eq!(
            known.grounding.basis["alpha_repo:*:src.ip"],
            "observed in a bounded sample"
        );
        assert!(
            known.diagnostics.iter().all(
                |d| d.code != "CQL_RECORD_KIND_NOTICE" && d.code != "CQL_RECORD_KIND_AMBIGUOUS"
            ),
            "unrelated type-only datasets leaked into known repo: {:?}",
            known.diagnostics
        );
    }

    // Querying the stale type directly still sees its stale status and its own datasets.
    let stale_direct = app::check_with_evidence(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: "#type=unrelated-type | src.ip=* | count()".into(),
            context: Context {
                require_observed: true,
                ..Context::default()
            },
        },
        Some(&pack),
        Some(evidence),
    );
    assert_eq!(stale_direct.outcome, Outcome::NeedsContext);
    assert!(
        stale_direct
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_RECORD_KIND_AMBIGUOUS"),
        "{:?}",
        stale_direct.diagnostics
    );

    // 2. Wide record-kind list on a relevant repo bounds the diagnostic message and deduplicates
    //    shared evidence across sibling sources, while keeping full grounding.basis for inspection.
    let wide_ds: Vec<String> = (0..120)
        .map(|i| format!("service.dataset.{i:03}"))
        .collect();
    srcs.push(json!({
        "id": "env:repo:wide_a",
        "kind": "repo",
        "name": "wide_repo",
        "inventory_status": "observed-only",
        "selectors": {"repo": "wide_repo", "type": "wide-a"},
        "evidence": {"observed": true},
        "relationship": {"datasets": wide_ds},
        "provenance_ids": ["prov:synthetic"]
    }));
    srcs.push(json!({
        "id": "env:repo:wide_b",
        "kind": "repo",
        "name": "wide_repo",
        "inventory_status": "observed-only",
        "selectors": {"repo": "wide_repo", "type": "wide-b"},
        "evidence": {"observed": true},
        "relationship": {"datasets": wide_ds},
        "provenance_ids": ["prov:synthetic"]
    }));
    let wide_pack = pack_from(srcs, flds, "synthetic-view");
    let wide = check("#repo=wide_repo | count()", Some(&wide_pack), false);
    assert_eq!(wide.outcome, Outcome::Ready);
    let notices: Vec<_> = wide
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_RECORD_KIND_NOTICE")
        .collect();
    assert_eq!(
        notices.len(),
        1,
        "shared identical record-kind notice should deduplicate across sibling sources: {notices:?}"
    );
    assert!(
        notices[0].message.len() < 1_024,
        "wide record-kind diagnostic must stay bounded, got {} bytes: {}",
        notices[0].message.len(),
        notices[0].message
    );
    assert!(
        notices[0].message.contains("115 more") && notices[0].message.contains("env inspect"),
        "{}",
        notices[0].message
    );
    assert!(
        wide.grounding.basis["env:repo:wide_a:@record-kind"].contains("service.dataset.119"),
        "grounding.basis retains full detail for inspection"
    );

    // 3. Version guidance is issued only for applicable forms, uses calm unverified wording,
    //    and deduplicates across repeated calls and branches.
    let wc_expr = check(r#"x := wildcard("a*", field=user) | count()"#, None, false);
    let wc_reqs: Vec<_> = wc_expr
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_TARGET_REQUIREMENT")
        .collect();
    assert_eq!(
        wc_reqs.len(),
        1,
        "expression wildcard should report only the highest applicable version (1.265.0): {wc_reqs:?}"
    );
    assert!(
        wc_reqs[0].message.contains("1.265.0") && wc_reqs[0].message.contains("unverified"),
        "{}",
        wc_reqs[0].message
    );

    let rename_single = check("rename(field=a, as=b) | count()", None, false);
    assert!(
        rename_single
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_TARGET_REQUIREMENT"),
        "single-field rename should not issue field_pairs version guidance: {:?}",
        rename_single.diagnostics
    );

    let repeated_wildcard = check(
        r#"x := wildcard("a*", field=a) | join({ z := wildcard("b*", field=b) }, field=a, view=other, max=10)"#,
        None,
        false,
    );
    let wildcard_reqs: Vec<_> = repeated_wildcard
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_TARGET_REQUIREMENT" && d.message.contains("wildcard"))
        .collect();
    assert_eq!(
        wildcard_reqs.len(),
        1,
        "identical version notices across branches must deduplicate: {wildcard_reqs:?}"
    );
    assert!(
        wildcard_reqs[0].message.contains("unverified")
            && wildcard_reqs[0].message.contains("no mismatch is known"),
        "{}",
        wildcard_reqs[0].message
    );
}

#[test]
fn omitted_sort_key_is_grounded_only_when_the_query_touches_it() {
    let pack = pack();
    for strict in [false, true] {
        for stages in [
            "sort(limit=100)",
            "head(10) | sort(limit=10)",
            "time:hour(as=hour)",
            r#"regex("text")"#,
        ] {
            let query = format!("{ALPHA} | src.ip=* | {stages}");
            let result = check(&query, Some(&pack), strict);
            assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
            assert!(
                !result
                    .grounding
                    .basis
                    .keys()
                    .any(|key| key.ends_with(":_count")),
                "{query}: {result:?}"
            );
        }
        let result = check(
            &format!("{ALPHA} | count() | sort(limit=10)"),
            Some(&pack),
            strict,
        );
        assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
        assert!(result.grounding.basis.iter().any(|(key, basis)| key.ends_with(":_count") && basis.starts_with("query-produced")), "{result:?}");
        let result = check(
            &format!("{ALPHA} | drop(_count) | sort(limit=10)"),
            Some(&pack),
            strict,
        );
        assert_ne!(result.outcome, Outcome::Ready, "{result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DROPPED_FIELD"),
            "{result:?}"
        );
    }
    for (call, input) in [
        ("asn()", "ip"),
        ("ipLocation()", "ip"),
        ("parseUrl()", "url"),
    ] {
        let query = format!("{ALPHA} | src.ip=* | {call}");
        let result = check(&query, Some(&pack), true);
        assert_eq!(result.outcome, Outcome::NeedsContext, "{query}: {result:?}");
        assert_eq!(
            result.grounding.missing,
            [format!("alpha_repo:alpha-json:{input}")],
            "{query}: {result:?}"
        );
    }
}

#[test]
fn check_names_columns_missing_from_the_other_side() {
    for (query, column, side) in [
        (
            "kind=login | join({kind=directory | select(dept)}, field=user, include=dept)",
            "user",
            "join",
        ),
        (
            "kind=login | !join({kind=directory | groupBy(dept)}, field=user)",
            "user",
            "join",
        ),
        (
            "join({kind=directory | table(dept)}, field=dept, include=owner)",
            "owner",
            "join",
        ),
        (
            r#"defineTable(name="approved", query={kind=approval}, include=[user]) | match(table="approved", field=user, column=userid)"#,
            "userid",
            "approved",
        ),
        (
            r#"defineTable(name="approved", query={kind=approval}, include=[user]) | matchAsArray(table="approved", field=user, nrows=10, include=[owner])"#,
            "owner",
            "approved",
        ),
        (
            r#"defineTable(name="approved", query={kind=approval}, include=[user]) | readFile(table="approved", include=[owner])"#,
            "owner",
            "approved",
        ),
        (
            r#"defineTable(name="approved", query={kind=approval | select(user)}, include=[owner]) | match(table="approved", field=owner)"#,
            "owner",
            "defineTable",
        ),
    ] {
        let result = check(query, None, false);
        assert!(
            warnings(&result, "CQL_UNEXPORTED_FIELD")
                .iter()
                .any(|message| message.contains(column) && message.contains(side)),
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}");
    }
    for query in [
        "join({kind=directory | select(dept)}, field=user, key=dept, include=dept)",
        "join({kind=directory | select(dept) | owner := user}, field=dept, include=owner)",
        "!join({kind=directory | groupBy(dept)}, field=dept, include=owner)",
        r#"match(file="external.csv", field=user, column=userid, include=[owner])"#,
        r#"readFile(file="external.csv", include=[owner])"#,
        r#"defineTable(name="approved", query={kind=approval}, include=[user]) | match(table="approved", field=user)"#,
    ] {
        let result = check(query, None, false);
        assert!(
            warnings(&result, "CQL_UNEXPORTED_FIELD").is_empty(),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn literal_source_lists_report_when_every_name_is_unmapped() {
    let legacy: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for query in [
        "in(#repo, values=[nosuch]) | user=*",
        "in(#repo, values=[nosuch, nosuch2])",
        "(#repo=nosuch or #repo=nosuch2) | user=*",
        r#"in(#repo, values=["nosuch region", nosuch2])"#,
        "#repo=example | join({(#repo=nosuch or #repo=nosuch2)}, field=user)",
    ] {
        let result = check(query, Some(&legacy), false);
        let message = one_warning(&result, "CQL_UNMAPPED_SOURCE");
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(message.contains("nosuch"), "{query}: {message}");
        assert_eq!(
            message.contains("nosuch2"),
            query.contains("nosuch2"),
            "{query}: {message}"
        );
    }

    // Each branch has a finding of its own.
    for query in [
        "case { #repo=nosuch | n := 1; #repo=nosuch2 | n := 2 }",
        "#repo match { nosuch => n := 1; nosuch2 => n := 2 }",
    ] {
        let result = check(query, Some(&legacy), false);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let found = warnings(&result, "CQL_UNMAPPED_SOURCE");
        assert_eq!(found.len(), 2, "{query}: {found:?}");
        for name in ["#repo=nosuch ", "#repo=nosuch2 "] {
            let named = found.iter().any(|message| message.starts_with(name));
            assert!(named, "{query}: {found:?}");
        }
    }

    let typed = pack();
    for query in [
        "in(#type, values=[nosuch]) | count()",
        "in(#type, values=[nosuch, nosuch2])",
        "(#type=nosuch or #type=nosuch2) | count()",
        r#"#repo=alpha_repo | in(#type, values=["beta-syslog"]) | count()"#,
    ] {
        let result = check(query, Some(&typed), false);
        one_warning(&result, "CQL_UNMAPPED_SOURCE");
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    }
}

#[test]
fn literal_source_lists_name_unmapped_alternatives_without_blocking() {
    let legacy: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    let typed = pack();
    for (pack, query) in [
        (
            &legacy,
            "in(#repo, values=[example, nosuch, nosuch2]) | user=*",
        ),
        (
            &legacy,
            "(#repo=example or #repo=nosuch or #repo=nosuch2) | user=*",
        ),
        (
            &typed,
            "(#type=alpha-json or #type=nosuch or #type=nosuch2) | count()",
        ),
        (
            &legacy,
            "(#repo=nosuch user=x) or (#repo=nosuch2 user=y) or (#repo=example user=z)",
        ),
        (
            &legacy,
            "case { #repo=nosuch | n := 1; #repo=nosuch2 | n := 2; * }",
        ),
        (
            &legacy,
            "#repo match { nosuch => n := 1; nosuch2 => n := 2; * => n := 3 }",
        ),
        (
            &legacy,
            "#repo=example | join({in(#repo, values=[example, nosuch, nosuch2])}, field=user)",
        ),
        (
            &legacy,
            "user=x | case { user=y | in(#repo, values=[nosuch, nosuch2]); * }",
        ),
    ] {
        let result = check(query, Some(pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        let notices: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_PARTIAL_SOURCE_MATCH")
            .collect();
        assert_eq!(notices.len(), 1, "{query}: {result:?}");
        assert_eq!(notices[0].severity, Severity::Info, "{query}: {result:?}");
        let mentioned: std::collections::BTreeSet<_> = notices[0]
            .message
            .split(|c: char| !c.is_ascii_alphanumeric())
            .collect();
        assert!(
            mentioned.contains("nosuch") && mentioned.contains("nosuch2"),
            "{query}: {result:?}"
        );
    }

    // The map has both names, but not together.
    let query = r#"(#repo=alpha_repo or #repo=beta_repo) #type="beta-syslog" | count()"#;
    let result = check(query, Some(&typed), false);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    let mut notes = result.diagnostics.iter();
    let note = notes.find(|d| d.code == "CQL_PARTIAL_SOURCE_MATCH");
    let pair =
        "pairs of #repo and #type have no mapped source (#repo=alpha_repo #type=beta-syslog)";
    assert!(note.unwrap().message.contains(pair), "{result:?}");
}

#[test]
fn source_lists_respect_unrecorded_selectors_and_runtime_values() {
    let legacy: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for query in [
        "in(#type, values=[nosuch, nosuch2]) | user=*",
        r#"in(#repo, values=["nosuch*"]) | user=*"#,
        r#"in(#repo, values=[?{repo="*"}]) | user=*"#,
        "!in(#repo, values=[nosuch, nosuch2]) | user=*",
    ] {
        let result = check(query, Some(&legacy), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result.diagnostics.iter().all(|d| !matches!(
                d.code.as_str(),
                "CQL_UNMAPPED_SOURCE" | "CQL_PARTIAL_SOURCE_MATCH"
            )),
            "{query}: {result:?}"
        );
    }

    // The name is exact, whatever the pattern beside it can cover.
    let query = "(#repo=nosuch or #repo=/nosuch2/) | user=*";
    let result = check(query, Some(&legacy), false);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    let mut notes = result.diagnostics.iter();
    let note = notes.find(|d| d.code == "CQL_PARTIAL_SOURCE_MATCH");
    let note = &note.unwrap().message;
    assert!(
        note.contains("nosuch") && !note.contains("nosuch2"),
        "{note}"
    );

    let result = check(r#"in(#repo, values=["search-all"])"#, Some(&legacy), false);
    let message = one_warning(&result, "CQL_UNMAPPED_SOURCE");
    assert!(
        message.contains("search-all is the target view's name"),
        "{message}"
    );

    let mut type_only = source("env:source:type-only", "unused", "example-parser");
    type_only["selectors"] = json!({"type": "example-parser"});
    let open_repo = pack_from(vec![type_only], vec![], "example-view");
    let result = check(
        "in(#repo, values=[nosuch, nosuch2])",
        Some(&open_repo),
        false,
    );
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    let result = check(
        r#"in(#repo, values=["example-view"])"#,
        Some(&open_repo),
        false,
    );
    one_warning(&result, "CQL_UNMAPPED_SOURCE");
}

/// Each search decides at its end about the sources that it names: a name that the map lacks stops
/// the query when nothing mapped is left, and gets a note otherwise.
#[test]
fn each_search_decides_about_the_sources_it_names() {
    let mut known = sources();
    for source in &mut known {
        source["relationship"]["record_kinds"] =
            json!([{"field": "#Vendor", "values": ["birch"], "truncated": false}]);
    }
    let pack = pack_from(known, fields(), "synthetic-view");
    const KAPPA: &str = r#"(#type="alpha-json" or #type=kappa)"#;
    for (query, stopped, noted) in [
        // Nothing after the aggregate or the new events changes what the search selected.
        (format!("{KAPPA} | count() | #repo=beta_repo"), "", "kappa"),
        (
            format!(r#"{KAPPA} | createEvents(["a=1"]) | #repo=beta_repo"#),
            "",
            "kappa",
        ),
        (
            r#"in(#type, values=[kappa, sigma]) | createEvents(["a=1"])"#.into(),
            "kappa sigma",
            "",
        ),
        (format!("{KAPPA} | $saved()"), "", "kappa"),
        // One search says nothing about another one.
        (
            format!("{KAPPA} | join({{#type=sigma | user=*}}, field=user)"),
            "sigma",
            "kappa",
        ),
        (
            format!("#type=sigma | join({{{KAPPA} | user=*}}, field=user)"),
            "sigma",
            "kappa",
        ),
        (
            format!(
                "correlate(a: {{{KAPPA}}} include: [user], b: {{#type=sigma | user <=> a.user}} include: [user], within=1h)"
            ),
            "sigma",
            "kappa",
        ),
        (
            format!(
                "correlate(a: {{user=*}} include: [user], b: {{#type=sigma | user <=> a.user}} include: [user], aggregation=[c: {{{KAPPA} | user <=> a.user | count()}}], within=1h)"
            ),
            "sigma",
            "kappa",
        ),
        (
            format!("{KAPPA} | groupBy(user, function={{#type=sigma | count()}})"),
            "sigma",
            "kappa",
        ),
        // These braces leave the other events and rows in the result.
        (
            "#repo=alpha_repo | head(9) | series(user, endmatch={in(#type, values=[kappa, sigma])})"
                .into(),
            "",
            "kappa sigma",
        ),
        (
            "#repo=alpha_repo | head(9) | appendAggregation({in(#type, values=[kappa, sigma]) | count()})"
                .into(),
            "",
            "kappa sigma",
        ),
        // A series starts with an event that its marker finds.
        (
            "#repo=alpha_repo | head(9) | series(user, startmatch={in(#type, values=[kappa, sigma])})"
                .into(),
            "kappa sigma",
            "",
        ),
        // The same alternatives in other words get the same answer, once.
        (
            "not (#repo!=kappa and #repo!=sigma)".into(),
            "kappa sigma",
            "",
        ),
        (
            "(#repo=kappa or #repo=sigma) or #repo=omega".into(),
            "kappa omega sigma",
            "",
        ),
        // A filter that also saves a match selects its sources all the same.
        (
            "(#repo=kappa or #repo=sigma) /(?<id>[a-z]+)/".into(),
            "kappa sigma",
            "",
        ),
        // The values of other tags do not decide about a name.
        (
            "(#repo=alpha_repo or #repo=alpha_rep) #Vendor=none | count()".into(),
            "",
            "alpha_rep",
        ),
        (
            "case { in(#repo, values=[alpha_rep, sigma]) | a:=1; #repo=alpha_repo } | #Vendor=none"
                .into(),
            "",
            "alpha_rep sigma",
        ),
        // A list can contradict the name before it.
        (
            "#repo=alpha_repo | in(#repo, values=[kappa, sigma])".into(),
            "kappa sigma",
            "",
        ),
        (
            "#repo=alpha_repo | in(#repo, values=[alpha_repo, kappa])".into(),
            "",
            "kappa",
        ),
        // A parameter has its default value, or any value if it has no default.
        (
            "in(#type, values=[kappa, sigma]) | user=?{name=*}".into(),
            "kappa sigma",
            "",
        ),
        (format!("{KAPPA} | user=?{{name=*}}"), "", "kappa"),
        (
            r#"in(#type, values=["alpha-json", ?{kind=kappa}])"#.into(),
            "",
            "kappa",
        ),
        (r#"in(#type, values=[?kind, kappa])"#.into(), "", ""),
        (
            "in(#type, values=[?kind]) | in(#repo, values=[alpha_repo, kappa])".into(),
            "",
            "kappa",
        ),
    ] {
        let result = check(&query, Some(&pack), false);
        for (code, names) in [
            ("CQL_UNMAPPED_SOURCE", stopped),
            ("CQL_PARTIAL_SOURCE_MATCH", noted),
        ] {
            let found = result.diagnostics.iter().filter(|d| d.code == code);
            let found: Vec<_> = found.map(|d| d.message.as_str()).collect();
            let words = |text: &str| -> BTreeSet<String> {
                let known = |word: &&str| ["kappa", "sigma", "omega", "alpha_rep"].contains(word);
                let words = text.split(|c: char| !c.is_alphanumeric() && c != '_');
                words.filter(known).map(str::to_owned).collect()
            };
            let named = words(&found.join(" "));
            assert_eq!(named, words(names), "{code} {query}: {found:?}");
            assert_eq!(found.len(), usize::from(!names.is_empty()), "{found:?}");
        }
    }

    // The note has the names of each tag, and pairs only where the map has both names.
    let query = r##"in(#repo, values=[alpha_repo]) | in(#type, values=["alpha-json", KIND])"##;
    for (kind, text) in [
        (
            "kappa",
            "Some selected #type values have no mapped source (kappa).",
        ),
        (
            r#""beta-syslog""#,
            "Some selected pairs of #repo and #type have no mapped source (#repo=alpha_repo #type=beta-syslog).",
        ),
    ] {
        let result = check(&query.replace("KIND", kind), Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
        assert!(result.diagnostics.iter().any(|d| d.message == text));
    }

    // Wherever the repository is named, the answer says that the types are missing beside it.
    for query in [
        r##"in(#type, values=["alpha-json", kappa]) | #repo=beta_repo"##,
        r##"in(#type, values=["alpha-json", kappa]) | n := 1 | #repo=beta_repo"##,
        r##"#repo=beta_repo | n := 1 | in(#type, values=["alpha-json", kappa])"##,
    ] {
        let result = check(query, Some(&pack), false);
        let text = "No mapped source matches the selected #type values (alpha-json; kappa) with #repo=beta_repo.";
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.starts_with(text)),
            "{query}: {result:?}"
        );
    }
}

/// Every arm of a `case` holds what the steps before it select. Written out in each arm, that
/// would multiply with every further `case`.
#[test]
fn many_case_steps_in_a_row_are_checked_in_time() {
    let mut known = sources();
    for source in &mut known {
        source["relationship"]["record_kinds"] =
            json!([{"field": "#Vendor", "values": ["birch"], "truncated": false}]);
    }
    let pack = pack_from(known, fields(), "synthetic-view");
    for arms in [
        "#repo=alpha_repo; #repo=beta_repo; #repo=kappa; #repo=sigma",
        "#Vendor!=oak; #Vendor!=elm; #Vendor!=ash",
    ] {
        let query = vec![format!("case {{ {arms} }}"); 13].join(" | ");
        let start = Instant::now();
        check(&query, Some(&pack), false);
        assert!(start.elapsed() < Duration::from_secs(2), "{arms}");
    }
}

/// A name such as `none` looks like a placeholder, so its source waits for a review. It is still a
/// source that the search selects.
#[test]
fn a_source_that_waits_for_review_counts_as_selected() {
    let mut known = sources();
    known.push(source("env:repo:draft", "draft_repo", "none"));
    let pack = pack_from(known, fields(), "synthetic-view");
    for (query, stops) in [
        ("in(#type, values=[none, nosuch]) | count()", false),
        ("(#type=none or #type=nosuch) | count()", false),
        (
            "case { #type=none | n := 1; #type=nosuch | n := 2 } | count()",
            false,
        ),
        (
            "in(#type, values=[none, nosuch]) | #type!=none | count()",
            true,
        ),
    ] {
        let result = check(query, Some(&pack), false);
        let code = ["CQL_PARTIAL_SOURCE_MATCH", "CQL_UNMAPPED_SOURCE"][usize::from(stops)];
        assert_eq!(result.outcome == Outcome::NeedsFix, stops, "{result:?}");
        let named = |d: &&Diagnostic| d.code == code && d.message.contains("nosuch");
        assert_eq!(
            result.diagnostics.iter().filter(named).count(),
            1,
            "{result:?}"
        );
    }
}

#[test]
fn strict_checks_only_credit_sources_admitted_by_literal_membership() {
    let mut known_sources = sources();
    known_sources.push(source("env:source:other", "alpha_repo", "other"));
    let pack = pack_from(known_sources, fields(), "synthetic-view");
    for (restrict, admitted) in [
        (r#"in(#repo, values=["beta_repo"])"#, false),
        (r#"!in(#repo, values=["alpha_repo"])"#, false),
        (r#"in(#repo, values=["alpha_repo"])"#, false),
        (r#"in(#repo, values=["alpha_repo", "beta_repo"])"#, false),
        (r#"#repo=alpha_repo | in(#type, values=["other"])"#, false),
        (
            r#"#repo=alpha_repo | !in(#type, values=["alpha-json"])"#,
            false,
        ),
        (
            r#"#repo=alpha_repo | in(#type, values=["alpha-json"])"#,
            true,
        ),
    ] {
        let query = format!("{restrict} | src.ip=*");
        let result = check(&query, Some(&pack), true);
        assert_eq!(
            result.outcome,
            if admitted {
                Outcome::Ready
            } else {
                Outcome::NeedsContext
            },
            "{query}: {:?}",
            result.grounding
        );
    }
}

#[test]
fn strict_source_membership_requires_actual_literals() {
    let pack = pack_from(
        sources(),
        vec![
            field("env:repo:alpha", "common.field", true),
            field("env:repo:beta", "common.field", true),
        ],
        "synthetic-view",
    );
    let result = check(
        "in(#repo, values=[?{repo=alpha_repo}]) | common.field=*",
        Some(&pack),
        true,
    );
    assert_eq!(result.outcome, Outcome::NeedsContext, "{result:?}");
}

#[test]
fn a_map_keeps_the_advice_for_collected_values() {
    let result = check(
        r#"#repo=alpha_repo | groupBy(src.ip, function=collect(user.name)) | array:length("user.name[]", as=n)"#,
        Some(&pack()),
        false,
    );
    let message = one_warning(&result, "CQL_DROPPED_FIELD");
    assert!(
        message.contains("user.name is one field, not an array"),
        "{message}"
    );
}

#[test]
fn prefix_array_reads_and_append_destinations_are_grounded() {
    let mut mapped = field("env:repo:alpha", "observed.array[0]", true);
    mapped["is_array"] = json!(true);
    let pack = pack_from(sources(), vec![mapped], "synthetic-view");
    for (steps, read, basis) in [
        (
            r#"concatArray("observed.array")"#,
            "observed.array[]",
            "observed",
        ),
        (
            r#""made[0]" := "x" | concatArray("made")"#,
            "made[]",
            "query-produced",
        ),
        (
            r#"array:append(array="new[]", values=["x"]) | concatArray("new")"#,
            "new[]",
            "query-produced",
        ),
    ] {
        for strict in [false, true] {
            let result = check(&format!("{ALPHA} | {steps}"), Some(&pack), strict);
            assert_eq!(result.outcome, Outcome::Ready, "{steps}: {result:?}");
            if strict || basis == "query-produced" {
                assert!(
                    result.grounding.basis[&format!("alpha_repo:alpha-json:{read}")]
                        .starts_with(basis),
                    "{steps}: {:?}",
                    result.grounding.basis
                );
            }
        }
    }
}

#[test]
fn case_and_match_keep_the_repository_their_arms_share() {
    let mut sources = sources();
    sources[1]["selectors"]["repo"] = json!("alpha_repo");
    let pack = pack_from(sources, fields(), "synthetic-view");
    for branch in [
        "case { #type=alpha-json | common := 1; #type=beta-syslog | common := 2 }",
        r#"#type match { "alpha-json" => common := 1; "beta-syslog" => common := 2 }"#,
        "case { #type=alpha-json | common := 1; * | common := 2 }",
    ] {
        let query = format!("#repo=alpha_repo | {branch} | groupBy([common,made.up])");
        let result = check(&query, Some(&pack), false);
        let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
        assert!(
            message.contains("made.up") && message.contains("alpha_repo"),
            "{message}"
        );
        assert_eq!(
            result.grounding.basis["alpha_repo:*:common"],
            "query-produced"
        );
    }
}

#[test]
fn untyped_sources_overlap_only_when_their_type_evidence_allows_it() {
    let mut untyped = source("env:repo:sensor", "sensor_repo", "unused");
    untyped["selectors"].as_object_mut().unwrap().remove("type");
    untyped["evidence"]["observation_window"] = json!(WINDOW);
    let mut absent = field("env:repo:sensor", "#type", true);
    absent["coverage"]["observed"] = json!(false);
    absent["observation_window"] = json!(WINDOW);
    let mut with_sensor = sources();
    with_sensor.push(untyped.clone());
    let sensor = pack_from(with_sensor, vec![absent], "synthetic-view");
    assert_eq!(
        check("#type=alpha-jsno | count()", Some(&sensor), false).outcome,
        Outcome::NeedsFix
    );

    for (truncated, selected, unmapped, partial) in [
        (false, "alpha-json", false, false),
        (false, "alpha-jsno", true, false),
        (true, "alpha-jsno", false, true),
    ] {
        untyped["relationship"] = json!({"record_kinds": [
            {"field":"#type", "values":["alpha-json", "beta-syslog"], "truncated":truncated}
        ]});
        let pack = pack_from(vec![untyped.clone()], vec![], "synthetic-view");
        let result = check(&format!("#type={selected} | count()"), Some(&pack), false);
        if !unmapped && !partial {
            assert_eq!(result.grounding.mapped_sources.len(), 1, "{result:?}");
        }
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNMAPPED_SOURCE"),
            unmapped,
            "{result:?}"
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_PARTIAL_SOURCE_MATCH"),
            partial,
            "{result:?}"
        );
    }
}

#[test]
fn a_cut_off_type_facet_still_allows_repository_field_checks() {
    let mut wide = source("env:repo:example", "example_repo", "unused");
    wide["selectors"] = json!({"repo": "example_repo"});
    wide["relationship"]["record_kinds"] = json!([
        {"field": "#type", "values": ["one", "two"], "truncated": true}
    ]);
    let pack = pack_from(
        vec![wide],
        vec![field("env:repo:example", "actor", true)],
        "synthetic-view",
    );
    let result = check(
        "#repo=example_repo #type=three | missing=*",
        Some(&pack),
        false,
    );
    let warning = one_warning(&result, "CQL_UNMAPPED_FIELD");
    assert!(warning.contains("#repo=example_repo"), "{warning}");
    assert!(
        warnings(&result, "CQL_UNMAPPED_SOURCE").is_empty(),
        "{result:?}"
    );
}

#[test]
fn a_type_missing_from_a_complete_facet_lists_the_nearest_values() {
    let mut wide = source("env:repo:example", "example_repo", "unused");
    wide["selectors"] = json!({"repo": "example_repo"});
    wide["relationship"]["record_kinds"] = json!([{
        "field": "#type",
        "values": ["z01", "z02", "z03", "z04", "z05", "z06", "z07", "z08", "z09", "orange-json", "beta"],
        "truncated": false
    }]);
    let pack = pack_from(vec![wide], vec![], "synthetic-view");
    let result = check(
        "#repo=example_repo #type=orange-jsno | count()",
        Some(&pack),
        false,
    );
    let warning = one_warning(&result, "CQL_UNMAPPED_SOURCE");
    assert!(
        warning.find("orange-json").unwrap() < warning.find("beta").unwrap(),
        "{warning}"
    );
    assert!(
        warning.contains("Check the spelling against these."),
        "{warning}"
    );
    assert!(
        warning.contains("1 more") && !warning.contains("z09"),
        "{warning}"
    );
}

#[test]
fn only_a_full_window_zero_count_rules_out_a_missing_type_tag() {
    let mut wide = source("env:repo:example", "example_repo", "unused");
    wide["selectors"] = json!({"repo": "example_repo"});
    wide["evidence"]["observation_window"] = json!(WINDOW);
    for (window, complete) in [
        (WINDOW, true),
        ("2026-01-01T00:05:00Z/2026-01-01T00:15:00Z", false),
    ] {
        let mut absent = field("env:repo:example", "#type", true);
        absent["coverage"]["observed"] = json!(false);
        absent["observation_window"] = json!(window);
        let pack = pack_from(vec![wide.clone()], vec![absent], "synthetic-view");
        let result = check(
            "#repo=example_repo #type=example-parser | count()",
            Some(&pack),
            false,
        );
        let found = warnings(&result, "CQL_UNMAPPED_SOURCE");
        if complete {
            assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
            let warning = one_warning(&result, "CQL_UNMAPPED_SOURCE");
            assert!(
                warning.contains("The map found no #type in #repo=example_repo."),
                "{warning}"
            );
            assert!(!warning.contains("Check the spelling"), "{warning}");
        } else {
            assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
            assert!(found.is_empty(), "{result:?}");
        }
    }
}

#[test]
fn explicit_type_alternatives_keep_their_field_observations() {
    let mut sources = sources();
    sources[1]["selectors"]["repo"] = json!("alpha_repo");
    let pack = pack_from(
        sources,
        vec![
            field("env:repo:alpha", "common.field", true),
            field("env:repo:beta", "common.field", true),
            field("env:repo:alpha", "alpha.field", true),
        ],
        "synthetic-view",
    );
    for field in ["common.field", "alpha.field"] {
        let query = format!(
            "#repo=alpha_repo (#type=alpha-json or #type=beta-syslog) | groupBy([#type,{field}])"
        );
        let ordinary = check(&query, Some(&pack), false);
        if field == "common.field" {
            assert!(
                ordinary.grounding.basis["alpha_repo:*:common.field"].starts_with("observed"),
                "{ordinary:?}"
            );
        }
        let strict = check(&query, Some(&pack), true);
        if field == "common.field" {
            assert_eq!(strict.outcome, Outcome::Ready, "{strict:?}");
        } else {
            assert_eq!(strict.outcome, Outcome::NeedsContext, "{strict:?}");
            assert!(strict.grounding.basis["alpha_repo:*:alpha.field"].contains("beta-syslog"));
        }
    }
}

#[test]
fn fields_in_or_branches_are_checked_against_that_branch_type() {
    let mut sources = sources();
    sources[1]["selectors"]["repo"] = json!("alpha_repo");
    let mut fields = fields();
    fields.push(measured_absent("missing.field", false));
    let base = pack_from(sources, fields, "synthetic-view");
    let mut data = base.data.clone();
    let mut partial = data.provenance[0].clone();
    partial["id"] = json!("prov:mcp:20260101T000100Z:beta:fieldset:1");
    partial["coverage_status"] = json!("partial");
    data.provenance.push(partial);
    let pack = Pack::new(base.environment.clone(), base.created_at.clone(), data).unwrap();
    for query in [
        "#repo=alpha_repo ((#type=alpha-json src.ip=*) or (#type=beta-syslog missing.field=*))",
        "(#repo=alpha_repo #type=alpha-json src.ip=*) or (#repo=alpha_repo #type=beta-syslog missing.field=*)",
    ] {
        let result = check(query, Some(&pack), false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        let notice = one_warning(&result, "CQL_INCOMPLETE_MAP");
        assert!(
            notice.contains("beta-syslog") && !notice.contains("alpha-json"),
            "{notice}"
        );
    }
    let result = check(
        "#repo=alpha_repo ((#type=alpha-json host.name=*) or (#type=beta-syslog host.name=*))",
        Some(&pack),
        false,
    );
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert!(one_warning(&result, "CQL_UNMAPPED_FIELD").contains("alpha-json"));
}

#[test]
fn strict_grounding_treats_legacy_unprefixed_fields_as_plain() {
    for tag in [None, Some(false)] {
        let mut row = field("env:repo:alpha", "legacy.user", true);
        if tag.is_none() {
            row.as_object_mut().unwrap().remove("is_tag");
        }
        let pack = pack_from(sources(), vec![row], "synthetic-view");
        let plain = check(&format!("{ALPHA} | legacy.user=*"), Some(&pack), true);
        let tagged = check(&format!("{ALPHA} | #legacy.user=*"), Some(&pack), true);
        assert_eq!(plain.outcome, Outcome::Ready, "{plain:?}");
        assert_eq!(tagged.outcome, Outcome::NeedsContext, "{tagged:?}");
    }
}

#[test]
fn events_after_a_self_join_still_belong_to_the_source_of_the_query() {
    let mut login = sources();
    login[0]["selectors"]["event_family"] = json!("Login");
    let login = pack_from(login, fields(), "synthetic-view");
    let login_source = format!("{ALPHA} #event_simpleName=Login");
    for (pack, source) in [
        (pack(), ALPHA),
        (pack(), "#repo=alpha_repo"),
        (login, login_source.as_str()),
    ] {
        let grounding = |clause: &str| {
            let query = format!(
                "{source} | selfJoinFilter(src.ip, where=[{{{clause}}}, {{src.ip=a}}], prefilter=true) | src.ip=* | host.name=* | count()"
            );
            let result = check(&query, Some(&pack), true).grounding;
            let mut missing = result.missing;
            missing.retain(|field| !field.contains(":#"));
            (
                result
                    .basis
                    .into_keys()
                    .filter(|key| !key.contains(":#"))
                    .collect::<Vec<_>>(),
                missing,
            )
        };
        let expected = grounding("src.ip=b");
        assert!(
            !expected.1.iter().any(|field| field.ends_with("src.ip")),
            "{source}: {expected:?}"
        );
        for clause in [
            "#repo=other",
            "#type=other",
            "#type=/x/",
            "#event_simpleName=/x/",
            "#event_simpleName=*",
        ] {
            assert_eq!(grounding(clause), expected, "{source}: {clause}");
        }
    }
}

#[test]
fn unnamed_first_arguments_keep_named_field_grounding_and_outputs() {
    use cqlmatic::language::{parser, validate};

    let mapped = pack();
    for (name, argument, value, options, output) in [
        (
            "bitfield:extractFlags",
            "field",
            "src.ip",
            "output=[[2, allowed]]",
            Some("allowed"),
        ),
        (
            "bitfield:extractFlagsAsArray",
            "field",
            "src.ip",
            r#"flagNames=[[2, "allowed"]], asArray="marks[]""#,
            Some("marks[0]"),
        ),
        (
            "bitfield:extractFlagsAsString",
            "field",
            "src.ip",
            r#"flagNames=[[2, "allowed"]], as=marks"#,
            Some("marks"),
        ),
        (
            "setField",
            "target",
            r#""label""#,
            "value=src.ip",
            Some("label"),
        ),
        ("setField", "target", "src.ip", "value=1", None),
        (
            "text:editDistance",
            "target",
            "src.ip",
            r#"reference="needle", maxDistance=7, as=length"#,
            Some("length"),
        ),
        (
            "text:editDistanceAsArray",
            "target",
            "src.ip",
            r#"references=["needle"], maxDistance=7, asArray="lengths[]""#,
            Some("lengths[0].distance"),
        ),
    ] {
        let named = format!("{name}({argument}={value}, {options})");
        let unnamed = format!("{name}({value}, {options})");
        let reads = |query: &str| validate::validate(&parser::parse(query).unwrap(), query).fields;
        assert_eq!(
            check(&unnamed, None, false).outcome,
            Outcome::Ready,
            "{unnamed}"
        );
        assert_eq!(reads(&unnamed), reads(&named), "{unnamed}");
        assert!(reads(&unnamed).contains("src.ip"), "{unnamed}");
        let checked = check(&format!("{ALPHA} | {unnamed}"), Some(&mapped), true);
        let control = check(&format!("{ALPHA} | {named}"), Some(&mapped), true);
        assert_eq!(
            checked.outcome,
            Outcome::Ready,
            "{unnamed}: {:?}",
            checked.diagnostics
        );
        assert_eq!(
            checked.grounding.basis, control.grounding.basis,
            "{unnamed}"
        );
        assert!(checked.grounding.basis["alpha_repo:alpha-json:src.ip"].starts_with("observed"));
        if let Some(output) = output {
            let with_read = |call| {
                check(
                    &format!("{ALPHA} | {call} | {output}=*"),
                    Some(&mapped),
                    false,
                )
            };
            let checked = with_read(&unnamed);
            let control = with_read(&named);
            assert_eq!(checked.outcome, Outcome::Ready, "{unnamed}: {checked:?}");
            assert_eq!(
                checked.grounding.basis, control.grounding.basis,
                "{unnamed}"
            );
            assert!(
                checked
                    .grounding
                    .basis
                    .values()
                    .any(|basis| basis.starts_with("query-produced")),
                "{unnamed}: {:?}",
                checked.grounding.basis
            );
        }
        let unknown = check(
            &format!("{ALPHA} | {}", unnamed.replace("src.ip", "unseen")),
            Some(&mapped),
            true,
        );
        assert_eq!(
            unknown.outcome,
            Outcome::NeedsContext,
            "{unnamed}: {unknown:?}"
        );
        assert!(
            unknown
                .grounding
                .missing
                .iter()
                .any(|requirement| requirement.contains("unseen")),
            "{unnamed}: {:?}",
            unknown.grounding
        );
        let duplicate = format!("{name}({value}, {argument}={value}, {options})");
        let result = check(&duplicate, None, false);
        assert_eq!(result.outcome, Outcome::Invalid, "{duplicate}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DUPLICATE_ARGUMENT" && d.message.contains(argument)),
            "{duplicate}: {:?}",
            result.diagnostics
        );
    }
}

/// A map in which two repositories hold events of the same type.
fn same_type_pack() -> Pack {
    let kinds = |values: &[&str]| json!({"record_kinds": [{"field": "event.code", "values": values, "truncated": false}]});
    let mut sources = sources();
    sources.push(source("env:repo:gamma", "gamma_repo", "alpha-json"));
    sources[0]["relationship"] = kinds(&["4624", "5156"]);
    sources[2]["relationship"] = kinds(&["5156"]);
    let mut fields = fields();
    for id in ["env:repo:alpha", "env:repo:gamma"] {
        fields.push(field(id, "event.code", true));
        fields.push(field(id, "dst.port", true));
    }
    pack_from(sources, fields, "synthetic-view")
}

#[test]
fn membership_value_checks_keep_every_literal_and_allow_open_lists() {
    let pack = same_type_pack();
    let prefix = "#repo=gamma_repo #type=alpha-json";
    for values in ["[5156, LOGIN]", "[LOGIN, ?{code=5156}]"] {
        let query = format!("{prefix} | in(event.code, values={values})");
        let result = check(&query, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        no_warning(&result, "CQL_UNLISTED_VALUE");
    }
    for filter in [
        r#"in(event.code, values=[4624, LOGIN])"#,
        "event.code=4624",
        r#"event.code="4624""#,
        r#"test(event.code == "4624")"#,
        r#"not test("4624" != event.code)"#,
        r#"event.code match { "4624" => true }"#,
        "case { event.code=4624 }",
    ] {
        let result = check(&format!("{prefix} | {filter}"), Some(&pack), false);
        let message = one_warning(&result, "CQL_UNLISTED_VALUE");
        assert!(
            message.contains("4624") && message.contains("alpha_repo"),
            "{message}"
        );
    }
    for filter in [
        r#"event.code match { "4624" => true; "5156" => true }"#,
        r#"event.code match { "4624" => true; * => true }"#,
        "test(event.code == 4624)",
        "event.code=4624 or event.code=?{code=4625}",
        "eval(found=in(event.code, values=[4624, LOGIN]))",
        r#"eval(found=test(event.code == "4624"))"#,
    ] {
        let query = format!("{prefix} | {filter}");
        let result = check(&query, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        no_warning(&result, "CQL_UNLISTED_VALUE");
    }
}

#[test]
fn an_unlisted_field_closes_the_value_check_only_with_absence_evidence() {
    let mut sources = sources();
    sources[0]["relationship"] = json!({
        "record_kinds": [{"field": "event.action", "values": ["LOGOUT"], "truncated": false}]
    });
    let mut fields = fields();
    fields.push(field("env:repo:alpha", "event.action", true));
    let base = pack_from(sources, fields, "synthetic-view");
    let query = "(#repo=alpha_repo or #repo=beta_repo) | event.action=LOGIN";
    for (kind, status, expect_warning) in [
        ("fieldset", "partial", false),
        ("fieldset", "complete", true),
        ("population", "incomplete", false),
    ] {
        let mut data = base.data.clone();
        let id = format!("prov:mcp:20260101T000100Z:beta:{kind}:1");
        let mut proof = data.provenance[0].clone();
        proof["id"] = json!(id);
        proof["coverage_status"] = json!(status);
        if kind == "population" {
            proof["sampling"] = json!({
                "method": "targeted-population-only", "budget": "listing-omitted"
            });
        }
        data.sources[1]["provenance_ids"] = json!(["prov:synthetic", id]);
        data.provenance.push(proof);
        let pack = Pack::new(base.environment.clone(), base.created_at.clone(), data).unwrap();
        for strict in [false, true] {
            let result = check(query, Some(&pack), strict);
            assert_eq!(
                !warnings(&result, "CQL_UNLISTED_VALUE").is_empty(),
                expect_warning,
                "{status}, strict={strict}: {:?}",
                result.diagnostics
            );
        }
    }
}

fn same_type_notice(result: &Analysis) -> Option<&str> {
    result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_SAME_TYPE_SOURCE")
        .map(|d| d.message.as_str())
}

#[test]
fn a_repository_filter_change_preserves_type_and_respects_its_form() {
    let pack = same_type_pack();
    for (query, ending) in [
        (
            "#repo=alpha_repo | groupBy(dst.port, limit=max)",
            "If the question is about both, use #type=alpha-json instead of #repo.",
        ),
        (
            "#repo=alpha_repo #type=alpha-json | groupBy(dst.port, limit=max)",
            "If the question is about both, leave out #repo.",
        ),
        (
            r#"in(#repo, values=["alpha_repo"]) | groupBy(dst.port, limit=max)"#,
            "This query does not read it.",
        ),
        (
            "(#repo=alpha_repo #type=alpha-json) or (#repo=alpha_repo #type=alpha-json) | count()",
            "If the question is about both, leave out #repo.",
        ),
        (
            "#type=alpha-json | #repo=alpha_repo | count()",
            "If the question is about both, leave out #repo.",
        ),
        (
            "#repo=alpha_repo | #repo!=beta_repo | count()",
            "This query does not read it.",
        ),
    ] {
        let result = check(query, Some(&pack), false);
        let notice = same_type_notice(&result).unwrap_or_else(|| panic!("{query}: {result:?}"));
        assert!(notice.ends_with(ending), "{query}: {notice}");
    }
}

#[test]
fn a_repository_suggestion_respects_the_other_leading_filters() {
    let pack = same_type_pack();
    for query in [
        "#repo=alpha_repo | #repo!=gamma_repo | count()",
        "#repo=alpha_repo | ((#repo!=gamma_repo) and (#type=alpha-json)) | count()",
        "#repo=alpha_repo | not in(#repo, values=[gamma_repo]) | count()",
        "#repo=alpha_repo | #type!=alpha-json | count()",
    ] {
        let result = check(query, Some(&pack), false);
        assert!(same_type_notice(&result).is_none(), "{query}: {result:?}");
    }
}

#[test]
fn only_filters_required_of_every_row_can_veto_the_other_source() {
    let pack = same_type_pack();
    for (steps, expect_notice) in [
        (r#"test(event.code == "4624") | count()"#, false),
        (
            r#"case { test(event.code == "4624") | x:=1; * | x:=0 } | groupBy(x, limit=max)"#,
            true,
        ),
        (
            r#"event.code match { "4624" => x:=1; * => x:=0 } | groupBy(x, limit=max)"#,
            true,
        ),
        (
            r#"event.code match { in(values=[4624]) => x:=1; * => x:=0 } | groupBy(x, limit=max)"#,
            true,
        ),
        (
            r#"x:=if(test(event.code == "4624"), then=1, else=0) | groupBy(x, limit=max)"#,
            true,
        ),
        (
            r#"eval(x=test(event.code == "4624")) | groupBy(x, limit=max)"#,
            true,
        ),
    ] {
        let query = format!("#repo=alpha_repo | {steps}");
        let result = check(&query, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert_eq!(
            same_type_notice(&result).is_some(),
            expect_notice,
            "{query}: {result:?}"
        );
    }

    let mut data = pack.data.clone();
    data.fields
        .retain(|field| field["source_id"] != "env:repo:gamma" || field["path"] != "event.code");
    data.sources[2]
        .as_object_mut()
        .unwrap()
        .remove("relationship");
    let pack = Pack::new(pack.environment, pack.created_at, data).unwrap();
    let result = check(
        r#"#repo=alpha_repo | event.code match { "4624" => x:=1; * => x:=0 } | count()"#,
        Some(&pack),
        false,
    );
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert!(
        same_type_notice(&result).is_some_and(|notice| notice.contains("could contribute")),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn a_repository_only_count_can_leave_out_another_source() {
    let base = same_type_pack();
    let mut data = base.data.clone();
    data.sources
        .push(source("env:repo:delta", "delta_repo", "alpha-json"));
    for (index, id, vendor) in [
        (0, "env:repo:alpha", "example"),
        (2, "env:repo:gamma", "different"),
    ] {
        data.sources[index]["relationship"]["record_kinds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"field": "#Vendor", "values": [vendor], "truncated": false}));
        if index == 2 {
            data.fields.push(field(id, "#Vendor", true));
        }
    }
    let pack = Pack::new(base.environment.clone(), base.created_at.clone(), data).unwrap();
    for query in [
        ALPHA,
        "#repo=alpha_repo | count()",
        "#repo=alpha_repo #type=alpha-json | count()",
        "#repo=alpha_repo | groupBy([@timestamp, @id], limit=max)",
    ] {
        let result = check(query, Some(&pack), false);
        assert!(same_type_notice(&result).is_some(), "{query}: {result:?}");
    }
    for query in [
        "#type=alpha-json | count()",
        "#repo=?{repo=alpha_repo} | count()",
        "(#repo=alpha_repo or #repo=gamma_repo) #type=alpha-json | count()",
        "in(#repo, values=[alpha_repo, gamma_repo]) | count()",
        "#repo=alpha_repo #type=alpha-json #Vendor=example | count()",
        "#repo=alpha_repo | (#Vendor=example or #Vendor=unseen) | count()",
        "correlate(a: {#repo=alpha_repo | key := 1}, b: {#repo=gamma_repo | key := 1 | key <=> a.key}, within=5m)",
    ] {
        let result = check(query, Some(&pack), false);
        assert!(same_type_notice(&result).is_none(), "{query}: {result:?}");
    }
}

#[test]
fn membership_value_checks_respect_ignore_case() {
    let base = same_type_pack();
    let mut data = base.data.clone();
    for (index, id, values) in [
        (0, "env:repo:alpha", vec!["LOGIN", "LOGOUT"]),
        (2, "env:repo:gamma", vec!["Login"]),
    ] {
        data.sources[index]["relationship"]["record_kinds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"field": "event.action", "values": values, "truncated": false}));
        data.fields.push(field(id, "event.action", true));
    }
    let pack = Pack::new(base.environment.clone(), base.created_at.clone(), data).unwrap();
    for (filter, expect_notice, expect_warning) in [
        (
            r#"in(event.code, values=["4624"], ignoreCase=true)"#,
            false,
            false,
        ),
        (
            r#"in(event.action, values=["logout"], ignoreCase=true)"#,
            false,
            false,
        ),
        (
            r#"in(event.action, values=["login"], ignoreCase=true)"#,
            true,
            false,
        ),
        (
            r#"in(event.action, values=["missing"], ignoreCase=true)"#,
            false,
            true,
        ),
    ] {
        let query = format!("{ALPHA} | {filter} | groupBy(dst.port, limit=max)");
        let result = check(&query, Some(&pack), false);
        assert_eq!(
            same_type_notice(&result).is_some(),
            expect_notice,
            "{query}: {result:?}"
        );
        assert_eq!(
            !warnings(&result, "CQL_UNLISTED_VALUE").is_empty(),
            expect_warning,
            "{query}: {result:?}"
        );
        no_warning(&result, "CQL_VALUE_CASE");
    }
}

#[test]
fn a_second_source_of_the_same_type_is_named() {
    let pack = same_type_pack();
    let notices = |query: &str| {
        let result = check(query, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        let found = result.diagnostics.into_iter();
        found
            .filter(|d| d.code == "CQL_SAME_TYPE_SOURCE")
            .map(|d| (d.severity, d.message))
            .collect::<Vec<_>>()
    };
    for query in [
        "#repo=alpha_repo #type=alpha-json | event.code=5156 | groupBy(dst.port, limit=max)",
        "#repo=alpha_repo | groupBy(dst.port, limit=max)",
    ] {
        let [(Severity::Info, message)] = &notices(query)[..] else {
            panic!("{query}: {:?}", notices(query));
        };
        assert!(
            message.contains("this query: #repo=gamma_repo #type=alpha-json. "),
            "{message}"
        );
    }
    for query in [
        // The other source sent no such event,
        "#repo=alpha_repo #type=alpha-json | event.code=4624 | groupBy(dst.port, limit=max)",
        r#"#repo=alpha_repo #type=alpha-json | test(event.code == "4624") | count()"#,
        r#"#repo=alpha_repo #type=alpha-json | event.code match { "4624" => true } | count()"#,
        // or lacks a field.
        "#repo=alpha_repo #type=alpha-json | groupBy([dst.port, src.ip], limit=max)",
        // The query reads both.
        "#type=alpha-json | event.code=5156 | groupBy(dst.port, limit=max)",
        "(#repo=alpha_repo or #repo=gamma_repo) #type=alpha-json | groupBy(dst.port, limit=max)",
        "correlate(a: {#repo=alpha_repo event.code=4624}, b: {#repo=gamma_repo event.code=5156 | dst.port <=> a.dst.port}, within=5m)",
    ] {
        assert_eq!(notices(query), [], "{query}");
    }
}

#[test]
fn the_notice_about_a_second_source_gives_the_last_counts() {
    let pack = same_type_pack();
    let notice = |alpha: Option<u64>, gamma: Option<u64>| {
        let mut inventory = InventoryState::new("2026-01-04T00:00:00Z").unwrap();
        inventory
            .confirm(
                pack.environment.clone(),
                TargetScope::FullEnvironment,
                "Synthetic target".into(),
                vec![],
                "2026-01-04T00:00:00Z",
            )
            .unwrap();
        for (id, repo, events) in [
            ("env:repo:alpha", "alpha_repo", alpha),
            ("env:repo:gamma", "gamma_repo", gamma),
        ] {
            inventory.sources.push(InventorySource {
                id: id.into(),
                selectors: Scope {
                    repo: Some(repo.into()),
                    type_: Some("alpha-json".into()),
                    event: None,
                },
                scouted_events: events,
                last_event: None,
                expected: false,
                review: None,
                binding: None,
            });
        }
        let request = CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: "#repo=alpha_repo | groupBy(dst.port, limit=max)".into(),
            context: Context::default(),
        };
        let evidence = app::GroundingEvidence {
            environment: &pack.environment,
            active_pack: Some(&pack),
            query_observations: &[],
            captured_observations: &[],
            capabilities: None,
            inventory: Some(&inventory),
        };
        let result = app::check_with_evidence(request, Some(&pack), Some(evidence));
        let mut found = result.diagnostics.into_iter();
        found
            .find(|d| d.code == "CQL_SAME_TYPE_SOURCE")
            .expect("the notice")
            .message
    };
    let message = notice(Some(12), Some(3400));
    assert!(
        message.contains("This query does not read it. The last count of events, without the query's other filters, found 3400 there and 12 here. If"),
        "{message}"
    );
    for (alpha, gamma) in [(None, Some(3400)), (Some(12), None)] {
        let message = notice(alpha, gamma);
        assert!(!message.contains("count"), "{message}");
    }
}

#[test]
fn a_map_can_list_a_literal_field_with_array_brackets() {
    let mapped = pack_from(
        sources(),
        vec![
            field("env:repo:alpha", "labels[]", true),
            field("env:repo:alpha", "labels", true),
            field("env:repo:alpha", "labels[0]", true),
            field("env:repo:alpha", "colors[0]", true),
        ],
        "synthetic-view",
    );
    for query in [
        r#"select(["labels[]"])"#,
        r#"drop(["labels[]"])"#,
        r#"labels[1] := 1 | drop(["labels"])"#,
    ] {
        let result = check(&format!("{ALPHA} | {query}"), Some(&mapped), false);
        no_warning(&result, "CQL_ARRAY_PROJECTION_LITERAL");
    }
    let result = check(
        &format!(r#"{ALPHA} | select(["colors[]"])"#),
        Some(&mapped),
        false,
    );
    one_warning(&result, "CQL_ARRAY_PROJECTION_LITERAL");
}
