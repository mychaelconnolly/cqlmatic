use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
};
use serde_json::{Value, json};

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
        assert!(
            warnings(&result, "CQL_UNMAPPED_FIELD").is_empty(),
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
            assert_eq!(result.exit_code(true), 1, "{query}");
        }
    }
    assert_no_warning(
        "#repo=alpha_repo | rename(field=src.ip, as=source_ip) | source_ip=*",
        &mapped,
    );
    // Filters and other removals between the removal and the read create no field.
    for query in [
        "#repo=alpha_repo | drop(src.ip) | user.name=* | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | drop(user.name) | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | x := src.ip",
        r#"#repo=alpha_repo | drop(src.ip) | "login" | src.ip=*"#,
        "#repo=alpha_repo | drop(src.ip) | /login/ | src.ip=*",
        // A removal after a parser counts even when an earlier step removed the same name.
        "#repo=alpha_repo | rename(field=src.ip, as=old_ip) | parseJson(field=user.name) | drop(src.ip) | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | parseJson(field=user.name) | rename(field=src.ip, as=new_ip) | src.ip=*",
    ] {
        let message = one_warning(&check(query, Some(&mapped), false), "CQL_DROPPED_FIELD");
        assert!(message.starts_with("'src.ip' "), "{query}: {message}");
    }
    // A parser, an assignment or a function that writes fields in between may recreate it.
    for query in [
        r#"#repo=alpha_repo | payload := "{\"ip\":\"192.0.2.1\"}" | drop(src.ip) | parseJson(field=payload,prefix="src.") | src.ip=*"#,
        "#repo=alpha_repo | drop(src.ip) | parseJson(field=user.name) | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | x := 1 | src.ip=*",
        r#"#repo=alpha_repo | drop(src.ip) | format("%s", field=user.name, as=y) | src.ip=*"#,
        "#repo=alpha_repo | drop(src.ip) | user.name=/(?<k>x)/ | src.ip=*",
        "#repo=alpha_repo | drop(src.ip) | /(?<k>x)/ | src.ip=*",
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
    assert_eq!(codes, ["CQL_CONTEXT_REQUIRED"]);
}

#[test]
fn in_selectors_are_not_compared() {
    for query in [
        r##"in(field="#repo", values=["alpha_repo"]) | host.name=*"##,
        r##"in(field="#repo", values=["synthetic-view"]) | count()"##,
        r#"#repo=~in(values=["synthetic-view"]) | count()"#,
        r##"in(field="#repo", values=["gamma_repo"]) | made.up=*"##,
        r##"made.up=* | in(field="#type", values=["alpha-json"])"##,
        r##"in(field="#repo", values=["gamma_repo"], ignoreCase=true) | count()"##,
        r##"in(field="#repo", values=["gamma_repo", "delta_repo"]) | count()"##,
        r##"#repo=alpha_repo | in(field="#type", values=["alpha-json", "gamma-json"]) | made.up=*"##,
    ] {
        assert_no_warning(query, &pack());
    }
}

#[test]
fn membership_selectors_only_skip_fields_in_their_own_query() {
    let pack = pack();
    for (query, expected, skipped) in [
        (
            r#"#repo=alpha_repo outer.missing=* | join({inner.missing=* | in(#repo, values=["alpha_repo"])}, field=src.ip, max=10)"#,
            "outer.missing",
            "inner.missing",
        ),
        (
            r##"#repo=alpha_repo outer.missing=* | join({in(field="#repo", values=["alpha_repo"]) | inner.missing=*}, field=src.ip, max=10)"##,
            "outer.missing",
            "inner.missing",
        ),
        (
            r##"defineTable(name="local_table", query={inner.missing=* | in(field="#repo", values=["alpha_repo"])}, include=[src.ip]) | #repo=alpha_repo outer.missing=*"##,
            "outer.missing",
            "inner.missing",
        ),
        (
            r#"in(#repo, values=["alpha_repo"]) | outer.missing=* | join({#repo=alpha_repo inner.missing=*}, field=src.ip, max=10)"#,
            "inner.missing",
            "outer.missing",
        ),
        (
            r#"correlate(A:{in(#repo, values=["alpha_repo"]) | a.missing=*}, B:{#repo=alpha_repo b.missing=* | src.ip <=> A.src.ip}, within=5m)"#,
            "b.missing",
            "a.missing",
        ),
    ] {
        let result = check(query, Some(&pack), false);
        let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
        assert!(
            message.contains(expected) && !message.contains(skipped),
            "{query}: {message}"
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    }
}

#[test]
fn strict_mode_ignores_in_selectors_as_before() {
    for query in [
        r##"src.ip=* | in(field="#repo",values=["beta_repo"]) | count()"##,
        r##"in(field="#repo",values=["beta_repo"]) | src.ip=* | count()"##,
    ] {
        let result = check(query, Some(&pack()), true);
        assert_eq!(result.outcome, Outcome::Ready, "{query}");
        assert!(result.diagnostics.is_empty(), "{query}");
        assert_eq!(
            result.grounding.basis["*:*:src.ip"],
            "observed in a bounded sample"
        );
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
    for (query, field) in [
        ("#repo=alpha_repo | Vendor=* | count()", "Vendor"),
        ("#repo=alpha_repo | #src.ip=* | count()", "#src.ip"),
        (
            "#repo=alpha_repo | src.ip.octet=* | count()",
            "src.ip.octet",
        ),
        // The map lists event.category[0]; this reads element 0 of an `event` array.
        (
            "#repo=alpha_repo | event[0].category=* | count()",
            "event[0].category",
        ),
        // Only a documented object or array parent covers an unlisted member.
        ("#repo=alpha_repo | seen.inner=* | count()", "seen.inner"),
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
    let pack = pack_from(sources, fields(), "synthetic-view");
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
    let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
    assert!(message.starts_with("#event.dataset "), "{message}");
}

#[test]
fn arrays_the_query_creates_are_not_reported() {
    for query in [
        r#"#repo=alpha_repo | splitString(by=".", field=src.ip, as=picked) | concatArray("picked[]")"#,
        r#"#repo=alpha_repo | "picked[0]" := "network" | concatArray("picked[]")"#,
        r#"#repo=alpha_repo | eval("picked[0]"="network") | concatArray("picked[]")"#,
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
        r#"#repo=alpha_repo | concatArray("picked[]")"#,
        Some(&pack()),
        false,
    );
    let message = one_warning(&result, "CQL_UNMAPPED_FIELD");
    assert!(message.starts_with("picked[] "), "{message}");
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
        r##"in(field="#repo", values=["alpha_repo"]) | src.ip=dest.ip"##,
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
    assert_quiet(
        "#repo=unknown | missing=*",
        &pack,
        "unknown:*:missing",
        "query-supplied; not measured in selected pack; CQL_UNMAPPED_FIELD skipped: no mapped source matched selection",
    );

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
fn source_membership_explains_why_an_unlisted_field_was_not_compared() {
    assert_quiet(
        r##"in(field="#repo", values=["alpha_repo"]) | missing=*"##,
        &pack(),
        "*:*:missing",
        "query-supplied; not measured in selected pack; CQL_UNMAPPED_FIELD skipped: in() source selector",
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
        r#"#repo=alpha_repo | case { FileName := "sample.exe"; * } | FileName=sample.exe"#,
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
        let case = one_warning(&result, "CQL_VALUE_CASE");
        assert!(
            case.contains("FileName") && !case.contains("OtherName"),
            "{query}: {case}"
        );
        let unmapped = one_warning(&result, "CQL_UNMAPPED_FIELD");
        assert!(
            unmapped.contains("outer.missing") && !unmapped.contains("inner.missing"),
            "{query}: {unmapped}"
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    }
}
