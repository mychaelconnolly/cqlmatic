use cqlmatic::{
    app, catalog,
    contracts::{CheckRequest, Context, Outcome},
};
use serde_json::Value;
use std::collections::BTreeSet;

#[test]
fn catalog_explains_outputs_time_bounds_and_expression_values() {
    for (id, expected) in [
        ("function:session", "`_duration`"),
        ("function:series", "`_duration`"),
        ("function:matchAsArray", "`_row[0].column`"),
        ("function:ipLocation", "`.state`"),
        ("function:join", "end of the main search"),
        ("function:defineTable", "end of the main search"),
        ("function:parseTimestamp", "deprecat"),
        ("function:top", "`top(user, 10)`"),
        ("function:head", "`top(x, limit=20) | head(5)`"),
        ("function:tail", "tail(limit=10)"),
        ("function:sort", "`sort([a, b])`"),
        ("function:join", "Negated joins accept `include`"),
        ("function:communityId", "is read as a field name"),
        ("function:callFunction", "such as `_sum`"),
        ("function:text:substring", "the result goes to _substring"),
        ("function:stats", "every combination of the rows"),
        ("function:groupBy", "writes a grouping key again"),
        ("function:top", "`top(_count, as=total)`"),
        ("function:unit:convert", "`KB` leaves the value unchanged"),
        ("function:percentile", "95 for the 95th percentile"),
        ("function:formatTime", "Write `hour = \"09\"`"),
        ("function:timeChart", "is not a label"),
        ("function:bucket", "is not a label"),
        ("syntax:regex-literals", "engine V2"),
        ("syntax:unnamed-lists", "`coalesce(a, b)`"),
        ("syntax:expression-values", "`now() - duration(\"1h\")`"),
        ("pattern:first-seen", "before the main search starts"),
        ("pattern:event-to-process", "ParentProcessId"),
        (
            "pattern:field-presence-vs-total",
            "`stats([count(as=events), min(@timestamp, as=oldest)])`",
        ),
        (
            "workflow:analyst",
            "`stats([count(as=events), min(@timestamp, as=oldest)])`",
        ),
    ] {
        let id = format!("cql:{id}");
        let records = catalog::search(&id, 1, true);
        let record = records.first().unwrap_or_else(|| panic!("missing {id}"));
        assert_eq!(record["id"], id);
        assert!(record["body"].as_str().unwrap().contains(expected), "{id}");
    }

    let as_array = catalog::parameter_rules("matchAsArray")
        .iter()
        .find(|rule| rule.name == "asArray")
        .unwrap();
    assert_eq!(as_array.default.as_deref(), Some("_row[]"));
}

#[test]
fn catalog_supplies_examples_for_common_pipeline_functions() {
    for name in ["test", "drop", "split", "selfJoinFilter"] {
        let records = catalog::search(&format!("cql:function:{name}"), 1, true);
        assert!(
            records[0]["body"]
                .as_str()
                .unwrap()
                .contains("Example (valid):"),
            "{name}"
        );
    }
}

#[test]
fn catalog_finds_reference_records_by_analyst_phrases() {
    for (term, id) in [
        ("first seen", "cql:pattern:first-seen"),
        ("never seen", "cql:pattern:first-seen"),
        ("new process", "cql:pattern:event-to-process"),
        ("parent process", "cql:pattern:event-to-process"),
        ("sensor to process", "cql:pattern:event-to-process"),
        ("percent of total", "cql:function:top"),
        ("join limits", "cql:function:join"),
        ("unique counts", "cql:function:count"),
        ("baseline", "cql:function:bucket"),
        ("average per hour", "cql:function:bucket"),
        ("time zone", "cql:function:formatTime"),
        ("time zone", "cql:function:parseTimestamp"),
    ] {
        assert!(
            catalog::search(term, 50, false)
                .iter()
                .any(|record| record["id"] == id),
            "{term}: missing {id}"
        );
    }
    assert_eq!(
        catalog::search("top 10", 1, false)[0]["id"],
        "cql:function:top"
    );
}

#[test]
fn catalog_qualifies_row_limits_and_unnamed_lists() {
    for (id, phrase) in [
        ("cql:function:head", "`table(limit=N)` after `sort()`"),
        ("cql:function:tail", "returns no rows"),
        ("cql:pattern:event-to-process", "up to one hour"),
        ("cql:syntax:unnamed-lists", "Many functions"),
        ("cql:syntax:expression-values", "including `!=`"),
    ] {
        let record = catalog::search(id, 1, true);
        assert!(record[0]["body"].as_str().unwrap().contains(phrase), "{id}");
    }
}

#[test]
fn catalog_reports_timestamp_case_and_top_bounds() {
    let window = "slidingTimeWindow";
    let signature = "slidingTimeWindow([current], function, span, [timestampField])";
    let record = |id| catalog::records().iter().find(|r| r.id == id).unwrap();
    assert!(
        record("cql:function:slidingTimeWindow")
            .body
            .contains(signature)
    );
    assert_eq!(
        catalog::scope_entry(window).unwrap()["forms"][0]["signature"],
        signature
    );
    assert!(
        catalog::parameter_rules(window)
            .iter()
            .any(|rule| rule.name == "timestampField")
    );

    let top = catalog::parameter_rules("top")
        .iter()
        .find(|rule| rule.name == "limit")
        .unwrap();
    assert_eq!(top.minimum, Some(1.0));
    assert_eq!(top.maximum, Some(200_000.0));
    let scope = catalog::scope_entry("top").unwrap();
    assert!(!scope.to_string().contains("2,147,483,647"), "{scope}");
    let body = &record("cql:function:top").body;
    assert!(body.contains("1 through 24,576 by default"));
    assert!(body.contains("24,576 distinct items"));
}

#[test]
fn checker_uses_top_argument_bounds() {
    for (limit, expected) in [
        ("1", Outcome::Ready),
        ("24576", Outcome::Ready),
        ("0", Outcome::Invalid),
        ("24577", Outcome::Invalid),
        ("max", Outcome::Invalid),
    ] {
        let query = format!("top(a, limit={limit})");
        let analysis = app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.clone(),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            analysis.outcome, expected,
            "{query}: {:?}",
            analysis.diagnostics
        );
    }
}

#[test]
fn catalog_shows_trailing_brackets_on_array_names() {
    let names = [
        ("array:append", "array", 1),
        ("array:dedup", "array", 2),
        ("array:drop", "array", 1),
        ("array:exists", "array", 1),
        ("array:reduceAll", "array", 1),
        ("array:regex", "array", 1),
        ("array:rename", "array", 2),
        ("array:sort", "array", 2),
        ("array.contains", "array", 1),
        ("array.length", "array", 1),
        ("array.eval", "array", 2),
        ("array.filter", "array", 2),
        ("bitfield:extractFlagsAsArray", "asArray", 1),
        ("matchAsArray", "asArray", 1),
        ("text:editDistanceAsArray", "asArray", 1),
    ];
    for (name, parameter, expected) in names {
        let id = format!("cql:function:{name}");
        let body = &catalog::records().iter().find(|r| r.id == id).unwrap().body;
        let phrase = "written with a trailing `[]`, such as `tags[]`";
        assert_eq!(body.matches(phrase).count(), expected, "{name}");
        assert!(
            body.lines()
                .any(|line| line.contains(parameter) && line.contains(phrase)),
            "{name}.{parameter}"
        );
        if expected == 2 {
            assert!(
                body.lines()
                    .any(|line| line.contains("`asArray`") && line.contains(phrase)),
                "{name}.asArray"
            );
        }
    }
}

#[test]
fn marked_catalog_examples_agree_with_check() {
    let mut failures = Vec::new();
    let (mut examples, mut anti_patterns) = (0, 0);
    for record in catalog::records() {
        let mut lines = record.body.lines();
        while let Some(line) = lines.next() {
            let valid = match line {
                "Example (valid):" | "Example (valid, with a pitfall):" => true,
                "Example (ANTI-PATTERN — do not use):" => false,
                _ if line.starts_with("Anti-pattern") && line.ends_with(':') => false,
                _ => continue,
            };
            let opening = lines.find(|line| !line.is_empty()).unwrap();
            assert!(opening.starts_with("```"), "{}: {line}", record.id);
            let mut query = Vec::new();
            for line in lines.by_ref() {
                if line == "```" {
                    break;
                }
                query.push(line);
            }
            let query = query.join("\n");
            assert!(!query.is_empty(), "{}", record.id);
            let analysis = app::check(
                CheckRequest {
                    parameters: Default::default(),
                    schema_version: 1,
                    id: None,
                    query: query.clone(),
                    context: Context::default(),
                },
                None,
            );
            let mismatch = if valid {
                examples += 1;
                let pitfall = match record.id.as_str() {
                    "cql:function:concat" => Some("CQL_CONCAT_SEPARATOR"),
                    "cql:function:formatTime" => Some("CQL_TIME_FORMAT_LITERAL"),
                    _ => None,
                };
                match pitfall.filter(|_| line == "Example (valid, with a pitfall):") {
                    Some(code) => {
                        analysis.outcome != Outcome::NeedsFix
                            || !analysis.diagnostics.iter().any(|diagnostic| {
                                diagnostic.code == code && app::is_unanswered_blocking(diagnostic)
                            })
                    }
                    None => analysis.outcome != Outcome::Ready,
                }
            } else {
                anti_patterns += 1;
                // The data or the intent decides whether these go wrong, so they pass the check.
                let depends_on_data = [
                    "cql:function:array.contains",
                    "cql:misconception:filter-before-enrichment",
                    "cql:performance:groupby-explicit-limit",
                    "cql:syntax:case-statement",
                    "cql:troubleshooting:dataset-tag-unset",
                    "cql:troubleshooting:per-event-key-in-groupby",
                    "cql:troubleshooting:rawstring-escaped-quotes",
                    "cql:troubleshooting:strict-false-is-not-a-filter",
                ]
                .contains(&record.id.as_str());
                depends_on_data != (analysis.outcome == Outcome::Ready)
            };
            if mismatch {
                failures.push(format!(
                    "{}: expected {}\n{query}\n{:?}: {:?}",
                    record.id, line, analysis.outcome, analysis.diagnostics
                ));
            }
        }
    }
    assert!(examples >= 80 && anti_patterns >= 30);
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[test]
fn catalog_reference_points_to_its_first_public_source() {
    let provenance: Value = serde_json::from_str(include_str!("../data/provenance.json")).unwrap();
    let references: BTreeSet<_> = provenance["additional_references"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["url"].as_str())
        .chain([
            "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe",
            "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pwsh",
            "https://library.humio.com/lql-grammar.pdf",
            "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml",
        ])
        .collect();
    for record in catalog::records()
        .iter()
        .filter(|record| record.id != "cql:workflow:analyst")
    {
        assert_eq!(
            record.sources.first(),
            (!record.reference.is_empty()).then_some(&record.reference),
            "{}",
            record.id
        );
        for source in &record.sources {
            assert!(
                references.contains(source.as_str()),
                "{}: {source}",
                record.id
            );
        }
    }
}

#[test]
fn qualified_catalog_signatures_show_which_arguments_can_be_omitted() {
    for (name, signature, query) in [
        (
            "parseCsv",
            "parseCsv(columns, [delimiter], [excludeEmpty], [field], [trim])",
            "parseCsv(columns=[status])",
        ),
        (
            "parseXml",
            "parseXml([field], [prefix], [strict])",
            "parseXml()",
        ),
        (
            "stripAnsiCodes",
            "stripAnsiCodes([as], [field])",
            "stripAnsiCodes()",
        ),
        (
            "correlate",
            "correlate([aggregation], [globalConstraints], [includeConstraintValues], [includeMatchesOnceOnly], [iterationLimit], [jitterTolerance], [maxPerRoot], query, [root], [sequence], [sequenceBy], [within])",
            "correlate(failed: { status=5 }, reset: { status=0 | host <=> failed.host })",
        ),
    ] {
        let function = catalog::function(name).unwrap();
        let record = catalog::records()
            .iter()
            .find(|r| r.id == function.reference_id)
            .unwrap();
        assert!(record.body.contains(signature), "{}", record.id);
        assert_eq!(
            catalog::scope_entry(name).unwrap()["forms"][0]["signature"],
            signature
        );
        let analysis = app::check(
            CheckRequest {
                parameters: Default::default(),
                schema_version: 1,
                id: None,
                query: query.into(),
                context: Context::default(),
            },
            None,
        );
        assert_eq!(
            analysis.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            analysis.diagnostics
        );
    }
}
