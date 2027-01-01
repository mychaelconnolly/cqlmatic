//! Check that pasted commands do not create downstream filter or field findings.

use cqlmatic::{
    app,
    contracts::{
        Analysis, CheckRequest, Cloud, Context, Diagnostic, EnvironmentId, Outcome, Severity,
    },
    environment::{Pack, PackData},
};
use proptest::prelude::*;
use serde_json::json;
use std::ops::Range;

const SOURCE: &str = "#repo=harbor_logs";
const CONTRADICTION: &str = "CQL_FILTER_CONTRADICTION";
const INEFFECTIVE_OR: &str = "CQL_OR_NO_EFFECT";
const UNMAPPED: &str = "CQL_UNMAPPED_FIELD";

fn config() -> ProptestConfig {
    let defaults = ProptestConfig::default();
    ProptestConfig {
        cases: if std::env::var_os("PROPTEST_CASES").is_some() {
            defaults.cases
        } else {
            64
        },
        failure_persistence: None,
        ..defaults
    }
}

fn map() -> Pack {
    let source = "env:repo:harbor_logs";
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic-view".into(),
        },
        "2026-01-02T00:00:00Z".into(),
        PackData {
            sources: vec![json!({
                "id": source, "kind": "repo", "name": "harbor_logs",
                "selectors": {"repo": "harbor_logs"}, "inventory_status": "observed-only",
                "evidence": {"observed": true}, "provenance_ids": ["prov:synthetic"]
            })],
            fields: ["harbor_dock", "harbor_berth", "harbor_depth"]
                .into_iter()
                .map(|path| json!({
                    "id": format!("env:field:{source}:{path}"), "source_id": source, "path": path,
                    "data_type": "unknown", "is_tag": false, "evidence_kind": "observed",
                    "coverage": {"observed": true}, "provenance_ids": ["prov:synthetic"]
                }))
                .collect(),
            provenance: vec![json!({
                "id": "prov:synthetic", "source_type": "mcp-observation",
                "canonical_source": "Harbor field map", "retrieved_at": "2026-01-01T00:00:00Z",
                "redaction_status": "none", "coverage_status": "complete"
            })],
            ..PackData::default()
        },
    )
    .unwrap()
}

fn check(query: &str, pack: Option<&Pack>) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context::default(),
        },
        pack,
    )
}

fn within(diagnostic: &Diagnostic, step: &Range<usize>) -> bool {
    diagnostic
        .span
        .as_ref()
        .is_some_and(|span| span.start >= step.start && span.end <= step.end)
}

fn form_at<'a>(analysis: &'a Analysis, step: &Range<usize>) -> Option<(&'a Diagnostic, &'a str)> {
    analysis.diagnostics.iter().find_map(|diagnostic| {
        if !within(diagnostic, step) || diagnostic.severity == Severity::Info {
            return None;
        }
        let (_, form) = diagnostic.message.split_once(" Write ")?;
        let form = form
            .strip_suffix(" To search for the words, put them in double quotes.")
            .unwrap_or(form);
        Some((diagnostic, form.strip_suffix('.')?))
    })
}

fn repair_at<'a>(
    query: &str,
    analysis: &'a Analysis,
    step: &Range<usize>,
) -> Result<(&'a Diagnostic, &'a str), TestCaseError> {
    form_at(analysis, step).ok_or_else(|| {
        TestCaseError::fail(format!(
            "Missing repair for {query}: {:?}",
            analysis.diagnostics
        ))
    })
}

fn reports_missing(result: &Analysis, name: &str, step: &Range<usize>) -> bool {
    result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == UNMAPPED
            && (diagnostic.span.is_none() || within(diagnostic, step))
            && diagnostic
                .message
                .split(". ")
                .next()
                .unwrap_or_default()
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|word| word == name)
    })
}

fn borrowed(command: &str, body: &str, uppercase: bool, wide: bool) -> String {
    let command = if uppercase {
        command.to_ascii_uppercase()
    } else {
        command.to_owned()
    };
    let gap = if wide { "  " } else { " " };
    format!("{command}{gap}{body}")
}

fn compare_filters(
    code: &str,
    command: &str,
    first: &str,
    later: &str,
) -> Result<(), TestCaseError> {
    let prefix = format!("{SOURCE} | {first} | ");
    let suffix = format!(" | {later} | harbor_zone=inner | harbor_zone=outer");
    let query = format!("{prefix}{command}{suffix}");
    let result = check(&query, None);
    let end = prefix.len() + command.len();
    let step = prefix.len()..end;
    let (_, form) = repair_at(&query, &result, &step)?;
    let repaired = format!("{prefix}{form}{suffix}");
    let repaired_result = check(&repaired, None);
    let repaired_end = prefix.len() + form.len();
    for (text, analysis) in [(&query, &result), (&repaired, &repaired_result)] {
        let last_step = text.len() - "harbor_zone=outer".len()..text.len();
        prop_assert!(
            analysis
                .diagnostics
                .iter()
                .any(|finding| { finding.code == CONTRADICTION && within(finding, &last_step) }),
            "Lost independent contradiction in {}: {:?}",
            text,
            analysis.diagnostics
        );
    }
    for finding in result
        .diagnostics
        .iter()
        .filter(|finding| finding.code == code)
    {
        let span = finding.span.as_ref().expect("a filter finding has a span");
        if span.start < end {
            continue;
        }
        let start = repaired_end + (span.start - end);
        let end = start + (span.end - span.start);
        prop_assert!(
            repaired_result
                .diagnostics
                .iter()
                .any(|candidate| { candidate.code == code && within(candidate, &(start..end)) }),
            "\nQ: {}\nQ': {}\nLost finding: {:?}\nQ' findings: {:?}",
            query,
            repaired,
            finding,
            repaired_result.diagnostics
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn pasted_commands_do_not_create_contradictions(
        value in 2u16..50, uppercase in any::<bool>(), wide in any::<bool>(),
    ) {
        for name in ["eval", "extend"] {
            let command = borrowed(name, &format!("harbor_depth={value}"), uppercase, wide);
            compare_filters(CONTRADICTION, &command, "harbor_berth=inner", &format!("harbor_depth>{}", value + 4))?;
        }
        for (name, body) in [
            ("rename", "harbor_berth as harbor_depth"),
            ("rex", r#"field=harbor_berth "(?<harbor_depth>.+)""#),
        ] {
            let command = borrowed(name, body, uppercase, wide);
            compare_filters(CONTRADICTION, &command, "harbor_depth=inner", "harbor_depth=outer")?;
        }
    }

    #[test]
    fn pasted_commands_do_not_make_or_branches_ineffective(
        value in 2u16..50, uppercase in any::<bool>(), wide in any::<bool>(), quoted in any::<bool>(),
    ) {
        let (inner, outer) = if quoted { ("\"inner\"", "\"outer\"") } else { ("inner", "outer") };
        for name in ["eval", "extend"] {
            let command = borrowed(name, &format!("harbor_depth={value}"), uppercase, wide);
            compare_filters(INEFFECTIVE_OR, &command, "harbor_berth=inner", &format!("(harbor_dock={outer} or harbor_depth={})", value + 4))?;
        }
        for (name, body) in [
            ("rename", "harbor_berth as harbor_depth"),
            ("rex", r#"field=harbor_berth "(?<harbor_depth>.+)""#),
        ] {
            let command = borrowed(name, body, uppercase, wide);
            let first = format!("harbor_depth={inner}");
            compare_filters(INEFFECTIVE_OR, &command, &first, &format!("harbor_dock={inner} or harbor_depth={outer}"))?;
        }
    }

    #[test]
    fn pasted_commands_do_not_introduce_unmapped_reads(
        seed in 1u16..500, form in 0..9usize, uppercase in any::<bool>(),
        wide in any::<bool>(), before in 0..3usize,
    ) {
        let pack = map();
        let output = format!("wake_{seed}");
        let draft = format!("draft_{seed}");
        let prefix = match before {
            0 => format!("{SOURCE} | "),
            1 => format!("{SOURCE} | harbor_dock=* | "),
            _ => format!("{SOURCE} | harbor_dock=* | harbor_berth=* | "),
        };
        for (name, body, field) in [
            ("eval", format!("{output}=5"), output.as_str()),
            ("extend", format!("{draft}=7, {output}=5"), output.as_str()),
            ("rename", format!("harbor_depth as {output}"), output.as_str()),
            ("lookup", format!("bins.csv harbor_depth OUTPUT {output}"), output.as_str()),
            ("rex", format!(r#"field=harbor_berth "(?<{output}>.+)""#), output.as_str()),
            ("stats", format!("count as {output} by harbor_dock"), output.as_str()),
            ("stats", "count by harbor_dock".into(), "_count"),
            ("summarize", format!("{output}=count() by harbor_dock"), output.as_str()),
            ("top", "10 harbor_dock".into(), "_count"),
            ("eval", "harbor_depth=5".into(), "harbor_depth"),
        ] {
            let command = borrowed(name, &body, uppercase, wide);
            let later = match form {
                0 => format!("{field}=5"),
                1 => format!("(harbor_dock=inner or {field}=5)"),
                2 => format!("in({field}, values=[5, 6])"),
                3 => format!("groupBy([{field}, harbor_dock], limit=max)"),
                4 => format!("table([{field}, harbor_dock], limit=max)"),
                5 => format!("sort({field}, limit=20)"),
                6 => format!("test({field} > 5)"),
                7 => format!("recorded := {field}"),
                _ => format!("case {{ {field}=5 | recorded := {field}; * }}"),
            };
            let query = format!("{prefix}{command} | {later}");
            let result = check(&query, Some(&pack));
            let step = prefix.len()..prefix.len() + command.len();
            let (_, replacement) = repair_at(&query, &result, &step)?;
            let repaired = format!("{prefix}{replacement} | {later}");
            let repaired_result = check(&repaired, Some(&pack));
            prop_assert!(
                !matches!(repaired_result.outcome, Outcome::Invalid | Outcome::Unsupported),
                "\nQ: {}\nQ': {}\nUnusable repair: {:?}", query, repaired, repaired_result.diagnostics
            );
            for read in [field, "harbor_dock"] {
                prop_assert!(
                    !reports_missing(&result, read, &(step.end + 3..query.len()))
                        || reports_missing(&repaired_result, read, &(prefix.len() + replacement.len() + 3..repaired.len())),
                    "\nQ: {}\nQ': {}\nNewly unmapped field: {}\nQ findings: {:?}\nQ' findings: {:?}",
                    query, repaired, read, result.diagnostics, repaired_result.diagnostics
                );
            }
        }
    }

    #[test]
    fn repaired_output_is_distinct_from_a_genuinely_unmapped_field(seed in 1u16..500) {
        let pack = map();
        let output = format!("wake_{seed}");
        let missing = format!("unknown_channel_{seed}");
        let command = format!("eval {output}=5");
        let query = format!("{SOURCE} | {command} | {output}=5 | {missing}=6");
        let result = check(&query, Some(&pack));
        let start = SOURCE.len() + 3;
        let end = start + command.len();
        let (_, replacement) = repair_at(&query, &result, &(start..end))?;
        let repaired = format!("{SOURCE} | {replacement} | {output}=5 | {missing}=6");
        let repaired_result = check(&repaired, Some(&pack));
        for (text, analysis) in [(&query, &result), (&repaired, &repaired_result)] {
            let last = text.len() - missing.len() - "=6".len()..text.len();
            prop_assert!(reports_missing(analysis, &missing, &last), "{}: {:?}", text, analysis.diagnostics);
        }
        prop_assert!(
            !reports_missing(&result, &output, &(end + 3..query.len())),
            "\nQ: {}\nQ': {}\n{} was reported alongside {}: {:?}",
            query, repaired, output, missing, result.diagnostics
        );
    }

    #[test]
    fn genuinely_unmapped_fields_keep_their_findings(seed in 1u16..500, both in any::<bool>()) {
        let pack = map();
        let before = format!("unknown_beacon_{seed}");
        let after = format!("unknown_compass_{seed}");
        let command = format!("eval {before}=5");
        for (earlier, later) in [(true, false), (false, true), (true, both)] {
            let prefix = if earlier { format!("{SOURCE} | {before}=7 | ") } else { format!("{SOURCE} | ") };
            let mut query = format!("{prefix}{command}");
            let end = query.len();
            if later {
                query.push_str(&format!(" | {after}=9"));
            }
            let result = check(&query, Some(&pack));
            repair_at(&query, &result, &(prefix.len()..end))?;
            if earlier {
                prop_assert!(reports_missing(&result, &before, &(SOURCE.len() + 3..prefix.len() - 3)), "{}: {:?}", query, result.diagnostics);
            }
            if later {
                prop_assert!(reports_missing(&result, &after, &(end + 3..query.len())), "{}: {:?}", query, result.diagnostics);
            }
        }
    }

    #[test]
    fn pasted_filter_commands_still_constrain_and_read_fields(
        seed in 1u16..500, uppercase in any::<bool>(), wide in any::<bool>(),
    ) {
        let pack = map();
        let field = format!("unknown_tide_{seed}");
        for name in ["where", "search", "filter", "having"] {
            let command = borrowed(name, &format!(r#"harbor_dock="inner" and {field}=*"#), uppercase, wide);
            let query = format!(r#"{SOURCE} | {command} | harbor_dock="outer""#);
            let end = SOURCE.len() + 3 + command.len();
            let result = check(&query, Some(&pack));
            repair_at(&query, &result, &(SOURCE.len() + 3..end))?;
            prop_assert!(reports_missing(&result, &field, &(SOURCE.len() + 3..end)), "{}: {:?}", query, result.diagnostics);
            prop_assert!(
                result.diagnostics.iter().any(|finding| finding.code == CONTRADICTION && within(finding, &(end + 3..query.len()))),
                "{}: {:?}", query, result.diagnostics
            );
        }
    }

    #[test]
    fn accepting_a_command_restores_its_filter_and_grounding_effects(
        seed in 1u16..500, value in 2u16..50, uppercase in any::<bool>(), wide in any::<bool>(),
    ) {
        let pack = map();
        let field = format!("unknown_draft_{seed}");
        for name in ["eval", "extend"] {
            let command = borrowed(name, &format!("{field}={value}"), uppercase, wide);
            let other = value + 4;
            let query = format!("{SOURCE} | {command} | {field}>{other}");
            let command_end = SOURCE.len() + 3 + command.len();
            let result = check(&query, Some(&pack));
            let step = SOURCE.len() + 3..command_end;
            let (warning, _) = repair_at(&query, &result, &step)?;
            prop_assert_eq!(&warning.severity, &Severity::Warning);
            let accepted = format!("{query}\n// cqlmatic accept {}: the events contain this command text", warning.code);
            let result = check(&accepted, Some(&pack));
            let later = command_end + 3..query.len();
            prop_assert!(
                result.diagnostics.iter().any(|d| d.code == warning.code && d.severity == Severity::Info && within(d, &step)),
                "{}: {:?}", accepted, result.diagnostics
            );
            prop_assert!(
                result.diagnostics.iter().any(|finding| finding.code == CONTRADICTION && within(finding, &later)),
                "{}: {:?}", accepted, result.diagnostics
            );
            prop_assert!(reports_missing(&result, &field, &later), "{}: {:?}", accepted, result.diagnostics);
        }

        let body = format!(r#"field=harbor_berth "(?<{field}>.+)""#);
        let command = borrowed("rex", &body, uppercase, wide);
        let query = format!("{SOURCE} | {command} | {field}=5");
        let command_end = SOURCE.len() + 3 + command.len();
        let result = check(&query, Some(&pack));
        let (warning, _) = repair_at(&query, &result, &(SOURCE.len() + 3..command_end))?;
        prop_assert_eq!(&warning.severity, &Severity::Warning);
        let accepted = format!("{query}\n// cqlmatic accept {}: the events contain this command text", warning.code);
        let result = check(&accepted, Some(&pack));
        prop_assert!(
            reports_missing(&result, &field, &(command_end + 3..query.len())),
            "{}: {:?}", accepted, result.diagnostics
        );
    }
}

#[test]
fn an_assignment_changes_only_its_targets() {
    for (later, code) in [
        ("host.name=beta", CONTRADICTION),
        ("(host.name=beta or user.name=charlie)", INEFFECTIVE_OR),
    ] {
        let query = format!("host.name=alpha | eval score=5 | {later}");
        let result = check(&query, None);
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let pack = map();
    for (command, missing) in [
        ("eval score=5", "_count"),
        ("extend score=5", "count_"),
        (r#"eval phase="quay""#, "quay"),
        ("eval score=5 /* berth */", "berth"),
    ] {
        let query = format!("{SOURCE} | {command} | {missing}=*");
        let result = check(&query, Some(&pack));
        assert!(
            reports_missing(
                &result,
                missing,
                &(query.len() - missing.len() - 2..query.len())
            ),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}
