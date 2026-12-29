#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Outcome, Severity},
};

const NOTES: [(&str, &[&str]); 10] = [
    ("kind=conn | groupBy([src])", &["CQL_GROUPBY_LIMIT"]),
    (
        "kind=a | join({kind=b}, field=k, key=k)",
        &["CQL_JOIN_COST"],
    ),
    (
        "kind=a | groupBy([k], limit=max) | join({kind=b}, field=k, key=k)",
        &["CQL_JOIN_COST", "CQL_JOIN_AFTER_AGGREGATE"],
    ),
    (
        "kind=a | count(field=user, distinct=true)",
        &["CQL_APPROXIMATE_DISTINCT"],
    ),
    (
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, within=5m)",
        &["CQL_CORRELATION_CAPABILITY"],
    ),
    ("* | regex(\"needle\")", &["CQL_RAW_SCAN_COST"]),
    (
        "kind=a | match(file=\"hosts.csv\", field=host, column=host, strict=true)",
        &["CQL_LOOKUP_COMPLETENESS", "CQL_TARGET_REQUIREMENT"],
    ),
    (
        "kind=conn | bucket(span=1h, function=count())",
        &["CQL_TIME_BUCKET_LIMIT"],
    ),
    (
        "kind=a | groupBy([k], function=collect([v]), limit=max)",
        &["CQL_COLLECT_LIMIT"],
    ),
    ("kind=a | split(items)", &["CQL_SPLIT_SHAPE"]),
];

fn check(query: &str) -> Analysis {
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context::default(),
        },
        None,
    )
}

#[test]
fn distinct_count_notes_explain_case_sensitive_values() {
    let result = check("count(field=user, distinct=true)");
    assert_eq!(result.outcome, Outcome::Ready);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_APPROXIMATE_DISTINCT"
                && d.severity == Severity::Info
                && d.message.contains("letter case")
                && d.message.contains("lower()")),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn notes_about_how_a_function_behaves_are_informational() {
    for (query, codes) in NOTES {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        for code in codes {
            let severities: Vec<_> = result
                .diagnostics
                .iter()
                .filter(|d| d.code == *code)
                .map(|d| d.severity.clone())
                .collect();
            assert!(!severities.is_empty(), "{query}: no {code}");
            assert!(
                severities.iter().all(|s| *s == Severity::Info),
                "{query}: {code} is {severities:?}"
            );
        }
        assert_eq!(
            result.exit_code(true),
            0,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn fail_on_warning_ignores_notes_and_still_fails_on_a_warning() {
    // A saved inventory adds its own warnings about these invented fields.
    let data = std::env::temp_dir().join(format!(
        "cqlmatic-informational-notes-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&data).unwrap();
    for (query, flag, expected, outcome) in [
        (
            "kind=a | join({kind=b}, field=k, key=k)",
            true,
            0,
            Outcome::Ready,
        ),
        (
            "kind=a | percentile(k, percentiles=[50])",
            false,
            0,
            Outcome::Ready,
        ),
        (
            "kind=a | percentile(k, percentiles=[50])",
            true,
            1,
            Outcome::Ready,
        ),
        // A blocking warning fails the check without the flag.
        (
            "kind=a | groupBy([k], limit=max) | sort(_count) | head(3)",
            false,
            1,
            Outcome::NeedsFix,
        ),
    ] {
        let mut command = cli_support::command_in(&data);
        command.args(["check", query, "--json"]);
        if flag {
            command.arg("--fail-on-warning");
        }
        let output = command.output().unwrap();
        let result: Analysis = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result.outcome, outcome, "{query}");
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{query} with flag {flag}: {:?}",
            result.diagnostics
        );
    }
    std::fs::remove_dir_all(&data).unwrap();
}

#[test]
fn explicit_search_targets_need_an_existing_repository_or_view() {
    for (query, function) in [
        (
            r#"join({label=*}, field=label, repo="synthetic_repo")"#,
            "join()",
        ),
        (
            r#"join({label=*}, field=label, view=synthetic_repo)"#,
            "join()",
        ),
        (
            r#"defineTable(query={select(label)}, view="synthetic_repo", name=local, include=[label]) | readFile(local)"#,
            "defineTable()",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TARGET_REQUIREMENT"
                    && d.severity == Severity::Info
                    && d.message.contains(function)
                    && d.message.contains("synthetic_repo")
                    && d.message.contains("existing repository or view")),
            "{query}: {result:?}"
        );
    }
    for query in [
        "join({label=*}, field=label)",
        "join({label=*}, field=label, view=?place)",
        r#"join({label=*}, field=label, repo=?{place="synthetic_repo"})"#,
        "defineTable(query={select(label)}, name=local, include=[label]) | readFile(local)",
    ] {
        let result = check(query);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TARGET_REQUIREMENT"
                    && d.message.contains("existing repository or view")),
            "{query}: {result:?}"
        );
    }
}
