#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Outcome, Severity},
};

const NOTES: [(&str, &[&str]); 11] = [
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
    (
        "kind=a | parseUrl(link) | groupBy(link.host, limit=max)",
        &["CQL_URL_WITHOUT_SCHEME"],
    ),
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
fn parse_url_names_the_call_that_also_reads_addresses_without_a_scheme() {
    let note = |query: &str| {
        check(query)
            .diagnostics
            .into_iter()
            .find(|d| d.code == "CQL_URL_WITHOUT_SCHEME")
            .map(|d| d.message)
    };
    for (query, call) in [
        (
            "parseUrl(link) | groupBy(link.host, limit=max)",
            r#"parseUri(link, defaultBase="http://")"#,
        ),
        (
            "parseUrl(field=link, as=u) | u.port=443 | count()",
            r#"parseUri(link, defaultBase="http://", prefix=u)"#,
        ),
        (
            "parseUrl() | table([url.host], limit=max)",
            r#"parseUri(url, defaultBase="http://")"#,
        ),
    ] {
        let said = note(query).unwrap_or_else(|| panic!("{query}: no note"));
        assert!(
            said.ends_with(&format!(" {call} reads both forms.")),
            "{said}"
        );
        // The named call takes the place of the first one.
        let end = query.find(')').unwrap() + 1;
        let repaired = check(&format!("{call}{}", &query[end..]));
        assert_eq!(repaired.outcome, Outcome::Ready, "{call}: {repaired:?}");
        assert!(
            !repaired
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_URL_WITHOUT_SCHEME"),
            "{call}"
        );
    }
    // The named call would lose the parameter.
    let said = note("parseUrl(field=?{uri=link}, as=u) | u.port=443 | count()").unwrap();
    assert!(
        said.ends_with(r#" parseUri() with defaultBase="http://" reads both forms."#),
        "{said}"
    );
    for query in [
        "parseUrl(link) | groupBy(link.path, limit=max)",
        "parseUrl(link, as=u) | groupBy(link.host, limit=max)",
        r#"parseUri(link, defaultBase="http://") | groupBy(link.host, limit=max)"#,
    ] {
        assert_eq!(note(query), None, "{query}");
    }
}

#[test]
fn notes_on_joined_sources_say_that_keys_match_only_in_the_same_letter_case() {
    let remark = |query: &str, code: &str| {
        let result = check(query);
        let said: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == code)
            .map(|d| d.message.as_str())
            .collect();
        assert!(!said.is_empty(), "{query}: {:?}", result.diagnostics);
        said.iter()
            .find_map(|said| said.split_once(" Keys match only in the same letter case. "))
            .map(|(_, advice)| advice.to_owned())
    };
    let both =
        "If the two sides may write a host or user name differently, compare lower() of both.";
    for (query, code, advice) in [
        (
            "kind=a | join({kind=b}, field=host.name)",
            "CQL_JOIN_COST",
            both,
        ),
        (
            "kind=a | join({kind=b}, field=[id], key=[UserName])",
            "CQL_JOIN_COST",
            both,
        ),
        (
            "correlate(a: {kind=a} include: [host.name], b: {kind=b | host.name <=> a.host.name} include: [host.name], within=5m)",
            "CQL_CORRELATION_CAPABILITY",
            both,
        ),
        // Only the other side of the link names a host.
        (
            "correlate(a: {kind=a} include: [host.name], b: {kind=b | source <=> a.host.name} include: [source], within=5m)",
            "CQL_CORRELATION_CAPABILITY",
            both,
        ),
        (
            "correlate(a: {kind=a} include: *, b: {kind=b} include: *, within=5m, globalConstraints=[user.name])",
            "CQL_CORRELATION_CAPABILITY",
            both,
        ),
        (
            r#"kind=a | match(file="hosts.csv", field=host.name, column=host)"#,
            "CQL_LOOKUP_COMPLETENESS",
            "If the two sides may write a host or user name differently, set ignoreCase=true.",
        ),
    ] {
        assert_eq!(remark(query, code).as_deref(), Some(advice), "{query}");
    }
    for (query, code) in [
        // Addresses and identifiers have one written form.
        ("kind=a | join({kind=b}, field=aid)", "CQL_JOIN_COST"),
        (
            "correlate(a: {kind=a} include: [aid], b: {kind=b | aid <=> a.aid} include: [aid], within=5m)",
            "CQL_CORRELATION_CAPABILITY",
        ),
        (
            r#"kind=a | match(file="ips.csv", field=source.ip, column=ip)"#,
            "CQL_LOOKUP_COMPLETENESS",
        ),
        // The query takes care of it already.
        (
            "kind=a | h := lower(host.name) | join({kind=b | h := lower(host.name)}, field=h)",
            "CQL_JOIN_COST",
        ),
        (
            "correlate(a: {kind=a | host := lower(host)} include: [host], b: {kind=b | host := lower(host) | host <=> a.host} include: [host], within=5m)",
            "CQL_CORRELATION_CAPABILITY",
        ),
        (
            r#"kind=a | match(file="hosts.csv", field=host.name, column=host, ignoreCase=true)"#,
            "CQL_LOOKUP_COMPLETENESS",
        ),
    ] {
        assert_eq!(remark(query, code), None, "{query}");
    }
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
