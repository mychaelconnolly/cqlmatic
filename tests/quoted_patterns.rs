use cqlmatic::{app, contracts::*};
use serde_json::json;

fn check(query: &str) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context::default(),
        },
        None,
    )
}

fn warns(query: &str, code: &str, advice: &str) {
    let result = check(query);
    assert_eq!(
        result.outcome,
        Outcome::NeedsFix,
        "{query}: {:?}",
        result.diagnostics
    );
    let warnings: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| app::is_unanswered_blocking(d))
        .collect();
    assert_eq!(warnings.len(), 1, "{query}: {warnings:?}");
    assert_eq!(warnings[0].code, code, "{query}: {warnings:?}");
    assert!(
        warnings[0].message.contains(advice),
        "{query}: {warnings:?}"
    );
}

fn ready(query: &str) {
    let result = check(query);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{query}: {:?}",
        result.diagnostics
    );
}

#[test]
fn filter_regex_signs_produce_ready_local_replacements() {
    for (original, fixed) in [
        (r#"message=".*owl.*""#, r#"message=/owl/"#),
        (r#"message=".*owl""#, r#"message=/.*owl/"#),
        (r#"message="^owl.*""#, r#"message=/^owl.*/"#),
        (
            r#"message="owl.*blue.*treat""#,
            r#"message=/owl.*blue.*treat/"#,
        ),
        (r#"message!="(?i)owl""#, r#"message!=/owl/i"#),
        (
            r#"label="owl.exe|newt.exe""#,
            r"label=/^(?:owl\.exe|newt\.exe)$/",
        ),
        (r#"label="1001|1004""#, r"label=/^(?:1001|1004)$/"),
        (r#"label="owl\.exe""#, r"label=/owl\.exe/"),
        (r#"label="owl\\.exe""#, r"label=/owl\.exe/"),
        (r#"label like "(?i)owl""#, r#"label=/owl/i"#),
        (
            r#"in(label, values=["^slow","owl.exe|newt.exe"])"#,
            r"label=/^slow/ or label=/^(?:owl\.exe|newt\.exe)$/",
        ),
        (
            r#"not in(label, values=["^slow","fast"])"#,
            r#"label!=/^slow/ label!="fast""#,
        ),
        (
            r#"wildcard(".*owl.*", field=label, ignoreCase=true)"#,
            r#"label=/owl/i"#,
        ),
        (r#"test(label == ".*owl.*")"#, r#"label=/owl/"#),
        (
            r#"text:contains(label, substring="(?i)owl")"#,
            r#"label=/owl/i"#,
        ),
        (
            r#"text:startsWith(label, substring="^owl")"#,
            r#"label=/^owl/"#,
        ),
        (
            r#"text:endsWith(label, substring="owl\.exe")"#,
            r#"label=/owl\.exe/"#,
        ),
    ] {
        warns(original, "CQL_PATTERN_AS_TEXT", fixed);
        ready(fixed);
    }
    warns(
        r#"label="(?bad""#,
        "CQL_PATTERN_AS_TEXT",
        "Use a /…/ regex literal",
    );
}

#[test]
fn free_text_regex_signs_and_branch_filters() {
    for (original, fixed) in [
        (r#""^owl""#, r"/^owl/"),
        (r#""(?i)owl""#, r"/owl/i"),
        (r#""owl.exe|newt.exe""#, r"/owl\.exe|newt\.exe/"),
        (r#""owl\.exe""#, r"/owl\.exe/"),
    ] {
        warns(original, "CQL_PATTERN_AS_TEXT", fixed);
        ready(fixed);
    }
    warns(
        r#""(?i)""#,
        "CQL_PATTERN_AS_TEXT",
        "Use a /…/ regex literal",
    );
    for query in [
        r#"case { label="^owl"; * }"#,
        r#"kind match { "bird" => label="^owl"; * => * }"#,
        r#"defineTable({label="^owl" | select([label])}, name="labels", include=[label]) | readFile("labels")"#,
    ] {
        warns(query, "CQL_PATTERN_AS_TEXT", "label=/^owl/");
    }
    ready(r#"" .*owl.* ""#);
    ready(r#"".*owl.*""#);
    ready("label=^owl");
    ready(r#"shown := (label == "^owl")"#);
    let late = check(r#"count() | "^owl""#);
    assert_eq!(late.outcome, Outcome::Invalid);
    assert!(
        !late
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_PATTERN_AS_TEXT")
    );
}

#[test]
fn regex_intent_takes_priority_over_impossible_day_name_text() {
    for input in [
        r#"day="Monday|Tuesday""#,
        r#"in(day, values=["Monday|Tuesday"])"#,
        r#"test(day == "Monday|Tuesday")"#,
        r#"case { day="Monday|Tuesday"; * }"#,
    ] {
        let query = format!("time:dayOfWeekName(as=day) | {input}");
        warns(&query, "CQL_PATTERN_AS_TEXT", "day=/^(?:Monday|Tuesday)$/");
    }
    warns(
        "time:dayOfWeekName(as=day) | day=^Monday",
        "CQL_TEXT_NEVER_WRITTEN",
        "never writes",
    );
    let mixed = check(r#"time:dayOfWeekName(as=day) | in(day, values=["Monday|Tuesday", "Weds"])"#);
    assert!(mixed.diagnostics.iter().any(|d| {
        d.code == "CQL_TEXT_NEVER_WRITTEN" && d.message.contains("never writes \"Weds\"")
    }));
    ready("time:dayOfWeekName(as=day) | day=/^(?:Monday|Tuesday)$/");
}

#[test]
fn globs_paths_and_other_argument_roles_stay_quiet() {
    for glob in [
        "10.*",
        "10.*.*",
        "www.*",
        "owl.*",
        "*.exe",
        "*$",
        "admin$",
        r"*\.ssh*",
        r"C:\Users\*",
        "^",
        "|",
        "owl | newt",
        "owl| newt",
        "%TEMP%",
    ] {
        ready(&format!("label={}", serde_json::to_string(glob).unwrap()));
    }
    for query in [
        r#"label = /.*owl.*/"#,
        r#"regex("^owl", field=label)"#,
        r#"wildcard("(?<name>*)", field=label)"#,
        r#"replace("(owl|newt)", with="^just_text", field=label)"#,
        r#"array:regex("tags[]", regex="(?i)owl")"#,
        r#"splitString(label, by="\\.")"#,
        r#"format("^(%s)", field=label)"#,
        r#"clock := formatTime("%H:%M", field=@timestamp)"#,
        r#"label = owl // "^owl""#,
        r#"count("owl|newt")"#,
    ] {
        ready(query);
    }
    let borrowed = check(r#"rex field=label "(?<prefix>\w+)""#);
    assert!(
        borrowed
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_BARE_COMMAND_WORD")
    );
    assert!(
        !borrowed
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_PATTERN_AS_TEXT")
    );
    let lookup = check(r#"match(file="owl|newt.csv", field=label)"#);
    assert!(
        !lookup
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_PATTERN_AS_TEXT")
    );
}

#[test]
fn exact_substring_functions_explain_stars() {
    for (original, fixed) in [
        (
            r#"text:contains(label, substring="*bc*")"#,
            r#"text:contains(label, substring="bc")"#,
        ),
        (
            r#"text:startsWith(label, substring="ab*")"#,
            r#"text:startsWith(label, substring="ab")"#,
        ),
        (
            r#"text:endsWith(label, substring="*.exe")"#,
            r#"text:endsWith(label, substring=".exe")"#,
        ),
    ] {
        let hint = fixed[fixed.find("substring=").unwrap()..].trim_end_matches(')');
        warns(original, "CQL_EXPRESSION_WILDCARD", hint);
        ready(fixed);
    }
    warns(
        r#"text:startsWith(label, substring="*a*b")"#,
        "CQL_EXPRESSION_WILDCARD",
        r#"wildcard(field=label, pattern="*a*b")"#,
    );
    ready(r#"text:contains(label, substring="*")"#);
    ready(r#"test(label == "*owl*")"#);
}

#[test]
fn previously_written_fields_in_literal_slots_get_specific_remedies() {
    let prefix = "chosen := lower(label) | ";
    for (original, fixed) in [
        ("in(key, values=[chosen])", "test(key == chosen)"),
        (
            r#"array:contains("tags[]", value=chosen)"#,
            r#"array:exists("tags[]", var=item, condition={test(item == chosen)})"#,
        ),
        (
            "default(field=key, value=chosen)",
            "key := coalesce([key, chosen], ignoreEmpty=false)",
        ),
    ] {
        warns(
            &format!("{prefix}{original}"),
            "CQL_FIELD_COMPARE_LITERAL",
            fixed,
        );
        ready(&format!("{prefix}{fixed}"));
        ready(original);
    }
    for (query, advice) in [
        (
            r#"createEvents(["{\"tags\":[\"red\",\"blue\"],\"picked\":\"blue\"}"]) | parseJson() | in(picked, values=[tags[1]])"#,
            "test(picked == tags[1])",
        ),
        (
            r#"createEvents(["{\"tags\":[\"red\",\"blue\"],\"picked\":\"blue\"}"]) | parseJson() | array:contains("tags[]", value=picked)"#,
            r#"array:exists("tags[]", var=item, condition={test(item == picked)})"#,
        ),
    ] {
        warns(query, "CQL_FIELD_COMPARE_LITERAL", advice);
    }
    ready(r#"chosen := lower(label) | in(key,values=["chosen"])"#);
    ready("chosen := lower(label) | drop(chosen) | in(key,values=[chosen])");
    ready("chosen := lower(label) | select(key) | in(key,values=[chosen])");
    ready("chosen := lower(label) | join({in(key, values=[chosen]) | groupBy(key)}, field=key)");
}

#[test]
fn generated_calls_check_quoted_patterns_too() {
    let result = app::generate(
        serde_json::from_value(json!({
            "schema_version": 1,
            "input": {"mode": "plan", "plan": {"source": {}, "steps": [{
                "op": "call", "function": "wildcard", "args": [
                    {"name": "pattern", "value": {"kind": "literal", "value": ".*owl.*"}},
                    {"name": "field", "value": {"kind": "field", "name": "label"}}
                ]
            }]}}
        }))
        .unwrap(),
        None,
    );
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_PATTERN_AS_TEXT" && d.message.contains("label=/owl/"))
    );
}

#[test]
fn generated_literal_filters_keep_the_explicit_matching_mode() {
    let result = app::generate(
        serde_json::from_value(json!({
            "schema_version": 1,
            "input": {"mode": "plan", "plan": {
                "source": {},
                "filters": [{"op": "eq", "field": "label", "value": "^owl"}]
            }}
        }))
        .unwrap(),
        None,
    );
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(result.query.unwrap().contains(r#"label = "^owl""#));
}
