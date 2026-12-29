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
fn alternatives_keep_their_stars_and_their_place() {
    for (original, fixed) in [
        (r#"label="owl*|newt*""#, "label=/^(?:owl.*|newt.*)$/"),
        (r#"label="*owl*|*newt*""#, "label=/owl|newt/"),
        (r#""*owl*|*newt*""#, "/owl|newt/"),
        (r#"label like "owl|newt""#, "label=/owl|newt/"),
        (r#"label like "owl*|newt*""#, "label=/owl.*|newt.*/"),
        (
            r#"text:contains(label, substring="owl|newt")"#,
            "label=/owl|newt/",
        ),
        (
            r#"text:startsWith(label, substring="owl|newt")"#,
            "label=/^(?:owl|newt)/",
        ),
        (
            r#"text:endsWith(label, substring="owl|newt")"#,
            "label=/(?:owl|newt)$/",
        ),
    ] {
        warns(original, "CQL_PATTERN_AS_TEXT", &format!("write {fixed}."));
        ready(fixed);
    }
}

#[test]
fn a_pipe_in_a_command_or_in_flags_is_information() {
    for query in [
        r#"CommandLine="*curl*|*bash*""#,
        r#"CommandLine!="*curl*|*bash*""#,
        r#"process.command_line like "*curl*|*sh*""#,
        r#"in(cmdline, values=["*curl*|*bash*", "*wget*|*sh*"])"#,
        r#"wildcard(field=ScriptBlockText, pattern="*iwr*|*iex*", ignoreCase=true)"#,
        r#"tcpFlags="SYN|ACK""#,
        r#"in(process.clone_flags, values=["CLONE_NEWNS|CLONE_NEWPID"])"#,
    ] {
        ready(query);
        assert!(
            check(query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_PATTERN_AS_TEXT"
                    && d.severity == Severity::Info
                    && d.message.contains("To match any one of them, write ")),
            "{query}"
        );
    }
    for (original, fixed) in [
        (
            r#"CommandLine="curl|bash""#,
            "CommandLine=/^(?:curl|bash)$/",
        ),
        (
            r#"in(CommandLine, values=["*curl*|*bash*", "curl|bash"])"#,
            "CommandLine=/curl|bash/ or CommandLine=/^(?:curl|bash)$/",
        ),
        (
            r#"text:contains(CommandLine, substring="*curl*|*bash*")"#,
            "CommandLine=/curl|bash/",
        ),
        (r#"description="*curl*|*bash*""#, "description=/curl|bash/"),
        // An anchor or an inline flag shows a regex, whatever the field holds.
        (r#"tcpFlags="^SYN|ACK$""#, "tcpFlags=/^SYN|ACK$/"),
        (
            r#"in(tcpFlags, values=["(?i)SYN|ACK"])"#,
            "tcpFlags=/SYN|ACK/i",
        ),
        (
            r#"CommandLine=".*curl.*|.*bash.*""#,
            "CommandLine=/.*curl.*|.*bash.*/",
        ),
    ] {
        warns(original, "CQL_PATTERN_AS_TEXT", &format!("write {fixed}."));
    }
}

#[test]
fn pipes_that_belong_to_the_text_stay_quiet() {
    for query in [
        r#"line="*|owl|*""#,
        r#""*|owl|*""#,
        r#"in(line, values=["*|owl|*", "*|newt|*"])"#,
        r#"groupBy(bird, function=collect(tree, separator="|")) | tree="oak|elm""#,
        r#"bitfield:extractFlagsAsString(field=mask, flagNames=[[0, FIN], [1, SYN]], separator="|", as=set) | set="FIN|SYN""#,
    ] {
        ready(query);
    }
    let pair = r#"pair := format("%s|%s", field=[bird, tree]) | "#;
    for rest in [
        r#"pair!="owl|oak""#,
        r#"pair="owl.*|oak.*""#,
        r#"!in(pair, values=["owl|oak", "newt|elm"])"#,
        r#"groupBy(pair, limit=max) | test(pair == "owl|oak")"#,
        r#"key := lower(pair) | key="owl|oak""#,
        r#"key := if(size > 1, then=pair, else="none") | key="owl|oak""#,
        r#"coalesce([pair, bird], as=key) | key="owl|oak""#,
        r#"default(field=pair, value="none") | pair="owl|oak""#,
        r#"rename(pair, as=key) | key="owl|oak""#,
        r#"rename([[pair, key], [bird, name]]) | key="owl|oak""#,
        r#"case { pair="owl|oak" | seen := true; * }"#,
        r#"groupBy(bird, function=[{pair="owl|oak" | count()}])"#,
        r#"groupBy(bird, function=[count(), collect(pair)]) | pair="owl|oak""#,
        r#"join({#type=seen | pair := concat([bird, tree])}, field=pair, include=[pair]) | pair="owl|oak""#,
        r#"match(file="pairs.csv", field=pair, include=[pair, size]) | pair="owl|oak""#,
        r#"regex("(?<key>.+)", field=pair) | key="owl|oak""#,
        r#"pair=/^(?<key>.+)$/ | key="owl|oak""#,
        r#"line := concat([pair, size]) | key := splitString(line, by=" ", index=0) | key="owl|oak""#,
    ] {
        ready(&format!("{pair}{rest}"));
    }
    for rest in [
        r#"key=lower(bird)) | pair="owl|oak""#,
        r#"key=lower(pair)) | key="owl|oak""#,
        r#"key=pair) | key="owl|oak""#,
    ] {
        ready(&format!(
            r#"eval(pair=format("%s|%s", field=[bird, tree]), {rest}"#
        ));
    }
}

#[test]
fn pipes_between_numeric_and_text_parts_are_informational() {
    for query in [
        r#"build="marked|7""#,
        r#"build="7|Acme|edge""#,
        r#"build!="7|edge|9""#,
        r#"in(build, values=["marked|7"])"#,
        r#"test(build == "marked|7")"#,
        r#"text:contains(build, substring="marked|7")"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_PATTERN_AS_TEXT"
                    && d.severity == Severity::Info
                    && d.message.contains("a pipe between its parts")),
            "{query}: {result:?}"
        );
    }
    for (query, hint) in [
        (r#"build="oak|pine""#, "build=/^(?:oak|pine)$/"),
        (r#"build="97|85""#, "build=/^(?:97|85)$/"),
        (
            r#"build="owl.exe|newt.exe""#,
            r"build=/^(?:owl\.exe|newt\.exe)$/",
        ),
        (r#"build="^edge|7$""#, "build=/^edge|7$/"),
        (
            r#"in(build, values=["marked|7","oak|pine"])"#,
            r#"build="marked|7" or build=/^(?:oak|pine)$/"#,
        ),
    ] {
        warns(query, "CQL_PATTERN_AS_TEXT", hint);
    }
}

#[test]
fn query_written_pipes_are_literal_in_raw_events_and_top_labels() {
    for query in [
        r#"createEvents(["owl|pine"]) | parseCsv(columns=[bird,tree], delimiter="|") | @rawstring="owl|pine""#,
        r#"top(bird, rest="owl|pine", limit=1) | bird="owl|pine""#,
        r#"pair := format("%s|%s", field=[bird, tree]) | pair="owl|pine""#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_PATTERN_AS_TEXT"),
            "{query}: {result:?}"
        );
    }
    warns(
        r#"createEvents(["oak|pine"]) | note := "oak" | note="owl|pine""#,
        "CQL_PATTERN_AS_TEXT",
        "note=/^(?:owl|pine)$/",
    );
    warns(
        r#"top(bird, rest="owl|pine", limit=1) | _count="owl|pine""#,
        "CQL_PATTERN_AS_TEXT",
        "_count=/^(?:owl|pine)$/",
    );
}

#[test]
fn a_pipe_of_the_query_counts_only_for_the_field_that_gets_it() {
    let pair = r#"pair := format("%s|%s", field=[bird, tree]) | "#;
    for rest in [
        r#"bird="owl|newt""#,
        r#"bird := lower(bird) | bird="owl|newt""#,
        r#"bird := splitString(pair, by="\\|", index=0) | bird="owl|newt""#,
        r#"regex("^(?<bird>[^|]+)", field=pair) | bird="owl|newt""#,
        r#"pair=/^(?<bird>.+)\|/ | bird="owl|newt""#,
        r#"bird := replace("\\|", with=" ", field=pair) | bird="owl|newt""#,
        r#"parseCsv(pair, delimiter="|", columns=[bird, tree]) | bird="owl|newt""#,
        r#"rename([[pair, key], [name, bird]]) | bird="owl|newt""#,
        r#"groupBy(bird, function=collect(tree, separator="|")) | bird="owl|newt""#,
        r#"groupBy(bird, function=collect(pair)) | bird="owl|newt""#,
    ] {
        warns(
            &format!("{pair}{rest}"),
            "CQL_PATTERN_AS_TEXT",
            "bird=/^(?:owl|newt)$/",
        );
    }
    warns(
        &format!(r#"{pair}pair := lower(bird) | pair="owl|newt""#),
        "CQL_PATTERN_AS_TEXT",
        "pair=/^(?:owl|newt)$/",
    );
    // Each assignment of eval() has its own text.
    warns(
        r#"eval(pair=format("%s|%s", field=[bird, tree]), key=lower(bird)) | key="owl|newt""#,
        "CQL_PATTERN_AS_TEXT",
        "key=/^(?:owl|newt)$/",
    );
    // An anchor or an inline flag shows a regex, whoever wrote the pipe.
    for (rest, form) in [
        (r#"pair="^owl|newt$""#, "pair=/^owl|newt$/"),
        (r#"pair="(?i)owl|newt""#, "pair=/owl|newt/i"),
        (r#"pair=".*owl|newt.*""#, "pair=/.*owl|newt.*/"),
        (r#"in(pair, values=["^owl|newt$"])"#, "pair=/^owl|newt$/"),
        (r#"test(pair == "^owl|newt$")"#, "pair=/^owl|newt$/"),
    ] {
        warns(&format!("{pair}{rest}"), "CQL_PATTERN_AS_TEXT", form);
    }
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
        r"C:\Users\alex\.ssh",
        r"*\alex\.aws*",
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
    warns(
        r#"text:contains(label, substring="* -enc *")"#,
        "CQL_EXPRESSION_WILDCARD",
        r#"substring=" -enc ""#,
    );
    ready(r#"text:contains(label, substring="*")"#);
    ready(r#"test(label == "*owl*")"#);
    for query in [
        r#"text:contains(label, substring="s3:*")"#,
        r#"text:endsWith(label, substring=":*")"#,
        r#"text:contains(label, substring="select *")"#,
        r#"text:contains(label, substring="rm -rf /*")"#,
        r#"text:contains(label, substring="*/5 * * * *")"#,
    ] {
        ready(query);
        assert!(
            check(query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_EXPRESSION_WILDCARD" && d.severity == Severity::Info),
            "{query}"
        );
    }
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
