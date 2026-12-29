use cqlmatic::{
    app,
    contracts::{Acceptance, Analysis, CheckRequest, Context, Outcome, Severity},
};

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

fn repair(prefix: &str, borrowed: &str, suffix: &str, expected: &str) -> Result<(), String> {
    let query = format!("{prefix}{borrowed}{suffix}");
    let result = check(&query);
    let Some((code, form)) = result.diagnostics.iter().find_map(|diagnostic| {
        // A command repair must apply to the command, including its leading keyword.
        if borrowed.starts_with("where ")
            && diagnostic
                .span
                .as_ref()
                .is_none_or(|span| span.start != prefix.len())
        {
            return None;
        }
        let message = &diagnostic.message;
        let (_, form) = message
            .split_once(" Write ")
            .or_else(|| message.split_once(" write "))?;
        let form = form
            .strip_suffix(" To search for the words, put them in double quotes.")
            .unwrap_or(form)
            .strip_suffix('.')?;
        (form == expected).then_some((&diagnostic.code, form))
    }) else {
        return Err(format!(
            "{query}: expected {expected:?}, got {:?}",
            result.diagnostics
        ));
    };
    let rewritten = format!("{prefix}{form}{suffix}");
    let checked = check(&rewritten);
    if checked.validation.status != Acceptance::Accepted
        || checked.outcome != Outcome::Ready
        || checked
            .diagnostics
            .iter()
            .any(|diagnostic| &diagnostic.code == code)
    {
        return Err(format!("{query} -> {rewritten}: {:?}", checked.diagnostics));
    }
    Ok(())
}

fn check_repairs(cases: &[(&str, &str, &str, &str)]) {
    let failures: Vec<_> = cases
        .iter()
        .filter_map(|&(prefix, borrowed, suffix, expected)| {
            repair(prefix, borrowed, suffix, expected).err()
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn literal_text_repairs_keep_metacharacters_and_position() {
    check_repairs(&[
        ("", r#"cargo.contains("*")"#, "", r"cargo=/\*/i"),
        ("", r#"cargo.contains("a*b")"#, "", r"cargo=/a\*b/i"),
        ("", r#"cargo.startswith("a*b")"#, "", r"cargo=/\Aa\*b/i"),
        ("", r#"cargo.endswith("a*b")"#, "", r"cargo=/a\*b\z/i"),
        ("", r#"contains(cargo, "a*b")"#, "", r"cargo=/a\*b/i"),
        ("", r#"startswith(cargo, "*")"#, "", r"cargo=/\A\*/i"),
        ("", r#"endswith(cargo, "*")"#, "", r"cargo=/\*\z/i"),
        ("", r#"contains(cargo, "a/b*c")"#, "", r"cargo=/a\/b\*c/i"),
        ("", r#"contains(cargo, "a\\b*c")"#, "", r"cargo=/a\\b\*c/i"),
        ("", r#"cargo.contains("a?b")"#, "", r"cargo=/a\?b/i"),
        (
            "#type=freight | ",
            r#"where cargo contains "a*b""#,
            "",
            r"cargo=/a\*b/i",
        ),
        (
            "#type=freight | ",
            r#"where cargo startswith "a*b""#,
            "",
            r"cargo=/\Aa\*b/i",
        ),
        (
            "#type=freight | ",
            r#"where cargo endswith "a*b""#,
            "",
            r"cargo=/a\*b\z/i",
        ),
        ("", r#"!cargo.contains("a*b")"#, "", r"cargo!=/a\*b/i"),
        (
            "cargo=ready or ",
            r#"not cargo.endswith("a*b")"#,
            "",
            r"cargo!=/a\*b\z/i",
        ),
        (
            "#type=freight | ",
            r#"where contains(cargo, "a*b")"#,
            "",
            r"cargo=/a\*b/i",
        ),
        (
            "#type=freight | ",
            r#"where cargo.startswith("a*b")"#,
            "",
            r"cargo=/\Aa\*b/i",
        ),
        (
            "#type=freight | ",
            r#"where not cargo.endswith("a*b")"#,
            "",
            r"cargo!=/a\*b\z/i",
        ),
    ]);
}

#[test]
fn template_arguments_keep_their_own_braces() {
    check_repairs(&[
        (
            "out := ",
            r#"iff(cargo == "{1}", first, second)"#,
            "",
            r#"if(cargo == "{1}", then=first, else=second)"#,
        ),
        (
            "out := ",
            r#"iif(cargo == "{2}", "{0}", "{")"#,
            "",
            r#"if(cargo == "{2}", then="{0}", else="{")"#,
        ),
        (
            "out := ",
            r#"iff(cargo == "{", "{2}", "{1}")"#,
            "",
            r#"if(cargo == "{", then="{2}", else="{1}")"#,
        ),
        (
            "",
            r#"rlike(cargo, "[{]0[}]")"#,
            "",
            r#"regex("[{]0[}]", field=cargo)"#,
        ),
        (
            "",
            r#"inlist(cargo, ["{1}", "{0}", "{"])"#,
            "",
            r#"in(cargo, values=["{1}", "{0}", "{"])"#,
        ),
        (
            "",
            r#"zn("cargo{0}")"#,
            "",
            r#"default(field="cargo{0}", value="0")"#,
        ),
    ]);
}

#[test]
fn aggregate_repairs_keep_rows_and_result_names() {
    check_repairs(&[
        (
            "#type=freight | ",
            "bin _time span=5m",
            " | count()",
            "@timestamp := @timestamp - @timestamp % 300000",
        ),
        (
            "#type=freight | ",
            "bin span=2m _time",
            " | groupBy(_time, limit=max)",
            "@timestamp := @timestamp - @timestamp % 120000 | _time := @timestamp",
        ),
        ("", "list(cargo)", "", "collect(cargo)"),
        (
            "stats(function=[count(as=events), ",
            "list(cargo, as=loads)",
            "]) | loads=*",
            "{collect(cargo) | rename(field=cargo, as=loads)}",
        ),
        (
            "",
            "median(depth, as=middle)",
            " | middle>5",
            "percentile(depth, percentiles=[50], as=middle) | rename(middle_50, as=middle)",
        ),
        (
            "",
            "p95(depth, as=high)",
            " | high>5",
            "percentile(depth, percentiles=[95], as=high) | rename(high_95, as=high)",
        ),
        (
            "",
            "perc95(depth, as=high)",
            " | high>5",
            "percentile(depth, percentiles=[95], as=high) | rename(high_95, as=high)",
        ),
        (
            "stats(function=[count(as=events), ",
            "p95(depth, as=high)",
            "]) | high>5",
            "{percentile(depth, percentiles=[95], as=high) | rename(high_95, as=high)}",
        ),
        (
            "stats(function=[count(as=events), ",
            "perc95(depth, as=high)",
            "]) | high>5",
            "{percentile(depth, percentiles=[95], as=high) | rename(high_95, as=high)}",
        ),
        (
            "",
            r#"p95(depth, as="high-mark")"#,
            r#" | "high-mark">5"#,
            r#"percentile(depth, percentiles=[95], as="high-mark") | rename("high-mark_95", as="high-mark")"#,
        ),
        (
            "",
            r#""high-mark" := perc95(depth)"#,
            r#" | "high-mark">5"#,
            r#"percentile(depth, percentiles=[95], as="high-mark") | rename("high-mark_95", as="high-mark")"#,
        ),
    ]);
    for query in [
        "list(cargo)",
        "stats(function=[count(as=events), list(cargo, as=loads)])",
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("keeps each value once")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn levenshtein_repairs_name_a_limit_and_disable_transpositions() {
    check_repairs(&[
        (
            "delta := ",
            r#"levenshtein(cargo, "ba")"#,
            " | delta<=2",
            r#"text:editDistance(target=cargo, reference="ba", maxDistance=3, allowTranspositions=false)"#,
        ),
        (
            "",
            r#"levenshtein(cargo, "ba", as=delta)"#,
            " | delta<=2",
            r#"text:editDistance(target=cargo, reference="ba", maxDistance=3, allowTranspositions=false, as=delta)"#,
        ),
    ]);
    let checked = check(r#"levenshtein(cargo, "ba")"#);
    assert!(
        checked
            .diagnostics
            .iter()
            .any(|d| d.message.contains("distances above the limit")),
        "{:?}",
        checked.diagnostics
    );
}

#[test]
fn function_comparison_repairs_keep_boolean_context() {
    for (borrowed, guidance, rewrite) in [
        (
            "a=1 or size > length(label)",
            "a branch of case for each, as in case { a=1; test(size > length(label)) }.",
            "case { a=1; test(size > length(label)) }",
        ),
        (
            "size > length(label) OR cargo=ready",
            "a branch of case for each, as in case { a=1; test(size > length(label)) }.",
            "case { test(size > length(label)); cargo=ready }",
        ),
        (
            "cargo=ready and size > length(label)",
            "test(size > length(label)) as a step of its own, between pipes.",
            "cargo=ready | test(size > length(label))",
        ),
        (
            "a=1 or not (size > length(label))",
            "a branch of case for each, as in case { a=1; !test(size > length(label)) }.",
            "case { a=1; !test(size > length(label)) }",
        ),
        (
            "size > length(label)",
            "test(size > length(label)).",
            "test(size > length(label))",
        ),
    ] {
        let query = format!("#type=freight | {borrowed} | count()");
        let result = check(&query);
        let checked = check(&format!("#type=freight | {rewrite} | count()"));
        assert_eq!(checked.outcome, Outcome::Ready, "{rewrite}: {checked:?}");
        let messages: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_FILTER_GLUED_TEXT" || d.message.contains("test(size"))
            .collect();
        assert!(!messages.is_empty(), "{query}: {result:?}");
        for diagnostic in messages {
            assert!(
                diagnostic.message.contains(guidance),
                "{query}: {diagnostic:?}"
            );
            assert!(
                !checked
                    .diagnostics
                    .iter()
                    .any(|d| d.code == diagnostic.code),
                "{rewrite}: {checked:?}"
            );
        }
    }
}

fn says(message: &str, form: &str) -> bool {
    ["Write ", "write "]
        .iter()
        .any(|word| message.contains(&format!("{word}{form}")))
}

/// Puts `form` in place of `old`, as the finding `code` says. The result is ready and says
/// nothing with that code.
fn rewrites(cases: &[(&str, &str, &str, &str)]) {
    let mut failures = Vec::new();
    for &(query, code, old, form) in cases {
        let result = check(query);
        if !result
            .diagnostics
            .iter()
            .any(|d| d.code == code && says(&d.message, form))
        {
            failures.push(format!(
                "{query}: {code} does not say {form:?}: {:?}",
                result.diagnostics
            ));
            continue;
        }
        assert!(query.contains(old), "{query}: {old}");
        let rewritten = query.replacen(old, form, 1);
        let checked = check(&rewritten);
        if checked.outcome != Outcome::Ready || checked.diagnostics.iter().any(|d| d.code == code) {
            failures.push(format!("{query} -> {rewritten}: {:?}", checked.diagnostics));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn codes(query: &str) -> Vec<String> {
    check(query)
        .diagnostics
        .into_iter()
        .filter(|d| d.severity != Severity::Info && d.code != "CQL_ANSWER_REQUIRED")
        .map(|d| d.code)
        .collect()
}

#[test]
fn a_borrowed_search_step_leaves_its_text() {
    const CODE: &str = "CQL_BARE_COMMAND_WORD";
    rewrites(&[
        (
            "kind=ship | search crane",
            CODE,
            "search crane",
            "\"crane\"",
        ),
        (
            "kind=ship | search \"crane 4\" | count()",
            CODE,
            "search \"crane 4\"",
            "\"crane 4\"",
        ),
        ("search crane", CODE, "search crane", "\"crane\""),
        (
            "kind=ship | search crane or winch",
            CODE,
            "search crane or winch",
            "crane or winch",
        ),
        (
            "kind=ship | search not crane",
            CODE,
            "search not crane",
            "not crane",
        ),
        (
            "kind=ship | search crane dock=4",
            CODE,
            "search crane dock=4",
            "crane dock=4",
        ),
        (
            "kind=ship | search *crane*",
            CODE,
            "search *crane*",
            "*crane*",
        ),
        // The word alone would name a function.
        (
            "kind=ship | search count",
            CODE,
            "search count",
            "\"count\"",
        ),
        (
            "* | search \"crane\" | limit 5",
            CODE,
            "search \"crane\" | limit 5",
            "\"crane\"",
        ),
    ]);
    for query in [
        "kind=ship | search crane",
        "#type=ship | search \"crane\"",
        "kind=ship | search crane or winch",
    ] {
        let result = check(query);
        let message = &result
            .diagnostics
            .iter()
            .find(|d| d.code == CODE)
            .unwrap()
            .message;
        assert!(message.starts_with("Leave out search"), "{message}");
        assert!(!message.contains("test("), "{message}");
    }
    let result = check("kind=ship | groupBy(dock) | search crane");
    let message = &result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_FREE_TEXT_AFTER_AGGREGATE")
        .unwrap()
        .message;
    assert!(message.contains("before the aggregate"), "{message}");
    assert!(!message.contains("test("), "{message}");
}

#[test]
fn a_borrowed_filter_step_is_replaced_as_a_whole() {
    rewrites(&[
        (
            "kind=ship | filter @rawstring contains \"DNS\"",
            "CQL_OPERATOR_TEXT",
            "filter @rawstring contains \"DNS\"",
            "@rawstring=/DNS/i",
        ),
        (
            "kind=ship | filter dock contains \"a\" and crew contains \"b\"",
            "CQL_OPERATOR_TEXT",
            "filter dock contains \"a\" and crew contains \"b\"",
            "dock=/a/i and crew=/b/i",
        ),
        (
            "kind=ship | filter not dock contains \"a\"",
            "CQL_OPERATOR_TEXT",
            "filter not dock contains \"a\"",
            "dock!=/a/i",
        ),
        (
            "kind=ship | search dock contains \"a\"",
            "CQL_BARE_COMMAND_WORD",
            "search dock contains \"a\"",
            "dock=/a/i",
        ),
        (
            "kind=ship | filter dock like \"%a%\"",
            "CQL_BARE_COMMAND_WORD",
            "filter dock like \"%a%\"",
            "dock like \"a\"",
        ),
        (
            "kind=ship | where dock like \"a%\"",
            "CQL_BARE_COMMAND_WORD",
            "where dock like \"a%\"",
            "dock=\"a*\"",
        ),
        // These percent signs are a part of the text.
        (
            r#"kind=ship | filter path like "%APPDATA%""#,
            "CQL_BARE_COMMAND_WORD",
            r#"filter path like "%APPDATA%""#,
            r#"path like "%APPDATA%""#,
        ),
        (
            r#"kind=ship | search path like "%2e%2e%2f""#,
            "CQL_BARE_COMMAND_WORD",
            r#"search path like "%2e%2e%2f""#,
            r#"path like "%2e%2e%2f""#,
        ),
        (
            "kind=ship | filter dock == \"a\"",
            "CQL_SYNTAX",
            "filter dock == \"a\"",
            "dock=\"a\"",
        ),
        (
            "kind=ship | filter load == 5",
            "CQL_SYNTAX",
            "filter load == 5",
            "load=5",
        ),
        (
            "kind=ship | search load == 5 or load == 6",
            "CQL_SYNTAX",
            "search load == 5 or load == 6",
            "(load=5 or load=6)",
        ),
        (
            "kind=ship | groupBy(dock, function=count(as=n)) | having n == 5",
            "CQL_SYNTAX",
            "having n == 5",
            "n=5",
        ),
        (
            "kind=ship | groupBy(dock) | having dock contains \"a\"",
            "CQL_FREE_TEXT_AFTER_AGGREGATE",
            "having dock contains \"a\"",
            "dock=/a/i",
        ),
        (
            "kind=ship | where left >= due and left <= due + 5s",
            "CQL_NUMERIC_FILTER",
            "where left >= due and left <= due + 5s",
            "test(left >= due) | test(left <= due + duration(\"5s\"))",
        ),
        (
            "kind=ship | filter dock matches /a/",
            "CQL_OPERATOR_TEXT",
            "filter dock matches /a/",
            "dock=/a/",
        ),
    ]);
    let query = "kind=ship | filter @rawstring contains \"DNS\"";
    let result = check(query);
    let found: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.severity != Severity::Info && d.code != "CQL_ANSWER_REQUIRED")
        .collect();
    let [finding] = found.as_slice() else {
        panic!("{found:?}");
    };
    let span = finding.span.as_ref().unwrap();
    assert_eq!(
        &query[span.start..span.end],
        "filter @rawstring contains \"DNS\""
    );
}

#[test]
fn a_replaced_step_has_no_second_finding() {
    for query in [
        r#"rule.name=* | rex field=rule.name "^(?<kind>\\S+)""#,
        r#"rule.name=* | rex field=rule.name max_match=0 "^(?<kind>\\S+)""#,
        r#"rule.name=* | rex field=rule.name mode=sed "s/a/b/""#,
        r#"rule.name=* | makemv delim="," field=rule.name"#,
        r#"rule.name=* | spath input=rule.name path=a output=b"#,
        r#"kind=ship | where dock contains "a""#,
        r#"kind=ship | fillnull value=NULL dock crew"#,
        r#"kind=ship | regex field=dock "^x""#,
    ] {
        assert_eq!(codes(query).len(), 1, "{query}: {:?}", check(query));
    }
    // Another mistake elsewhere does not hide the form of the step, and keeps its own finding.
    let query = r#"rule.name=* | rex field=rule.name "^(?<kind>[a-z]+)" | groupBy([kind]) | sort(_count) | head(3)"#;
    let result = check(query);
    assert!(
        result.diagnostics.iter().any(|d| d
            .message
            .contains(r#"Write regex("^(?<kind>[a-z]+)", field=rule.name, strict=false)."#)),
        "{result:?}"
    );
    assert_eq!(codes(query), ["CQL_BARE_COMMAND_WORD", "CQL_SORT_HEAD"]);
    // Who says that the words are right as written gets the finding about them.
    let query = "rule.name=*\n| rex field=rule.name \"^(?<kind>[a-z]+)\"";
    assert_eq!(codes(query), ["CQL_BARE_COMMAND_WORD"]);
    let accepted =
        format!("{query}\n// cqlmatic accept CQL_BARE_COMMAND_WORD: the events hold these words");
    let found = codes(&accepted);
    assert!(
        found.iter().any(|code| code == "CQL_FIELD_COMPARE_LITERAL"),
        "{found:?}"
    );
    // For a word on the right, the filter could mean a text or a field.
    advises(
        "kind=ship | filter crew == dock",
        "CQL_SYNTAX",
        "Try a form",
    );
    // A field that is compared outside the replaced step keeps its warning.
    assert_eq!(
        codes(r#"rule.name=* | rex field=dock "^(?<kind>[a-z]+)" | crew=rule.name"#),
        ["CQL_BARE_COMMAND_WORD", "CQL_FIELD_COMPARE_LITERAL"]
    );
}

/// Each message names the advice, and the query that follows it is ready without that finding.
fn follows(cases: &[(&str, &str, &str, &str)]) {
    let failures: Vec<_> = (cases.iter())
        .filter_map(|&(query, code, advice, repaired)| {
            let before = check(query);
            let said = (before.diagnostics.iter())
                .any(|found| found.code == code && found.message.contains(advice));
            let after = check(repaired);
            let quiet = after.outcome == Outcome::Ready
                && after.diagnostics.iter().all(|found| found.code != code);
            (!said || !quiet).then(|| {
                format!(
                    "{query}: {:?}\n{repaired}: {:?}",
                    before.diagnostics, after.diagnostics
                )
            })
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

fn advises(query: &str, code: &str, advice: &str) {
    let found = check(query).diagnostics;
    assert!(
        (found.iter()).any(|found| found.code == code && found.message.contains(advice)),
        "{query}: {advice}: {found:?}"
    );
}

const DROPPED: &str = "CQL_DROPPED_FIELD";

#[test]
fn a_filter_on_a_lost_field_goes_before_the_aggregate() {
    follows(&[
        (
            "kind=ship | count() | port=443",
            DROPPED,
            "Available fields are _count. Put the filter on port before count().",
            "kind=ship | port=443 | count()",
        ),
        (
            "kind=ship | [count(), sum(size)] | port=443",
            DROPPED,
            "Put the filter on port before [count(), sum(size)].",
            "kind=ship | port=443 | [count(), sum(size)]",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | in(port, values=[443, 80])",
            DROPPED,
            "Put the filter on port before groupBy(). To keep port in the result, write function=[count(), collect(port)] in groupBy(). A further key changes the groups.",
            "kind=ship | in(port, values=[443, 80]) | groupBy(user, limit=max)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | user=ann port=443",
            DROPPED,
            "Put the filter on port before groupBy().",
            "kind=ship | port=443 | groupBy(user, limit=max) | user=ann",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | cidr(ip, subnet=\"10.0.0.0/8\")",
            DROPPED,
            "Put the filter on ip before groupBy().",
            "kind=ship | cidr(ip, subnet=\"10.0.0.0/8\") | groupBy(user, limit=max)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | test(port > 5)",
            DROPPED,
            "Put the filter on port before groupBy().",
            "kind=ship | test(port > 5) | groupBy(user, limit=max)",
        ),
        (
            "kind=ship | user := lower(user) | groupBy(user, limit=max) | test(owner == user)",
            DROPPED,
            "Put the filter on owner before groupBy().",
            "kind=ship | user := lower(user) | test(owner == user) | groupBy(user, limit=max)",
        ),
        // The other key keeps its values.
        (
            "kind=ship | groupBy([user, host], limit=max) | user := lower(user) | test(owner == host)",
            DROPPED,
            "Put the filter on owner before groupBy().",
            "kind=ship | test(owner == host) | groupBy([user, host], limit=max) | user := lower(user)",
        ),
        (
            "kind=ship | timeChart(span=1h) | port=443",
            DROPPED,
            "Put the filter on port before timeChart().",
            "kind=ship | port=443 | timeChart(span=1h)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | groupBy(user, function=max(_count), limit=max) | port=443",
            DROPPED,
            "Put the filter on port before groupBy(user, limit=max).",
            "kind=ship | port=443 | groupBy(user, limit=max) | groupBy(user, function=max(_count), limit=max)",
        ),
        (
            "kind=ship | select([user]) | port=443",
            DROPPED,
            "Put the filter on port before select(). To keep port in the result, write [user, port] in select().",
            "kind=ship | port=443 | select([user])",
        ),
    ]);
}

#[test]
fn a_condition_that_cannot_move_only_keeps_its_field() {
    for query in [
        // The branch sorts the groups and removes none of them.
        "kind=ship | groupBy(user, limit=max) | case { port=443 | web := 1; * | web := 0 }",
        // The other half needs the result of the aggregate.
        "kind=ship | groupBy(user, limit=max) | _count > 5 or port=443",
        "kind=ship | groupBy(user, limit=max) | test(port > _count)",
        // The step also writes a field.
        r"kind=ship | groupBy(user, limit=max) | port=/(?<first>\d)/",
        "kind=ship | groupBy(user, limit=max) | web := port",
        "kind=ship | groupBy(user, limit=max) | table([user, port], limit=max)",
    ] {
        advises(
            query,
            DROPPED,
            "Available fields are _count, user. To keep port, write function=[count(), collect(port)] in groupBy(). A further key changes the groups.",
        );
    }
    // The group key has another value before the aggregate.
    for change in [
        "user := lower(user)",
        "case { user=/x/ | user := \"x\"; * }",
        "match(file=\"names.csv\", field=_count, column=n, include=[user], strict=false)",
    ] {
        advises(
            &format!("kind=ship | groupBy(user, limit=max) | {change} | test(owner == user)"),
            DROPPED,
            "o keep owner, write function=[count(), collect(owner)] in groupBy().",
        );
    }
    // Here the filter belongs to one count, not to the whole query.
    advises(
        "kind=ship | select([user]) | groupBy(user, function={port=443 | count()}, limit=max)",
        DROPPED,
        "To keep port, write [user, port] in select().",
    );
}

#[test]
fn a_lost_field_is_added_to_the_step_that_left_it_out() {
    follows(&[
        (
            "kind=ship | groupBy(user, function=count(as=n), limit=max) | table([user, ip, port], limit=max)",
            DROPPED,
            "To keep ip and port, write function=[count(as=n), collect([ip, port])] in groupBy().",
            "kind=ship | groupBy(user, function=[count(as=n), collect([ip, port])], limit=max) | table([user, ip, port], limit=max)",
        ),
        (
            "kind=ship | groupBy(user, function=selectFromMax(@timestamp, include=[host]), limit=max) | table([user, port], limit=max)",
            DROPPED,
            "To keep port, write include=[host, port] in selectFromMax().",
            "kind=ship | groupBy(user, function=selectFromMax(@timestamp, include=[host, port]), limit=max) | table([user, port], limit=max)",
        ),
        (
            "kind=ship | selectFromMin(@timestamp, include=host) | table([host, port], limit=max)",
            DROPPED,
            "To keep port, write include=[host, port] in selectFromMin().",
            "kind=ship | selectFromMin(@timestamp, include=[host, port]) | table([host, port], limit=max)",
        ),
        (
            "kind=ship | groupBy(user, function=[count(), selectLast([host])], limit=max) | table([user, port], limit=max)",
            DROPPED,
            "To keep port, write [host, port] in selectLast().",
            "kind=ship | groupBy(user, function=[count(), selectLast([host, port])], limit=max) | table([user, port], limit=max)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | table([user, @timestamp], limit=max)",
            DROPPED,
            "To keep @timestamp, write function=[count(), max(@timestamp, as=last_time)] in groupBy() and read last_time.",
            "kind=ship | groupBy(user, function=[count(), max(@timestamp, as=last_time)], limit=max) | table([user, last_time], limit=max)",
        ),
        (
            "kind=ship | count() | table([host, user], limit=max)",
            DROPPED,
            "To keep host and user, write groupBy([host, user], function=count(), limit=max) in place of count().",
            "kind=ship | groupBy([host, user], function=count(), limit=max) | table([host, user], limit=max)",
        ),
        (
            "kind=ship | [count(), sum(size)] | table([host], limit=max)",
            DROPPED,
            "write groupBy([host], function=[count(), sum(size)], limit=max) in place of [count(), sum(size)].",
            "kind=ship | groupBy([host], function=[count(), sum(size)], limit=max) | table([host], limit=max)",
        ),
        (
            "kind=ship | sum(size) | table([@timestamp], limit=max)",
            DROPPED,
            "write [sum(size), max(@timestamp, as=last_time)] in place of sum() and read last_time.",
            "kind=ship | [sum(size), max(@timestamp, as=last_time)] | table([last_time], limit=max)",
        ),
        (
            "kind=ship | bucket(span=1h) | table([_bucket, port], limit=max)",
            DROPPED,
            "To keep port, write function=[count(), collect(port)] in bucket().",
            "kind=ship | bucket(span=1h, function=[count(), collect(port)]) | table([_bucket, port], limit=max)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | select([user]) | table([user, port], limit=max)",
            DROPPED,
            "To keep port, write function=[count(), collect(port)] in groupBy() and [user, port] in select(). A further key changes the groups.",
            "kind=ship | groupBy(user, function=[count(), collect(port)], limit=max) | select([user, port]) | table([user, port], limit=max)",
        ),
        // The aggregate had the field, and only the later step drops it.
        (
            "kind=ship | groupBy(user, limit=max) | select([user]) | sort(_count, limit=5)",
            DROPPED,
            "Available fields are user. To keep _count, write [user, _count] in select().",
            "kind=ship | groupBy(user, limit=max) | select([user, _count]) | sort(_count, limit=5)",
        ),
        (
            "kind=ship | table([@timestamp, user, port], limit=max, sortby=@timestamp) | neighbor([user], prefix=prev) | prev.port=*",
            DROPPED,
            "To get prev.port, write [user, port] in neighbor().",
            "kind=ship | table([@timestamp, user, port], limit=max, sortby=@timestamp) | neighbor([user, port], prefix=prev) | prev.port=*",
        ),
        (
            "kind=ship | table([@timestamp, user], limit=max, sortby=@timestamp) | neighbor([user], prefix=prev) | prev.port=*",
            DROPPED,
            "To get prev.port, write [@timestamp, user, port] in table() and [user, port] in neighbor().",
            "kind=ship | table([@timestamp, user, port], limit=max, sortby=@timestamp) | neighbor([user, port], prefix=prev) | prev.port=*",
        ),
        (
            "defineTable(name=\"sites\", query={kind=dock | groupBy(user, function=[count(as=n), collect(site)], limit=max)}, include=[user, n, site]) | kind=ship | groupBy(user, limit=max) | match(file=\"sites\", field=user, include=[site], strict=false) | table([user, n], limit=max)",
            DROPPED,
            "To get n, write include=[site, n] in match().",
            "defineTable(name=\"sites\", query={kind=dock | groupBy(user, function=[count(as=n), collect(site)], limit=max)}, include=[user, n, site]) | kind=ship | groupBy(user, limit=max) | match(file=\"sites\", field=user, include=[site, n], strict=false) | table([user, n], limit=max)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | join({kind=dock | groupBy(user, function=count(as=n), limit=max)}, field=user, mode=left) | table([user, n], limit=max)",
            DROPPED,
            "To get n, write include=[n] in join().",
            "kind=ship | groupBy(user, limit=max) | join({kind=dock | groupBy(user, function=count(as=n), limit=max)}, field=user, include=[n], mode=left) | table([user, n], limit=max)",
        ),
    ]);
    // The columns of the file are not known, so both ways stay open.
    advises(
        "kind=ship | groupBy(user, limit=max) | match(file=\"sites.csv\", field=user, include=[dept], strict=false) | table([user, site], limit=max)",
        DROPPED,
        "If site is a column of sites.csv, write include=[dept, site] in match(). Otherwise, to keep site, write function=[count(), collect(site)] in groupBy(). A further key changes the groups.",
    );
}

#[test]
fn a_result_is_read_under_the_name_it_has() {
    follows(&[
        (
            "kind=ship | groupBy(user, function=collect(port), limit=max) | _collect=*",
            DROPPED,
            "collect(port) writes its result to port, so write port.",
            "kind=ship | groupBy(user, function=collect(port), limit=max) | port=*",
        ),
        (
            "kind=ship | groupBy(user, function=[max(size, as=top), count()], limit=max) | _max > 5",
            DROPPED,
            "max(size, as=top) writes its result to top, so write top.",
            "kind=ship | groupBy(user, function=[max(size, as=top), count()], limit=max) | top > 5",
        ),
        (
            "kind=ship | groupBy(user, function=sum(size), limit=max) | _count > 5",
            DROPPED,
            "No earlier count() writes _count. To add one, write function=[sum(size), count()] in groupBy().",
            "kind=ship | groupBy(user, function=[sum(size), count()], limit=max) | _count > 5",
        ),
        (
            "kind=ship | sum(size) | _count > 5",
            DROPPED,
            "To add one, write [sum(size), count()] in place of sum().",
            "kind=ship | [sum(size), count()] | _count > 5",
        ),
        (
            "kind=ship | groupBy(user, function=[sum(paid), sum(due)], limit=max) | table([user, paid, due], limit=max)",
            DROPPED,
            "sum(paid) writes its result to _sum. To read it as paid, write sum(paid, as=paid).",
            "kind=ship | groupBy(user, function=[sum(paid, as=paid), sum(due, as=due)], limit=max) | table([user, paid, due], limit=max)",
        ),
        (
            "kind=ship | groupBy(user, function=sum(size), limit=max) | size > 5",
            DROPPED,
            "sum(size) writes its result to _sum. To test the result, write _sum. To test size of each event, put the filter before groupBy().",
            "kind=ship | groupBy(user, function=sum(size), limit=max) | _sum > 5",
        ),
        (
            "kind=ship | count() | avg(size)",
            DROPPED,
            "An aggregate passes on only its result. Put both in one step: write [count(), avg(size)].",
            "kind=ship | [count(), avg(size)]",
        ),
        (
            "kind=ship | sum(size, as=total) | table([size, total])",
            DROPPED,
            "To keep size, write [sum(size, as=total), collect(size)] in place of sum().",
            "kind=ship | [sum(size, as=total), collect(size)] | table([size, total])",
        ),
        (
            "kind=ship | sum(paid) | sum(due)",
            DROPPED,
            "Put both in one step, and give each result its own name with as=.",
            "kind=ship | [sum(paid, as=paid), sum(due, as=due)]",
        ),
        (
            "kind=ship | count() | stats([count(), max(size)])",
            DROPPED,
            "Put both in one step: write [count(), max(size)].",
            "kind=ship | [count(), max(size)]",
        ),
        (
            "kind=ship | total := count() | mean := avg(size)",
            DROPPED,
            "Put both in one step: write [count(as=total), avg(size, as=mean)].",
            "kind=ship | [count(as=total), avg(size, as=mean)]",
        ),
        (
            "kind=ship | total := count() | mean := avg(size) | share := mean / total",
            DROPPED,
            "'total' is not among the known projected/aggregate outputs. Available fields are mean. An aggregate passes on only its result. Put both in one step: write [count(as=total), avg(size, as=mean)].",
            "kind=ship | [count(as=total), avg(size, as=mean)] | share := mean / total",
        ),
        (
            "kind=ship | total := count() | lost := count(status=500) | share := lost / total",
            DROPPED,
            "Put both in one step: write [count(as=total), {status=500 | count(as=lost)}].",
            "kind=ship | [count(as=total), {status=500 | count(as=lost)}] | share := lost / total",
        ),
        (
            "kind=ship | total := count() | lost := count(level=ERROR) | share := lost / total",
            DROPPED,
            r#"Put both in one step: write [count(as=total), {level="ERROR" | count(as=lost)}]."#,
            r#"kind=ship | [count(as=total), {level="ERROR" | count(as=lost)}] | share := lost / total"#,
        ),
        (
            "kind=ship | total := count() | lost := count(status < 400) | big := max(size) | share := lost / total",
            DROPPED,
            "Put all in one step: write [count(as=total), {status<400 | count(as=lost)}, max(size, as=big)].",
            "kind=ship | [count(as=total), {status<400 | count(as=lost)}, max(size, as=big)] | share := lost / total",
        ),
        (
            "kind=ship | count() | groupBy(user, limit=max)",
            DROPPED,
            "count() returns only its result. Leave it out, or put it in function= of groupBy().",
            "kind=ship | groupBy(user, limit=max)",
        ),
        (
            "kind=ship | count() | groupBy(user, limit=1)",
            DROPPED,
            "count() returns only its result. Leave it out, or put it in function= of groupBy().",
            "kind=ship | groupBy(user, limit=1)",
        ),
        (
            "kind=ship | sum(size) | top(user)",
            DROPPED,
            "sum() returns only its result. Leave it out.",
            "kind=ship | top(user)",
        ),
        (
            "kind=ship | total := count() | groupBy(user, function=max(total), limit=max)",
            DROPPED,
            "To keep user, write groupBy([user], function=count(as=total), limit=max) in place of count().",
            "kind=ship | groupBy([user], function=count(as=total), limit=max) | groupBy(user, function=max(total), limit=max)",
        ),
        (
            "kind=ship | groupBy([@timestamp, user], limit=max) | sort(timestamp, limit=5)",
            DROPPED,
            "Write @timestamp.",
            "kind=ship | groupBy([@timestamp, user], limit=max) | sort(@timestamp, limit=5)",
        ),
        (
            "kind=ship | groupBy(status_code, limit=max) | StatusCode=200",
            DROPPED,
            "Write status_code.",
            "kind=ship | groupBy(status_code, limit=max) | status_code=200",
        ),
        (
            "kind=ship | groupBy(user.name, limit=max) | username=ann",
            DROPPED,
            "Write user.name.",
            "kind=ship | groupBy(user.name, limit=max) | user.name=ann",
        ),
    ]);
    advises(
        "kind=ship | selectLast([user, port]) | _selectLast=*",
        DROPPED,
        "selectLast([user, port]) writes its results to port and user.",
    );
    advises(
        "kind=ship | groupBy(user, function=count(), limit=max) | _max > 5",
        DROPPED,
        "No earlier max() writes _max.",
    );
    // A field of the events can have the name of a function, or nearly the name of another field.
    for (query, advice) in [
        (
            "kind=ship | groupBy(user, limit=max) | session=ab1",
            "Put the filter on session before groupBy().",
        ),
        (
            "kind=ship | groupBy([user.name, user_name], limit=max) | username=ann",
            "Put the filter on username before groupBy().",
        ),
        (
            "kind=ship | select([user, statuscode, status_code]) | groupBy(status_code, limit=max) | statuscode=200",
            "Put the filter on statuscode before groupBy().",
        ),
    ] {
        advises(query, DROPPED, advice);
    }
}

#[test]
fn a_bucket_that_should_round_the_time_is_replaced() {
    const SERIES: &str = "CQL_TIME_BUCKET_SERIES_LIMIT";
    for code in [DROPPED, SERIES] {
        follows(&[
            (
                "kind=ship | bucket(field=@timestamp, span=1h) | groupBy([_bucket, host, user], limit=max)",
                code,
                r#"To keep host and user, write hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host, user], limit=max) in place of both steps."#,
                r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host, user], limit=max)"#,
            ),
            (
                "kind=ship | bucket(span=15m, field=[@timestamp]) | groupBy([_bucket, host], limit=max)",
                code,
                "write t := @timestamp - (@timestamp % 900000) | groupBy([t, host], limit=max) in place of both steps.",
                "kind=ship | t := @timestamp - (@timestamp % 900000) | groupBy([t, host], limit=max)",
            ),
            (
                "kind=ship | bucket(field=@timestamp, span=1d, function=count(as=n)) | groupBy([_bucket, host], function=sum(n), limit=max) | sort(_bucket, limit=max)",
                code,
                "write t := @timestamp - (@timestamp % 86400000) in its place and use t for _bucket. In the next step, use function=count(as=n).",
                "kind=ship | t := @timestamp - (@timestamp % 86400000) | groupBy([t, host], function=count(as=n), limit=max) | sort(t, limit=max)",
            ),
        ]);
    }
    follows(&[(
        "kind=ship | bucket(field=@timestamp, span=1h) | sort(_count, limit=5)",
        SERIES,
        "bucket() already groups by time, so leave out field. Write bucket(span=1h).",
        "kind=ship | bucket(span=1h) | sort(_count, limit=5)",
    )]);
    follows(&[
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], limit=max)",
            DROPPED,
            r#"To keep host, write hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], limit=max) in place of both steps."#,
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], limit=max)"#,
        ),
        (
            "kind=ship | bucket(field=@timestamp, span=1h) | groupBy([@timestamp_bucket, host], limit=max)",
            DROPPED,
            r#"To keep host, write hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], limit=max) in place of both steps."#,
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], limit=max)"#,
        ),
        (
            "kind=ship | bucket(@timestamp, span=1h, as=at) | groupBy([host, at], limit=max)",
            DROPPED,
            r#"To keep host, write at := formatTime("%F %H:00", field=@timestamp) | groupBy([host, at], limit=max) in place of both steps."#,
            r#"kind=ship | at := formatTime("%F %H:00", field=@timestamp) | groupBy([host, at], limit=max)"#,
        ),
        (
            "kind=ship | bucket(span=1d, as=day) | groupBy(day, limit=max)",
            DROPPED,
            r#"bucket() is an aggregate and drops the other fields. Write day := formatTime("%F", field=@timestamp) | groupBy(day, limit=max) in place of both steps."#,
            r#"kind=ship | day := formatTime("%F", field=@timestamp) | groupBy(day, limit=max)"#,
        ),
        // A later step reads the time as a number.
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], limit=max) | sort(_bucket, limit=max)",
            DROPPED,
            "write t := @timestamp - (@timestamp % 3600000) in its place and use t for _bucket.",
            "kind=ship | t := @timestamp - (@timestamp % 3600000) | groupBy([t, host], limit=max) | sort(t, limit=max)",
        ),
        (
            "kind=ship | bucket(span=1d, as=day) | groupBy([day, host], limit=max) | sort(day, limit=max)",
            DROPPED,
            "write day := @timestamp - (@timestamp % 86400000) | groupBy([day, host], limit=max) in place of both steps.",
            "kind=ship | day := @timestamp - (@timestamp % 86400000) | groupBy([day, host], limit=max) | sort(day, limit=max)",
        ),
        (
            "kind=ship | bucket(span=1d, timezone=\"Europe/Oslo\") | groupBy([_bucket, host], limit=max)",
            DROPPED,
            r#"write day := formatTime("%F", field=@timestamp, timezone="Europe/Oslo") | groupBy([day, host], limit=max) in place of both steps."#,
            r#"kind=ship | day := formatTime("%F", field=@timestamp, timezone="Europe/Oslo") | groupBy([day, host], limit=max)"#,
        ),
        // The numbers of @timestamp have no days in a time zone, so this stays a text.
        (
            "kind=ship | bucket(span=1d, timezone=\"Europe/Oslo\") | groupBy([_bucket, host], limit=max) | sort(_bucket, limit=max)",
            DROPPED,
            r#"write day := formatTime("%F", field=@timestamp, timezone="Europe/Oslo") in its place and use day for _bucket."#,
            r#"kind=ship | day := formatTime("%F", field=@timestamp, timezone="Europe/Oslo") | groupBy([day, host], limit=max) | sort(day, limit=max)"#,
        ),
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=sum(_count), limit=max)",
            DROPPED,
            "in its place and use hour for _bucket. In the next step, use function=count().",
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=count(), limit=max)"#,
        ),
        // This bucket is a field of the events, not a time.
        (
            "kind=ship | bucket(span=1h) | groupBy([s3_bucket, host], limit=max)",
            DROPPED,
            "To keep host and s3_bucket, write field=[host, s3_bucket] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host, s3_bucket], span=1h, limit=500) | groupBy([s3_bucket, host], limit=max)",
        ),
        // The usual name is a field of the events.
        (
            "kind=ship hour=9 | bucket(span=1h) | groupBy([_bucket, host], limit=max)",
            DROPPED,
            r#"write t := formatTime("%F %H:00", field=@timestamp) | groupBy([t, host], limit=max) in place of both steps."#,
            r#"kind=ship hour=9 | t := formatTime("%F %H:00", field=@timestamp) | groupBy([t, host], limit=max)"#,
        ),
        // A step that does not group reads the result of bucket().
        (
            "kind=ship | bucket(span=1h, as=hour) | sort(hour, limit=max)",
            DROPPED,
            "bucket() writes the time to _bucket, so write _bucket.",
            "kind=ship | bucket(span=1h) | sort(_bucket, limit=max)",
        ),
    ]);
    // Usual names for this time.
    for time in [
        "bucket",
        "time_bucket",
        "hourBucket",
        "minute_bucket",
        "day_bucket",
    ] {
        advises(
            &format!("kind=ship | bucket(span=1h) | groupBy([{time}, host], limit=max)"),
            DROPPED,
            r#"To keep host, write hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], limit=max) in place of both steps."#,
        );
    }
}

#[test]
fn a_group_key_of_a_later_step_is_a_key_of_the_earlier_one() {
    follows(&[
        (
            "kind=ship | groupBy(user, limit=max) | groupBy([user, host], limit=max)",
            DROPPED,
            "To keep host, write field=[user, host] in groupBy(). A further key changes the groups.",
            "kind=ship | groupBy(field=[user, host], limit=max) | groupBy([user, host], limit=max)",
        ),
        // Without a fixed span there is no width to name, and another field is a real series.
        (
            "kind=ship | bucket(field=@timestamp) | groupBy([_bucket, host], limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500) | groupBy([_bucket, host], limit=max)",
        ),
        (
            "kind=ship | bucket(field=user, span=1h) | groupBy([_bucket, host], limit=max)",
            DROPPED,
            "To keep host, write field=[user, host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[user, host], limit=500, span=1h) | groupBy([_bucket, host], limit=max)",
        ),
        (
            "kind=ship | bucket(field=user, span=1h, limit=50) | groupBy([_bucket, host], limit=max)",
            DROPPED,
            "To keep host, write field=[user, host] in bucket().",
            "kind=ship | bucket(field=[user, host], span=1h, limit=50) | groupBy([_bucket, host], limit=max)",
        ),
        // This step does not read the time.
        (
            "kind=ship | bucket(field=@timestamp, span=1h) | groupBy(host, limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=1h) | groupBy(host, limit=max)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | top(host)",
            DROPPED,
            "To keep host, write field=[user, host] in groupBy().",
            "kind=ship | groupBy(field=[user, host], limit=max) | top(host)",
        ),
        (
            "kind=ship | top(user) | groupBy(host, limit=max)",
            DROPPED,
            "To keep host, write field=[user, host] in top().",
            "kind=ship | top(field=[user, host]) | groupBy(host, limit=max)",
        ),
        (
            "kind=ship | timeChart(span=1h) | groupBy(host, limit=max)",
            DROPPED,
            "To keep host, use bucket() with field=[host] and limit=500 in place of timeChart().",
            "kind=ship | bucket(span=1h, field=[host], limit=500) | groupBy(host, limit=max)",
        ),
        // The later step adds up partial sums.
        (
            "kind=ship | groupBy(user, limit=max) | [sum(size), max(age), collect(host)]",
            DROPPED,
            "To keep age, host and size, write function=[count(), max(age, as=age), sum(size, as=size), collect(host)] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), max(age, as=age), sum(size, as=size), collect(host)], limit=max) | [sum(size), max(age), collect(host)]",
        ),
    ]);
    // The number of each host needs its own form.
    for advice in [
        "To keep host, write field=[user, host] in groupBy().",
        "To keep size, write function=[count(), sum(size, as=size)] in groupBy().",
    ] {
        advises(
            "kind=ship | groupBy(user, limit=max) | groupBy(host, function=sum(size), limit=max)",
            DROPPED,
            advice,
        );
    }
}

/// A list of the numbers in one text has no average, and a number that many events share is one key.
#[test]
fn a_calculation_needs_each_value() {
    let average = "groupBy() does not pass on each value of size. For a result in each group, put avg(size) in its functions. To calculate avg(size) from all events, leave groupBy() out.";
    let query = "kind=ship | groupBy(user, limit=max) | avg(size)";
    follows(&[
        (
            query,
            DROPPED,
            average,
            "kind=ship | groupBy(user, function=avg(size), limit=max)",
        ),
        (query, DROPPED, average, "kind=ship | avg(size)"),
        (
            "kind=ship | groupBy(user, limit=1) | avg(size)",
            DROPPED,
            average,
            "kind=ship | groupBy(user, function=avg(size), limit=1)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | groupBy(host, function=count(port, distinct=true), limit=max)",
            DROPPED,
            "To calculate count(port, distinct=true) from all events, leave groupBy() out.",
            "kind=ship | groupBy(host, function=count(port, distinct=true), limit=max)",
        ),
        (
            "kind=ship | top(user) | percentile(size)",
            DROPPED,
            "top() does not pass on each value of size. To calculate percentile(size) from all events, leave top() out.",
            "kind=ship | percentile(size)",
        ),
        (
            "kind=ship | avg(size, as=mean) | avg(size, as=mean)",
            DROPPED,
            "avg() does not pass on each value of size. To calculate avg(size, as=mean) from all events, leave avg() out.",
            "kind=ship | avg(size, as=mean)",
        ),
        (
            "kind=ship | select([user]) | avg(size)",
            DROPPED,
            "To keep size, write [user, size] in select().",
            "kind=ship | select([user, size]) | avg(size)",
        ),
        (
            "kind=ship | table([user], limit=1) | avg(size)",
            DROPPED,
            "To keep size, write [user, size] in table().",
            "kind=ship | table([user, size], limit=1) | avg(size)",
        ),
        (
            "kind=ship | sum(paid) | accumulate(sum(due))",
            DROPPED,
            "To keep due, write [sum(paid), sum(due, as=due)] in place of sum().",
            "kind=ship | [sum(paid), sum(due, as=due)] | accumulate(sum(due))",
        ),
    ]);
    let query = "kind=ship | groupBy(user, limit=max) | [avg(a), count(b), percentile(c), range(d), stdDev(e)]";
    for function in [
        "avg(a)",
        "count(b)",
        "percentile(c)",
        "range(d)",
        "stdDev(e)",
    ] {
        advises(
            query,
            DROPPED,
            &format!("For a result in each group, put {function} in its functions."),
        );
    }
    for step in [
        "bucket(span=1h)",
        "timeChart(span=1h)",
        "session(maxpause=1h)",
    ] {
        let name = &step[..step.find('(').unwrap()];
        advises(
            &format!("kind=ship | {step} | avg(size)"),
            DROPPED,
            &format!(
                "put avg(size) in its functions. To calculate avg(size) from all events, leave {name}() out."
            ),
        );
    }
    // With a rounded time in place of bucket(), the calculation still has each value.
    advises(
        "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=avg(size), limit=max)",
        DROPPED,
        r#"'size' is not among the known projected/aggregate outputs. Available fields are _bucket, _count. bucket() is an aggregate and drops the other fields. To keep host and size, write hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=avg(size), limit=max) in place of both steps."#,
    );
    advises(
        "kind=ship | groupBy(user, limit=max) | groupBy(user, function=[avg(size), collect(host)], limit=max)",
        DROPPED,
        "To keep host, write function=[count(), collect(host)] in groupBy().",
    );
}

#[test]
fn a_result_name_goes_where_the_platform_reads_it() {
    follows(&[
        (
            "kind=ship | groupBy(user, function=count(), as=starts, limit=max) | starts > 5",
            DROPPED,
            "To name the result, write function=count(as=starts) in groupBy().",
            "kind=ship | groupBy(user, function=count(as=starts), limit=max) | starts > 5",
        ),
        (
            "kind=ship | groupBy(user, as=starts, limit=max) | starts > 5",
            DROPPED,
            "To name the result, write function=count(as=starts) in groupBy().",
            "kind=ship | groupBy(user, function=count(as=starts), limit=max) | starts > 5",
        ),
        (
            "kind=ship | groupBy(user, function=sum(paid, as=p), function=sum(due, as=d), limit=max) | d > 5",
            DROPPED,
            "Put the functions in one list: write function=[sum(paid, as=p), sum(due, as=d)] in groupBy().",
            "kind=ship | groupBy(user, function=[sum(paid, as=p), sum(due, as=d)], limit=max) | d > 5",
        ),
        (
            "kind=ship | groupBy(user, function=[count(), selectLast([program.name], as=program)], limit=max) | program=ssh",
            DROPPED,
            "selectLast() keeps the name program.name, so write program.name.",
            "kind=ship | groupBy(user, function=[count(), selectLast([program.name])], limit=max) | program.name=ssh",
        ),
    ]);
    // Which result the name belongs to is open, or the step gives its result no name.
    for (query, message) in [
        (
            "kind=ship | groupBy(user, function=[count(), sum(size)], as=total, limit=max) | total > 5",
            "'total' is not among the known projected/aggregate outputs. Available fields are _count, _sum, user.",
        ),
        (
            "kind=ship | groupBy(user, function=selectLast([name, path], as=program), limit=max) | program=ssh",
            "'program' is not among the known projected/aggregate outputs. Available fields are name, path, user.",
        ),
        (
            "kind=ship | groupBy(user, function=count(as=n), as=total, limit=max) | total > 5",
            "'total' is not among the known projected/aggregate outputs. Available fields are n, user.",
        ),
        (
            "kind=ship | groupBy(user, function=selectLast(size), as=total, limit=max) | total > 5",
            "'total' is not among the known projected/aggregate outputs. Available fields are size, user.",
        ),
        (
            "kind=ship | stats(count(), as=total) | total > 5",
            "'total' is not among the known projected/aggregate outputs. Available fields are _count.",
        ),
    ] {
        let found = check(query).diagnostics;
        assert!(
            (found.iter()).any(|found| found.code == DROPPED && found.message == message),
            "{query}: {found:?}"
        );
    }
}

#[test]
fn a_semicolon_for_a_pipe_joins_the_assignment_to_its_branch() {
    const UNREACHABLE: &str = "CQL_UNREACHABLE_BRANCH";
    follows(&[
        (
            r#"case { code=1 | proto := "TCP"; phase := "built"; code=2 | proto := "UDP"; phase := "down"; * | proto := "other"; phase := "other" }"#,
            UNREACHABLE,
            "To join it to the branch before it, write | in place of the ; before phase in branches 2, 4 and 6.",
            r#"case { code=1 | proto := "TCP" | phase := "built"; code=2 | proto := "UDP" | phase := "down"; * | proto := "other" | phase := "other" }"#,
        ),
        (
            r#"case { in(code, values=[1, 2]) | a := 1; b := 2; c := 3; * | a := 0 }"#,
            UNREACHABLE,
            "write | in place of the ; before b in branch 2 and c in branch 3.",
            r#"case { in(code, values=[1, 2]) | a := 1 | b := 2 | c := 3; * | a := 0 }"#,
        ),
    ]);
    // A second value for the same field is a default in the wrong place.
    for query in [
        r#"case { code=1 | proto := "TCP"; proto := "other"; code=2 | proto := "UDP" }"#,
        r#"case { code=1 | proto := "TCP"; * | phase := "other"; code=2 | proto := "UDP" }"#,
        r#"case { proto := "other"; code=2 | proto := "UDP" }"#,
    ] {
        advises(query, UNREACHABLE, "Move that branch last.");
    }
}

#[test]
fn a_regex_that_ends_at_a_slash_shows_the_slash_escaped() {
    const GLUED: &str = "CQL_FILTER_GLUED_TEXT";
    follows(&[
        (
            r"agent=/core/1\.0/i",
            GLUED,
            r"The regex ends at the / before 1\.0/i. A slash inside a regex is written \/, so write /core\/1\.0/i.",
            r"agent=/core\/1\.0/i",
        ),
        (
            r"path=/a/1/b/",
            GLUED,
            r"so write /a\/1\/b/.",
            r"path=/a\/1\/b/",
        ),
        (
            r"url=/https?:\\/\\//i",
            GLUED,
            r"The regex ends at the / before \\//i, because \\ is an escaped backslash. Remove one backslash in front of each slash: write /https?:\/\//i.",
            r"url=/https?:\/\//i",
        ),
        (
            r"agent=/core/1\.0/i or agent=shell",
            GLUED,
            r"so write /core\/1\.0/i.",
            r"agent=/core\/1\.0/i or agent=shell",
        ),
        (
            r"agent=/core/-x",
            GLUED,
            r"The regex ends at the / before -x. Write a slash inside the regex as \/, or add a space for a separate filter.",
            r"agent=/core\/-x/",
        ),
    ]);
    for (query, explained) in [
        (r"agent=/core/1\.0/i or agent=shell", false),
        // A word of its own in the same place is still explained.
        (r"agent=/core/ or shell", true),
        (r"agent=/core/1\.0/i or shell or agent=x", true),
    ] {
        let found = codes(query).iter().any(|code| code == "CQL_OR_FREE_TEXT");
        assert_eq!(found, explained, "{query}");
    }
}

#[test]
fn a_piece_of_json_is_a_comparison_or_one_text() {
    const GLUED: &str = "CQL_FILTER_GLUED_TEXT";
    let compare = r#"To compare the field, write _path="http". To search for it as one text, write "\"_path\":\"http\""."#;
    for repaired in [r#"_path="http""#, r#""\"_path\":\"http\"""#] {
        follows(&[(r#""_path":"http""#, GLUED, compare, repaired)]);
    }
    for repaired in ["status=200 kind=ship", r#""\"status\": 200" kind=ship"#] {
        follows(&[(
            r#""status": 200 kind=ship"#,
            GLUED,
            r#"write status=200. To search for it as one text, write "\"status\": 200"."#,
            repaired,
        )]);
    }
    follows(&[
        (
            r#""id":null"#,
            GLUED,
            r#"separately. To search for it as one text, write "\"id\":null"."#,
            r#""\"id\":null""#,
        ),
        (
            r#""note":"a\"b""#,
            GLUED,
            r#"write note="a\"b". To search for it as one text, write "\"note\":\"a\\\"b\""."#,
            r#""\"note\":\"a\\\"b\"""#,
        ),
    ]);
    // This is the value of a field, or not a piece of JSON.
    for query in [r#"kind="a":"b""#, r#""_path"-old"#] {
        advises(query, GLUED, "Put it inside the double quotes");
    }
}

#[test]
fn a_tag_with_two_signs_is_a_filter() {
    const COMMENT: &str = "CQL_COMMENT_TEXT";
    follows(&[
        (
            "##event.kind=alert",
            COMMENT,
            "A tag has one #. Write #event.kind.",
            "#event.kind=alert",
        ),
        (
            "##event.kind != alert | count()",
            COMMENT,
            "A tag has one #. Write #event.kind.",
            "#event.kind != alert | count()",
        ),
    ]);
    for query in [
        "## event totals",
        "##Totals = all of the events",
        "##event.kind",
    ] {
        advises(query, COMMENT, "CQL line comments begin with //.");
    }
}

const DEFAULT_LIMIT: &str = "CQL_DEFAULT_ROW_LIMIT";
const SORT_HEAD: &str = "CQL_SORT_HEAD";

#[test]
fn a_sort_and_the_row_cap_after_it_are_one_step() {
    follows(&[
        (
            "kind=ship | sort(size, order=desc) | head(500)",
            DEFAULT_LIMIT,
            "Write sort(size, order=desc, limit=500) in place of sort() and head().",
            "kind=ship | sort(size, order=desc, limit=500)",
        ),
        (
            "kind=ship | sort(@timestamp, order=asc) | head(max)",
            DEFAULT_LIMIT,
            "Write sort(@timestamp, order=asc, limit=max) in place of sort() and head().",
            "kind=ship | sort(@timestamp, order=asc, limit=max)",
        ),
        (
            "kind=ship | sort(size) | tail(500)",
            DEFAULT_LIMIT,
            "Write sort(size, order=asc, limit=500) in place of sort() and tail(), for the last rows of that order.",
            "kind=ship | sort(size, order=asc, limit=500)",
        ),
        (
            "kind=ship | sort(size) | drop(size) | head(500)",
            DEFAULT_LIMIT,
            "Write sort(size, limit=500) in place of sort() and leave head() out.",
            "kind=ship | sort(size, limit=500) | drop(size)",
        ),
        (
            "kind=ship | sort(size) | port=west | head(500)",
            DEFAULT_LIMIT,
            "Write sort(size, limit=500) in place of head() and leave sort() out.",
            "kind=ship | port=west | sort(size, limit=500)",
        ),
        (
            "kind=ship | sort(size) | port=west | tail(500)",
            DEFAULT_LIMIT,
            "Write sort(size, order=asc, limit=500) in place of tail() and leave sort() out, for the last rows of that order.",
            "kind=ship | port=west | sort(size, order=asc, limit=500)",
        ),
        (
            "kind=ship | table([port, size], sortby=size) | head(500)",
            DEFAULT_LIMIT,
            "Write table([port, size], sortby=size, limit=500) in place of table() and head().",
            "kind=ship | table([port, size], sortby=size, limit=500)",
        ),
        (
            "kind=ship | table([@timestamp, port]) | tail(500)",
            DEFAULT_LIMIT,
            "Write table([@timestamp, port], sortby=@timestamp, order=asc, limit=500) in place of table() and tail()",
            "kind=ship | table([@timestamp, port], sortby=@timestamp, order=asc, limit=500)",
        ),
        (
            "kind=ship | top(port) | head(50)",
            DEFAULT_LIMIT,
            "Write top(port, limit=50) in place of top() and head().",
            "kind=ship | top(port, limit=50)",
        ),
    ]);
    // The rows change between the two steps in a way that needs both, or the key is gone.
    for query in [
        "kind=ship | sort(size) | accumulate(count()) | head(500)",
        "kind=ship | sort(size) | size := 1 | port=west | head(500)",
        "kind=ship | table([port, size]) | port=west | head(500)",
    ] {
        advises(
            query,
            DEFAULT_LIMIT,
            "Set limit=max or an explicit limit in",
        );
    }
    advises(
        "kind=ship | sort(size, order=?{way=desc}) | head(500)",
        DEFAULT_LIMIT,
        "Set limit=500 in sort() and leave head() out.",
    );
}

/// A form with the default in place of the parameter would take the parameter out of the query.
#[test]
fn advice_about_a_step_with_a_parameter_leaves_the_parameter_alone() {
    const SORT: &str = "Set limit=max (or an explicit limit), or move aggregation before sort().";
    const KEYS: &str = "To keep it, name it in the earlier select([...]) or table([...]), or add it to the keys of groupBy() or bucket(). A further key changes the groups.";
    for (query, code, advice) in [
        (
            "kind=ship | sort(size) | head(?{rows=500})",
            DEFAULT_LIMIT,
            "Set limit=max or an explicit limit in sort().",
        ),
        (
            "kind=ship | sort(size) | sort(user, limit=?{rows=500}) | head(10)",
            DEFAULT_LIMIT,
            SORT,
        ),
        (
            "kind=ship | sort(size) | sort(user, limit=?{rows=500}) | head(10)",
            "CQL_SORT_HEAD",
            "Use sort(..., limit=N) to select the first N rows in that order.",
        ),
        (
            "kind=ship | bucket(span=?{width=1h}) | groupBy([_bucket, host], limit=max)",
            DROPPED,
            KEYS,
        ),
        (
            "kind=ship | bucket(field=@timestamp, span=?{width=1h}) | groupBy([_bucket, host], limit=max)",
            "CQL_TIME_BUCKET_SERIES_LIMIT",
            "bucket() already groups by time, so leave out field.",
        ),
        (
            "kind=ship | table([user, ?{column=host}], limit=max) | sum(size)",
            DROPPED,
            "To keep it, name it in the earlier select([...]) or table([...]), or add collect(size) to the functions of groupBy() or bucket(). A further key changes the groups.",
        ),
        (
            "kind=ship | groupBy(?{key=user}, limit=max) | avg(size)",
            DROPPED,
            "To calculate avg(size) from all events, leave groupBy() out.",
        ),
        (
            "kind=ship | groupBy(?{key=user}, limit=max) | size>5",
            DROPPED,
            "Available fields are _count, user. Put the filter on size before groupBy().",
        ),
        (
            "kind=ship | count(as=?{name=total}) | count(as=errors) | share := errors / total",
            DROPPED,
            "Put both in one step, and give each result its own name with as=.",
        ),
    ] {
        let found = check(query).diagnostics;
        assert!(
            (found.iter()).any(|found| found.code == code && found.message.ends_with(advice)),
            "{query}: {advice}: {found:?}"
        );
    }
}

#[test]
fn a_sort_and_the_table_after_it_are_one_step() {
    follows(&[
        (
            "kind=ship | sort(@timestamp, order=asc) | table([port, size], limit=1000)",
            DEFAULT_LIMIT,
            "table() has its own order, so write table([port, size], sortby=@timestamp, order=asc, limit=1000) in place of sort() and table().",
            "kind=ship | table([port, size], sortby=@timestamp, order=asc, limit=1000)",
        ),
        (
            "kind=ship | sort(@timestamp, order=asc) | table([port, size], limit=1000)",
            SORT_HEAD,
            "Use table([port, size], sortby=@timestamp, order=asc, limit=1000)",
            "kind=ship | table([port, size], sortby=@timestamp, order=asc, limit=1000)",
        ),
        (
            "kind=ship | sort(size) | port=west | table([port, size], limit=1000)",
            DEFAULT_LIMIT,
            "Write table([port, size], sortby=size, order=desc, limit=1000) in place of table() and leave sort() out.",
            "kind=ship | port=west | table([port, size], sortby=size, order=desc, limit=1000)",
        ),
        (
            "kind=ship | sort(size) | drop(size) | table([port], limit=1000)",
            DEFAULT_LIMIT,
            "Write sort(size, limit=1000) in place of sort() and select([port]) in place of table().",
            "kind=ship | sort(size, limit=1000) | drop(size) | select([port])",
        ),
    ]);
    advises(
        "kind=ship | sort(size) | table([port, size], sortby=port, limit=1000)",
        DEFAULT_LIMIT,
        "Set limit=max (or an explicit limit)",
    );
}

#[test]
fn sorts_in_a_row_are_one_sort_with_several_keys() {
    const KEEPS: &str = "The second sort keeps the order of the first among equal values, so write";
    for code in [DEFAULT_LIMIT, SORT_HEAD] {
        for (query, call, place, repaired) in [
            (
                "kind=ship | sort(size, order=asc) | sort(port) | head(3)",
                "sort([port, size], order=[desc, asc], limit=3)",
                "in place of both sorts and head().",
                "kind=ship | sort([port, size], order=[desc, asc], limit=3)",
            ),
            (
                "kind=ship | sort(size) | sort(port) | tail(3)",
                "sort([port, size], order=asc, limit=3)",
                "in place of both sorts and tail(), for the last rows of that order.",
                "kind=ship | sort([port, size], order=asc, limit=3)",
            ),
            (
                "kind=ship | sort([size, flag], order=[asc, desc], type=[number, string]) | sort([port, size]) | drop(flag) | head(3)",
                "sort([port, size, flag], order=desc, type=[number, number, string], limit=3)",
                "in place of both sorts and leave head() out.",
                "kind=ship | sort([port, size, flag], order=desc, type=[number, number, string], limit=3) | drop(flag)",
            ),
            (
                "kind=ship | sort(size) | sort(port, order=asc) | flag=red | head(3)",
                "sort([port, size], order=[asc, desc], limit=3)",
                "in place of head() and leave both sorts out.",
                "kind=ship | flag=red | sort([port, size], order=[asc, desc], limit=3)",
            ),
        ] {
            follows(&[(query, code, &format!("{KEEPS} {call} {place}"), repaired)]);
        }
        follows(&[(
            "kind=ship | sort(flag) | sort(size, order=asc) | sort(port) | head(3)",
            code,
            "Each sort keeps the order of the one before it among equal values, so write sort([port, size, flag], order=[desc, asc, desc], limit=3) in place of the sorts and head().",
            "kind=ship | sort([port, size, flag], order=[desc, asc, desc], limit=3)",
        )]);
    }
    follows(&[
        (
            "kind=ship | sort(size, order=asc) | sort(port, limit=500)",
            DEFAULT_LIMIT,
            "so write sort([port, size], order=[desc, asc], limit=500) in place of both sorts.",
            "kind=ship | sort([port, size], order=[desc, asc], limit=500)",
        ),
        (
            "kind=ship | sort(size, order=asc) | sort(port) | table([port, size], limit=500)",
            DEFAULT_LIMIT,
            "so write table([port, size], sortby=[port, size], order=[desc, asc], limit=500) in place of both sorts and table().",
            "kind=ship | table([port, size], sortby=[port, size], order=[desc, asc], limit=500)",
        ),
    ]);
    // The first sort cuts the rows, so the second one orders fewer of them.
    advises(
        "kind=ship | sort(size, limit=10) | sort(port) | head(3)",
        SORT_HEAD,
        "Use sort(port, limit=3)",
    );
}

#[test]
fn a_chart_is_scaled_on_the_field_it_returns() {
    const UNIT: &str = "CQL_CHART_UNIT";
    for (function, unit, field) in [
        ("function=count(as=hits), ", r#""MB""#, "hits"),
        ("function=count(), ", r#""MB""#, "_count"),
        ("", r#""MB""#, "_count"),
        ("function=sum(size), ", r#""ms""#, "_sum"),
        ("function=[sum(size), count()], ", r#""MB""#, "_sum"),
        // The second unit belongs to the second function.
        (
            "function=[count(), max(size)], ",
            r#"["events", "MB"]"#,
            "_max",
        ),
        ("function=selectLast([size]), ", r#""MB""#, "size"),
    ] {
        for chart in ["timeChart", "bucket"] {
            let scaled = format!("{field} := {field} / 1000000");
            follows(&[(
                &format!("kind=ship | {chart}({function}span=1d, unit={unit})"),
                UNIT,
                &format!(
                    "Leave out unit. For another scale, calculate after the chart, such as {scaled}."
                ),
                &format!("kind=ship | {chart}({function}span=1d) | {scaled}"),
            )]);
        }
    }
    follows(&[(
        r#"kind=ship | timeChart(function=sum(size, as=load), span=1d, unit="bytes to TB/day")"#,
        UNIT,
        "Leave out unit and calculate after the chart, such as load := load / 1000000000000.",
        "kind=ship | timeChart(function=sum(size, as=load), span=1d) | load := load / 1000000000000",
    )]);
    advises(
        r#"kind=ship | timeChart(function=sum(size, as="all loads"), span=1d, unit="MB")"#,
        UNIT,
        "For another scale, calculate after the chart.",
    );
}

#[test]
fn every_quoted_field_of_coalesce_loses_its_quotes() {
    const TEXT: &str = "CQL_COALESCE_TEXT";
    follows(&[
        (
            r#"coalesce(["ship.name", "crew.name"], as=who)"#,
            TEXT,
            "To read the fields, write ship.name and crew.name without quotes.",
            "coalesce([ship.name, crew.name], as=who)",
        ),
        (
            r#"coalesce([dock, "ship.name", port, "crew.name", "nobody"], as=who)"#,
            TEXT,
            "To read the fields, write ship.name and crew.name without quotes.",
            r#"coalesce([dock, ship.name, port, crew.name, "nobody"], as=who)"#,
        ),
        // The last item can be the value for events without the field.
        (
            r#"coalesce(["ship.name", "nobody"], as=who)"#,
            TEXT,
            "To read the field, write ship.name without quotes.",
            r#"coalesce([ship.name, "nobody"], as=who)"#,
        ),
        (
            r#"coalesce(["ship.name", "Not known. Ask."], as=who)"#,
            TEXT,
            "To read the field, write ship.name without quotes.",
            r#"coalesce([ship.name, "Not known. Ask."], as=who)"#,
        ),
        (
            r#"coalesce(["dock", "ship.name"], as=who)"#,
            TEXT,
            "To read the field, write dock without quotes.",
            r#"coalesce([dock, "ship.name"], as=who)"#,
        ),
    ]);
}

#[test]
fn a_sql_statement_gives_its_own_columns_and_keys() {
    for (statement, form) in [
        ("SELECT dock, crew FROM ships", "select([dock, crew])"),
        ("select dock,crew from ships", "select([dock, crew])"),
        ("SELECT dock FROM ships", "select([dock])"),
        (
            "SELECT dock, crew FROM ships WHERE load = 5",
            "load=5 | select([dock, crew])",
        ),
        ("SELECT * FROM ships WHERE load = 5", "load=5"),
        ("SELECT count(*) FROM ships", "count()"),
        (
            "SELECT dock, count(*) FROM ships GROUP BY dock",
            "groupBy([dock], function=count(), limit=max)",
        ),
        (
            "SELECT count(*) AS total, dock, crew FROM ships WHERE load = 5 GROUP BY dock, crew",
            "load=5 | groupBy([dock, crew], function=count(as=total), limit=max)",
        ),
    ] {
        for before in ["", "kind=ship | "] {
            let query = format!("{before}{statement}");
            let found = check(&query).diagnostics;
            assert!(
                found.iter().any(|found| found.message.starts_with(
                    "Choose the source in the search target or with a source filter."
                ) && found.message.ends_with(&format!(" Write {form}."))),
                "{query}: {found:?}"
            );
            let repaired = check(&format!("{before}{form}"));
            assert_eq!(repaired.outcome, Outcome::Ready, "{form}: {repaired:?}");
        }
    }
    for (statement, advice) in [
        (
            "SELECT * FROM ships",
            "SELECT * needs no step, because events keep all of their fields.",
        ),
        (
            "SELECT DISTINCT dock FROM ships",
            "Use select() to project fields. Try a form",
        ),
        (
            "SELECT dock AS pier FROM ships",
            "Use select() to project fields. Try a form",
        ),
        (
            "SELECT dock FROM ships WHERE load = 5 LIMIT 5",
            "Use select() to project fields. Try a form",
        ),
        (
            "SELECT dock FROM ships LIMIT 5",
            "Use select() to project fields. Try a form",
        ),
        (
            "SELECT dock FROM ships s",
            "Use select() to project fields. Try a form",
        ),
        (
            "SELECT crew, count(*) FROM ships GROUP BY dock",
            "Use groupBy() to aggregate. Try a form",
        ),
        (
            "SELECT dock, count(*) FROM ships GROUP BY dock ORDER BY dock",
            "Use groupBy() to aggregate. Try a form",
        ),
    ] {
        let found = check(statement).diagnostics;
        assert!(
            found.iter().any(|found| found.message.contains(advice)),
            "{statement}: {found:?}"
        );
    }
}
