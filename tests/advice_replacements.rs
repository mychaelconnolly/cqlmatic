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

/// A finding about a lost field has this advice and no other after the names of the fields.
fn answers(cases: &[(&str, &str)]) {
    let failures: Vec<_> = (cases.iter())
        .filter_map(|&(query, advice)| {
            let found = check(query).diagnostics;
            let given: Vec<_> = (found.iter())
                .filter(|found| found.code == DROPPED)
                .filter_map(|found| found.message.split_once("Available fields are "))
                .filter_map(|(_, rest)| rest.split_once(". "))
                .map(|(_, advice)| advice)
                .collect();
            (!given.contains(&advice)).then(|| format!("{query}: {given:#?}"))
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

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
            "Put the filter on port before groupBy(user, limit=max). The steps in between then read the results of only those events.",
            "kind=ship | port=443 | groupBy(user, limit=max) | groupBy(user, function=max(_count), limit=max)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | _count > 5 | port=443",
            DROPPED,
            "Put the filter on port before groupBy(). The steps in between then read the results of only those events. To keep port in the result, write",
            "kind=ship | port=443 | groupBy(user, limit=max) | _count > 5",
        ),
        (
            "kind=ship | select([user]) | groupBy(user, limit=max) | port=443",
            DROPPED,
            "Put the filter on port before select(). The steps in between then read the results of only those events.",
            "kind=ship | port=443 | select([user]) | groupBy(user, limit=max)",
        ),
        (
            "kind=ship | groupBy([user, port], limit=max) | table([user, port, _count], sortby=_count, limit=3) | dock=west",
            DROPPED,
            "Put the filter on dock before groupBy(). The steps in between then read the results of only those events.",
            "kind=ship | dock=west | groupBy([user, port], limit=max) | table([user, port, _count], sortby=_count, limit=3)",
        ),
        // The other condition tests the result.
        (
            "kind=ship | groupBy(user, function=sum(size), limit=max) | size > 3 and _sum > 5",
            DROPPED,
            "Available fields are _sum, user. Put the filter on size before groupBy().",
            "kind=ship | size > 3 | groupBy(user, function=sum(size), limit=max) | _sum > 5",
        ),
        // Either sum or largest value could be meant.
        (
            "kind=ship | groupBy(user, function=[sum(size), max(size)], limit=max) | size > 5",
            DROPPED,
            "Available fields are _max, _sum, user. Put the filter on size before groupBy().",
            "kind=ship | size > 5 | groupBy(user, function=[sum(size), max(size)], limit=max)",
        ),
        (
            "kind=ship | select([user]) | port=443",
            DROPPED,
            "Put the filter on port before select(). To keep port in the result, write [user, port] in select().",
            "kind=ship | port=443 | select([user])",
        ),
    ]);
    // One row, or a list behind the group, has no place for the field.
    answers(&[
        (
            "kind=ship | count() | port=443",
            "Put the filter on port before count().",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | select([user]) | port=443",
            "Put the filter on port before groupBy(). The steps in between then read the results of only those events.",
        ),
        // This table keeps every row.
        (
            "kind=ship | table([user], limit=max) | port=443",
            "Put the filter on port before table(). To keep port in the result, write [user, port] in table().",
        ),
        // Comments are no step.
        (
            "kind=ship | groupBy(user, limit=max) // per user\n// one port\n| /* https */ port=443",
            "Put the filter on port before groupBy(). To keep port in the result, write function=[count(), collect(port)] in groupBy(). A further key changes the groups.",
        ),
    ]);
}

/// In front of a step that chooses rows, a filter changes which rows it chooses.
#[test]
fn a_filter_stays_behind_the_rows_that_a_step_chose() {
    follows(&[
        (
            "kind=ship | select([user]) | sort(user, limit=3) | port=443",
            DROPPED,
            "Available fields are @timestamp, user. To keep port, write [user, port] in select().",
            "kind=ship | select([user, port]) | sort(user, limit=3) | port=443",
        ),
        (
            "kind=ship | table([user], sortby=size, limit=3) | port=443",
            DROPPED,
            "Available fields are user. To keep port, write [user, port] in table().",
            "kind=ship | table([user, port], sortby=size, limit=3) | port=443",
        ),
        (
            "kind=ship | selectFromMax(size, include=[user]) | port=443",
            DROPPED,
            "Available fields are user. To keep port, write include=[user, port] in selectFromMax().",
            "kind=ship | selectFromMax(size, include=[user, port]) | port=443",
        ),
        (
            "kind=ship | groupBy(user, function=[count(), selectLast([host])], limit=max) | port=443",
            DROPPED,
            "Available fields are _count, host, user. To keep port, write [host, port] in selectLast().",
            "kind=ship | groupBy(user, function=[count(), selectLast([host, port])], limit=max) | port=443",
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
        "kind=ship | groupBy(user, limit=max) | port=443 or count > 5",
        "kind=ship | groupBy(user, limit=max) | port!=22 and (port=443 or _count > 5)",
        // The step also writes a field.
        r"kind=ship | groupBy(user, limit=max) | port=/(?<first>\d)/",
        "kind=ship | groupBy(user, limit=max) | web := port",
    ] {
        advises(
            query,
            DROPPED,
            "Available fields are _count, user. To keep one value of port for each group, write function=[count(), selectLast([port])] in groupBy(). For a number, sum(port, as=port) or max(port, as=port) can take the place of selectLast(). For a row for each value, write field=[user, port] in groupBy().",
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
            "o keep one value of owner for each group, write function=[count(), selectLast([owner])] in groupBy().",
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
        // The query of join() has the sum, not the group in front of it.
        (
            "kind=ship | groupBy(user, limit=max) | join({kind=dock | groupBy(user, function=sum(size), limit=max)}, field=user) | _sum > 5",
            DROPPED,
            "Available fields are _count, user. To get _sum, write include=[_sum] in join().",
            "kind=ship | groupBy(user, limit=max) | join({kind=dock | groupBy(user, function=sum(size), limit=max)}, field=user, include=[_sum]) | _sum > 5",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | join({kind=dock | groupBy(user, function=count(as=n), limit=max)}, field=user, mode=left) | table([user, site], limit=max)",
            DROPPED,
            "Available fields are _count, user. To keep site, write function=[count(), collect(site)] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), collect(site)], limit=max) | join({kind=dock | groupBy(user, function=count(as=n), limit=max)}, field=user, mode=left) | table([user, site], limit=max)",
        ),
        // The calculation needs one number from the row before, not a list of them.
        (
            "kind=ship | groupBy(user, limit=max) | sort(user, limit=max) | neighbor([user], prefix=prev) | test(prev.size > 5)",
            DROPPED,
            "To get prev.size, write function=[count(), selectLast([size])] in groupBy() and [user, size] in neighbor().",
            "kind=ship | groupBy(user, function=[count(), selectLast([size])], limit=max) | sort(user, limit=max) | neighbor([user, size], prefix=prev) | test(prev.size > 5)",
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
        // A later step reads the name that the function gives.
        (
            "kind=ship | groupBy(user, function=sum(size), limit=max) | sort(size, limit=5) | table([user, _sum], limit=max)",
            DROPPED,
            "sum(size) writes its result to _sum, so write _sum.",
            "kind=ship | groupBy(user, function=sum(size), limit=max) | sort(_sum, limit=5) | table([user, _sum], limit=max)",
        ),
        (
            "kind=ship | groupBy(user, function=avg(size), limit=max) | avg_size > 5",
            DROPPED,
            "avg(size) writes its result to _avg. To read it as avg_size, write avg(size, as=avg_size).",
            "kind=ship | groupBy(user, function=avg(size, as=avg_size), limit=max) | avg_size > 5",
        ),
        (
            "kind=ship | groupBy(user, function=[count(), sum(BytesOut)], limit=max) | sort(sum_BytesOut, limit=5)",
            DROPPED,
            "To read it as sum_BytesOut, write sum(BytesOut, as=sum_BytesOut).",
            "kind=ship | groupBy(user, function=[count(), sum(BytesOut, as=sum_BytesOut)], limit=max) | sort(sum_BytesOut, limit=5)",
        ),
        (
            "kind=ship | groupBy(user, function=collect(port, as=ports), limit=max) | ports=*",
            DROPPED,
            "collect() keeps the name port, so write port.",
            "kind=ship | groupBy(user, function=collect(port), limit=max) | port=*",
        ),
        (
            "kind=ship | groupBy(user, function=count(port, distinct=true, as=uniquePorts), limit=max) | uniquePrts > 5",
            DROPPED,
            "Available fields are uniquePorts, user. If this is a misspelling of uniquePorts, write uniquePorts. Otherwise, put the filter on uniquePrts before groupBy().",
            "kind=ship | groupBy(user, function=count(port, distinct=true, as=uniquePorts), limit=max) | uniquePorts > 5",
        ),
        (
            "kind=ship | groupBy(user, function=count(port, distinct=true, as=uniquePorts), limit=max) | sort(uniqueProts, limit=5)",
            DROPPED,
            "Available fields are uniquePorts, user. If this is a misspelling of uniquePorts, write uniquePorts. Otherwise, to keep one value of uniqueProts for each group, write",
            "kind=ship | groupBy(user, function=count(port, distinct=true, as=uniquePorts), limit=max) | sort(uniquePorts, limit=5)",
        ),
        (
            "kind=ship | groupBy(hostname, limit=max) | sort(hostnames, limit=5)",
            DROPPED,
            "If this is a misspelling of hostname, write hostname. Otherwise, to keep one value of hostnames for each group, write",
            "kind=ship | groupBy(hostname, limit=max) | sort(hostname, limit=5)",
        ),
        (
            "kind=ship | groupBy(user, function=count(as=n), limit=max) | drop(n) | sort(_count, limit=5)",
            DROPPED,
            "Available fields are user. count(as=n) writes its result to n, but a later step leaves it out or renames it.",
            "kind=ship | groupBy(user, function=count(as=n), limit=max) | sort(n, limit=5)",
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
        "No earlier max() writes _max. Add max() of a field to the aggregate functions before this step.",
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
        // A short name, a name with another number and a name of the events are no misspelling.
        (
            "kind=ship | groupBy(user, function=count(as=hits), limit=max) | hit=5",
            "Put the filter on hit before groupBy().",
        ),
        (
            "kind=ship | groupBy(user, function=max(size, as=window10), limit=max) | window11=5",
            "user, window10. Put the filter on window11 before groupBy().",
        ),
        (
            "kind=ship | groupBy(user, function=max(size, as=window10), limit=max) | window1=5",
            "user, window10. Put the filter on window1 before groupBy().",
        ),
        (
            "kind=ship | uniquePrts=* | groupBy(user, function=count(as=uniquePorts), limit=max) | uniquePrts=5",
            "uniquePorts, user. Put the filter on uniquePrts before groupBy().",
        ),
        (
            "kind=ship | groupBy(uniquePorts, limit=max) | table([uniquePort, uniquePorts], limit=max)",
            "_count, uniquePorts. To keep uniquePort, write",
        ),
        // The step reads the field with the similar name as well, so the two are not the same.
        (
            "#event.kind=ship | select([event.kind]) | test(event.kind != #event.kind)",
            "To keep #event.kind, write [event.kind, #event.kind] in select().",
        ),
        (
            "kind=ship | groupBy(user, function=avg(size), limit=max) | test(size > _avg)",
            "_avg, user. To keep one value of size for each group, write",
        ),
    ] {
        advises(query, DROPPED, advice);
    }
    // The result has lost its name again, or the step has no place for one.
    answers(&[
        (
            "kind=ship | groupBy(user, function=avg(size), limit=max) | rename(_avg, as=mean) | sort(avg_size, limit=5)",
            "avg(size) writes its result to _avg, but a later step leaves it out or renames it.",
        ),
        (
            "kind=ship | groupBy(user, function=avg(size), limit=max) | select([user]) | sort(size, limit=5)",
            "avg(size) writes its result to _avg, but a later step leaves it out or renames it.",
        ),
        (
            "kind=ship | groupBy(user, function=sum(size), limit=max) | rename(_sum, as=total) | size > 5",
            "Put the filter on size before groupBy(). The steps in between then read the results of only those events. To keep size in the result, write function=[sum(size), collect(size)] in groupBy(). A further key changes the groups.",
        ),
        // With as=size, the result would have the name size_95.
        (
            "kind=ship | groupBy(user, function=percentile(size, percentiles=[95]), limit=max) | sort(size, limit=5)",
            "percentile(size, percentiles=[95]) writes its result to _95, so write _95.",
        ),
        (
            "kind=ship | groupBy(user, function=max(size, as=top), limit=max) | select([user]) | _max > 5",
            "No earlier max() writes _max.",
        ),
    ]);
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
                "write t := @timestamp - (@timestamp % 86400000) in its place and use t for _bucket. In the next step, use function=count().",
                "kind=ship | t := @timestamp - (@timestamp % 86400000) | groupBy([t, host], function=count(), limit=max) | sort(t, limit=max)",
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
        // The numbers of @timestamp have no days in a time zone, and a later step reads the time.
        (
            "kind=ship | bucket(span=1d, timezone=\"Europe/Oslo\") | groupBy([_bucket, host], limit=max) | sort(_bucket, limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=1d, timezone=\"Europe/Oslo\") | groupBy([_bucket, host], limit=max) | sort(_bucket, limit=max)",
        ),
        // `unit` converts the sum, which the next step reads.
        (
            "kind=ship | bucket(span=1h, function=sum(size, as=part), unit=\"bytes/bucket to Mbytes/day\") | groupBy([_bucket, host], function=sum(part), limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=1h, function=sum(size, as=part), unit=\"bytes/bucket to Mbytes/day\") | groupBy([_bucket, host], function=sum(part), limit=max)",
        ),
        (
            "kind=ship | bucket(span=1h, function=sum(size), unit=\"bytes/bucket to Mbytes/day\") | groupBy([_bucket, host], limit=max)",
            DROPPED,
            "| groupBy([hour, host], limit=max) in place of both steps.",
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], limit=max)"#,
        ),
        // `minSpan` makes the buckets two hours wide.
        (
            "kind=ship | bucket(span=1h, minSpan=2h) | groupBy([_bucket, host], limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=2h) | groupBy([_bucket, host], limit=max)",
        ),
        // At the end of summer time, two hours have the same text.
        (
            "kind=ship | bucket(span=1h, timezone=\"Europe/Oslo\") | groupBy([_bucket, host], limit=max)",
            DROPPED,
            "write t := @timestamp - (@timestamp % 3600000) | groupBy([t, host], limit=max) in place of both steps.",
            "kind=ship | t := @timestamp - (@timestamp % 3600000) | groupBy([t, host], limit=max)",
        ),
        // Spans from six hours on follow the time zone, shorter ones do not.
        (
            "kind=ship | bucket(span=6h, timezone=\"Europe/Oslo\") | groupBy([_bucket, host], limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=6h, timezone=\"Europe/Oslo\") | groupBy([_bucket, host], limit=max)",
        ),
        (
            "kind=ship | bucket(span=2h, timezone=\"Europe/Oslo\") | groupBy([_bucket, host], limit=max)",
            DROPPED,
            "write t := @timestamp - (@timestamp % 7200000) | groupBy([t, host], limit=max) in place of both steps.",
            "kind=ship | t := @timestamp - (@timestamp % 7200000) | groupBy([t, host], limit=max)",
        ),
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=sum(_count), limit=max)",
            DROPPED,
            "in its place and use hour for _bucket. In the next step, use function=count().",
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=count(), limit=max)"#,
        ),
        // Every result keeps its name, or the name under which a later step reads it.
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=[sum(_count, as=n), max(size, as=peak)], limit=max) | n > 5",
            DROPPED,
            "in its place and use hour for _bucket. In the next step, use function=[count(as=n), max(size, as=peak)].",
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=[count(as=n), max(size, as=peak)], limit=max) | n > 5"#,
        ),
        (
            "kind=ship | bucket(span=1h, function=[count(as=n), sum(size, as=part)]) | groupBy([_bucket, host], function=[sum(n), sum(part, as=whole), collect(user)], limit=max) | sort(_sum, limit=5)",
            DROPPED,
            "In the next step, use function=[count(as=_sum), sum(size, as=whole), collect(user)].",
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=[count(as=_sum), sum(size, as=whole), collect(user)], limit=max) | sort(_sum, limit=5)"#,
        ),
        // A later step reads the sum.
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=sum(_count), limit=max) | sort(_sum, limit=5)",
            DROPPED,
            "In the next step, use function=count(as=_sum).",
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=count(as=_sum), limit=max) | sort(_sum, limit=5)"#,
        ),
        // Two functions of the next step would write _count.
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=[sum(_count), count(user, distinct=true)], limit=max)",
            DROPPED,
            "In the next step, use function=[count(as=_sum), count(user, distinct=true)].",
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=[count(as=_sum), count(user, distinct=true)], limit=max)"#,
        ),
        (
            "kind=ship | bucket(span=1h, function=[min(size, as=low), max(size, as=peak)]) | groupBy([_bucket, host], function=[min(low), max(peak)], limit=max)",
            DROPPED,
            "In the next step, use function=[min(size), max(size)].",
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=[min(size), max(size)], limit=max)"#,
        ),
        // The next step is too long to show.
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=[count(as=number_of_events), collect(user), collect(port), collect(dock), collect(protocol)], limit=max)",
            DROPPED,
            r#"To keep dock, host, port, protocol and user, write hour := formatTime("%F %H:00", field=@timestamp) in its place and use hour for _bucket."#,
            r#"kind=ship | hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=[count(as=number_of_events), collect(user), collect(port), collect(dock), collect(protocol)], limit=max)"#,
        ),
        // The events have no other result of bucket(), so the step stays.
        (
            "kind=ship | bucket(span=1h) | _count > 10 | groupBy([_bucket, host], limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=1h) | _count > 10 | groupBy([_bucket, host], limit=max)",
        ),
        (
            "kind=ship | bucket(span=1h, function=count(user, distinct=true, as=n)) | groupBy([_bucket, host], function=sum(n), limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=1h, function=count(user, distinct=true, as=n)) | groupBy([_bucket, host], function=sum(n), limit=max)",
        ),
        (
            "kind=ship | bucket(span=1h, function=sum(size, as=part)) | groupBy([_bucket, host], function=max(part), limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=1h, function=sum(size, as=part)) | groupBy([_bucket, host], function=max(part), limit=max)",
        ),
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=[sum(_count), collect(?{column=user})], limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=1h, function=[count(), collect(user)]) | groupBy([_bucket, host], function=[sum(_count), collect(?{column=user})], limit=max)",
        ),
        (
            "kind=ship | bucket(span=1h, function=count(as=n)) | groupBy([_bucket, n, host], limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=1h, function=count(as=n)) | groupBy([_bucket, n, host], limit=max)",
        ),
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=avg(_count), limit=max)",
            DROPPED,
            "To keep host, write field=[host] and limit=500 in bucket().",
            "kind=ship | bucket(field=[host], limit=500, span=1h) | groupBy([_bucket, host], function=avg(_count), limit=max)",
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
    // A filter on one of the fields belongs in front, and another step works with the hours.
    answers(&[
        (
            "kind=ship | bucket(field=@timestamp, span=1h) | _bucket > 5 host=web",
            "Put the filter on host before bucket(). To keep host in the result, write function=[count(), collect(host)] in bucket().",
        ),
        // The events have no _count.
        (
            "kind=ship | bucket(span=1h) | groupBy([_bucket, _count, host], function=sum(_count), limit=max)",
            "To keep host, write field=[host] and limit=500 in bucket(). A further key changes the groups.",
        ),
        (
            "kind=ship | bucket(span=1h) | sort(_bucket, limit=10) | groupBy([_bucket, host], limit=max)",
            "To keep host, write field=[host] and limit=500 in bucket(). A further key changes the groups, also for the steps in between.",
        ),
        (
            "kind=ship | bucket(span=1h) | zone := \"west\" | groupBy([_bucket, host, zone], limit=max)",
            "To keep host, write field=[host] and limit=500 in bucket(). A further key changes the groups, also for the steps in between.",
        ),
        (
            "kind=ship | bucket(span=1h) | select([_bucket]) | groupBy([_bucket, host], limit=max)",
            "To keep host, write field=[host] and limit=500 in bucket() and [_bucket, host] in select(). A further key changes the groups, also for the steps in between.",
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
            "To keep host, write field=[user, host] in the earlier groupBy(). A further key changes the groups.",
            "kind=ship | groupBy(field=[user, host], limit=max) | groupBy([user, host], limit=max)",
        ),
        // selectLast() has one event of each user, and count() reads all of them.
        (
            "kind=ship | groupBy(user, function=[count(), selectLast([port])], limit=max) | groupBy(host, function=sum(_count), limit=max)",
            DROPPED,
            "To keep host, write field=[user, host] in the earlier groupBy(). A further key changes the groups.",
            "kind=ship | groupBy(field=[user, host], function=[count(), selectLast([port])], limit=max) | groupBy(host, function=sum(_count), limit=max)",
        ),
        // The steps between the two then read one row for each user.
        (
            "kind=ship | count(as=n) | n > 5 | groupBy(user, limit=max)",
            DROPPED,
            "To keep user, write groupBy([user], function=count(as=n), limit=max) in place of count(). The steps in between then work on each group.",
            "kind=ship | groupBy([user], function=count(as=n), limit=max) | n > 5 | groupBy(user, limit=max)",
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
        (
            "kind=ship | timeChart(span=1h, series=dock) | groupBy([_bucket, dock, host], limit=max)",
            DROPPED,
            "To keep host, use bucket() with field=[dock, host] and limit=500 in place of timeChart().",
            "kind=ship | bucket(span=1h, field=[dock, host], limit=500) | groupBy([_bucket, dock, host], limit=max)",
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
        "To keep host, write field=[user, host] in the earlier groupBy().",
        "To keep size, write function=[count(), sum(size, as=size)] in the earlier groupBy().",
    ] {
        advises(
            "kind=ship | groupBy(user, limit=max) | groupBy(host, function=sum(size), limit=max)",
            DROPPED,
            advice,
        );
    }
}

/// A step that shows a field can read the list of its values. A step that calculates, compares or
/// sorts needs one value in each row.
#[test]
fn what_keeps_a_lost_field_follows_from_how_it_is_read() {
    for step in [
        "sort(size, limit=5)",
        "share := size / _count",
        "table([user, size], sortby=size, limit=max)",
        "format(\"%.2f\", field=[size], as=text)",
        "case { size > 5 | big := 1; * }",
        "size > 5 or _count > 5",
    ] {
        for keep in [
            "groupBy(user, function=[count(), selectLast([size])], limit=max)",
            "groupBy(user, function=[count(), sum(size, as=size)], limit=max)",
            "groupBy(user, function=[count(), max(size, as=size)], limit=max)",
            "groupBy(field=[user, size], limit=max)",
        ] {
            follows(&[(
                &format!("kind=ship | groupBy(user, limit=max) | {step}"),
                DROPPED,
                "To keep one value of size for each group, write function=[count(), selectLast([size])] in groupBy(). For a number, sum(size, as=size) or max(size, as=size) can take the place of selectLast(). For a row for each value, write field=[user, size] in groupBy().",
                &format!("kind=ship | {keep} | {step}"),
            )]);
        }
    }
    follows(&[
        // An address has no sum.
        (
            "kind=ship | groupBy(user, limit=max) | ipLocation(ip)",
            DROPPED,
            "To keep one value of ip for each group, write function=[count(), selectLast([ip])] in groupBy(). For a row for each value, write field=[user, ip] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), selectLast([ip])], limit=max) | ipLocation(ip)",
        ),
        (
            "kind=ship | count() | share := size / _count",
            DROPPED,
            "To keep one value of size, write [count(), selectLast([size])] in place of count().",
            "kind=ship | [count(), selectLast([size])] | share := size / _count",
        ),
        (
            "kind=ship | count() | share := size / _count",
            DROPPED,
            "For a row for each value, write groupBy([size], function=count(), limit=max) in place of count().",
            "kind=ship | groupBy([size], function=count(), limit=max) | share := size / _count",
        ),
        (
            "kind=ship | top(user) | sort(size, limit=5)",
            DROPPED,
            "To keep one value of size for each group, use groupBy() with selectLast([size]) among its functions, and sort() after it, in place of top().",
            "kind=ship | groupBy(user, function=[count(), selectLast([size])], limit=max) | sort(size, limit=5)",
        ),
        (
            "kind=ship | timeChart(span=1h) | sort(size, limit=5)",
            DROPPED,
            "use bucket() with selectLast([size]) among its functions in place of timeChart().",
            "kind=ship | bucket(span=1h, function=[count(), selectLast([size])]) | sort(size, limit=5)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | select([user, _count]) | sort(size, limit=5)",
            DROPPED,
            "write function=[count(), selectLast([size])] in groupBy() and [user, _count, size] in select().",
            "kind=ship | groupBy(user, function=[count(), selectLast([size])], limit=max) | select([user, _count, size]) | sort(size, limit=5)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | select([user, _count]) | sort(size, limit=5)",
            DROPPED,
            "For a row for each value, write field=[user, size] in groupBy() and [user, _count, size] in select().",
            "kind=ship | groupBy(field=[user, size], limit=max) | select([user, _count, size]) | sort(size, limit=5)",
        ),
        // The fields of one calculation go into one list.
        (
            "kind=ship | groupBy(user, limit=max) | limit := usual + 3 * spread",
            DROPPED,
            "To keep one value of spread and usual for each group, write function=[count(), selectLast([spread, usual])] in groupBy(). For numbers, a sum() or max() of each field, such as sum(spread, as=spread), can take the place of selectLast(). For a row for each value, write field=[user, spread, usual] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), selectLast([spread, usual])], limit=max) | limit := usual + 3 * spread",
        ),
        // The filter on the port still belongs in front of the aggregate.
        (
            "kind=ship | groupBy(user, limit=max) | port=443 and (size > 5 or _count > 5)",
            DROPPED,
            "To keep one value of size for each group, write function=[count(), selectLast([size])] in groupBy().",
            "kind=ship | port=443 | groupBy(user, function=[count(), selectLast([size])], limit=max) | size > 5 or _count > 5",
        ),
        // These steps show the values.
        (
            "kind=ship | groupBy(user, limit=max) | table([user, port], limit=max)",
            DROPPED,
            "Available fields are _count, user. To keep port, write function=[count(), collect(port)] in groupBy(). A further key changes the groups.",
            "kind=ship | groupBy(user, function=[count(), collect(port)], limit=max) | table([user, port], limit=max)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | format(\"%s on %s\", field=[user, port], as=line)",
            DROPPED,
            "To keep port, write function=[count(), collect(port)] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), collect(port)], limit=max) | format(\"%s on %s\", field=[user, port], as=line)",
        ),
        // A list of fields only needs the name.
        (
            "kind=ship | groupBy(user, function=selectLast([port]), limit=max) | groupBy([port, dock], limit=max)",
            DROPPED,
            "To keep dock, write [port, dock] in selectLast().",
            "kind=ship | groupBy(user, function=selectLast([port, dock]), limit=max) | groupBy([port, dock], limit=max)",
        ),
        (
            "kind=ship | selfJoin(user, where=[{port=1}, {port=2}], collect=[port]) | table([user, size], limit=max)",
            DROPPED,
            "To keep size, write collect=[port, size] in selfJoin().",
            "kind=ship | selfJoin(user, where=[{port=1}, {port=2}], collect=[port, size]) | table([user, size], limit=max)",
        ),
        (
            "kind=ship | series(collect=[port], separator=\",\") | table([port, size], limit=max)",
            DROPPED,
            "To keep size, write collect=[port, size] in series().",
            "kind=ship | series(collect=[port, size], separator=\",\") | table([port, size], limit=max)",
        ),
        // The earliest time stays the earliest one.
        (
            "kind=ship | groupBy(user, limit=max) | min(@timestamp, as=start)",
            DROPPED,
            "write function=[count(), min(@timestamp, as=first_time)] in groupBy() and read first_time.",
            "kind=ship | groupBy(user, function=[count(), min(@timestamp, as=first_time)], limit=max) | min(first_time, as=start)",
        ),
        (
            "kind=ship | groupBy(user, function=max(seen, as=last_time), limit=max) | table([user, last_time, @timestamp], limit=max)",
            DROPPED,
            "write function=[max(seen, as=last_time), max(@timestamp, as=last_seen)] in groupBy() and read last_seen.",
            "kind=ship | groupBy(user, function=[max(seen, as=last_time), max(@timestamp, as=last_seen)], limit=max) | table([user, last_time, last_seen], limit=max)",
        ),
        // The events still have each value, and the list passes them on.
        (
            "kind=ship | select([user]) | groupBy(user, limit=max) | sort(size, limit=5)",
            DROPPED,
            "To keep one value of size for each group, write [user, size] in select() and function=[count(), selectLast([size])] in groupBy().",
            "kind=ship | select([user, size]) | groupBy(user, function=[count(), selectLast([size])], limit=max) | sort(size, limit=5)",
        ),
        (
            "kind=ship | select([user]) | rate := size / weight",
            DROPPED,
            "To keep size and weight, write [user, size, weight] in select().",
            "kind=ship | select([user, size, weight]) | rate := size / weight",
        ),
        // The function has the field, but not among its results.
        (
            "kind=ship | groupBy(user, function=count(size), limit=max) | sort(size, limit=5)",
            DROPPED,
            "To keep one value of size for each group, write function=[count(size), selectLast([size])] in groupBy().",
            "kind=ship | groupBy(user, function=[count(size), selectLast([size])], limit=max) | sort(size, limit=5)",
        ),
        // Each field of the calculation takes its own way.
        (
            "kind=ship | groupBy(user, as=starts, limit=max) | rate := size / starts",
            DROPPED,
            "To keep one value of size for each group, write function=[count(), selectLast([size])] in groupBy().",
            "kind=ship | groupBy(user, function=[count(as=starts), selectLast([size])], limit=max) | rate := size / starts",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | rate := size / @timestamp",
            DROPPED,
            "To keep one value of size for each group, write function=[count(), selectLast([size])] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), selectLast([size]), max(@timestamp, as=last_time)], limit=max) | rate := size / last_time",
        ),
        // top() adds up partial sums, and these three only pass the value on.
        (
            "kind=ship | groupBy([user, dock], limit=max) | top(user, sum=size)",
            DROPPED,
            "To keep size, write function=[count(), sum(size, as=size)] in groupBy().",
            "kind=ship | groupBy([user, dock], function=[count(), sum(size, as=size)], limit=max) | top(user, sum=size)",
        ),
        (
            "kind=ship | groupBy([user, dock], limit=max) | top(user, max=size)",
            DROPPED,
            "To keep size, write function=[count(), max(size, as=size)] in groupBy().",
            "kind=ship | groupBy([user, dock], function=[count(), max(size, as=size)], limit=max) | top(user, max=size)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | selectFromMax(_count, include=[host])",
            DROPPED,
            "To keep host, write function=[count(), collect(host)] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), collect(host)], limit=max) | selectFromMax(_count, include=[host])",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | concat([user, host], as=both)",
            DROPPED,
            "To keep host, write function=[count(), collect(host)] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), collect(host)], limit=max) | concat([user, host], as=both)",
        ),
        // One element of an array is a field like others. A whole array is none.
        (
            "kind=ship | groupBy(user, limit=max) | rename(field=\"stops[0]\", as=first)",
            DROPPED,
            "To keep stops[0], write function=[count(), collect(stops[0])] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), collect(stops[0])], limit=max) | rename(field=\"stops[0]\", as=first)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | sort(stops[0], limit=5)",
            DROPPED,
            "write function=[count(), selectLast([stops[0]])] in groupBy().",
            "kind=ship | groupBy(user, function=[count(), selectLast([stops[0]])], limit=max) | sort(stops[0], limit=5)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | array:contains(\"stops[]\", value=west)",
            DROPPED,
            "\"stops[]\" is not available here; an earlier step removed it. No list of fields keeps a whole array, so read it before that step.",
            "kind=ship | array:contains(\"stops[]\", value=west) | groupBy(user, limit=max)",
        ),
        (
            "kind=ship | select([user]) | array:length(array=\"stops[]\", as=n, value=west)",
            DROPPED,
            "No list of fields keeps a whole array, so read it before select().",
            "kind=ship | array:length(\"stops[]\", as=n) | select([user, n])",
        ),
        // The other half of the condition needs the aggregate.
        (
            "kind=ship | groupBy(user, limit=max) | select([user]) | port=443 or _count > 5",
            DROPPED,
            "Available fields are user. To keep one value of port for each group, write function=[count(), selectLast([port])] in groupBy() and [user, port] in select().",
            "kind=ship | groupBy(user, function=[count(), selectLast([port])], limit=max) | select([user, port, _count]) | port=443 or _count > 5",
        ),
        // The fields of the events in the query of join() are not known, so both ways stay open.
        (
            "kind=ship | groupBy(user, limit=max) | join({kind=dock}, field=user) | table([user, site], limit=max)",
            DROPPED,
            "If the query in join() has site, write include=[site] in join(). Otherwise, to keep site, write function=[count(), collect(site)] in groupBy().",
            "kind=ship | groupBy(user, limit=max) | join({kind=dock}, field=user, include=[site]) | table([user, site], limit=max)",
        ),
        (
            "kind=ship | session(maxpause=1h) | groupBy(user, limit=max)",
            DROPPED,
            "session() returns only its result. Leave it out, or put it in function= of groupBy().",
            "kind=ship | groupBy(user, function=session(maxpause=1h), limit=max)",
        ),
        // The second function reads the result of the first one, so one list cannot hold both.
        (
            "kind=ship | count(as=n) | sum(n, as=total) | table([n, total])",
            DROPPED,
            "Available fields are total. To keep n, write [sum(n, as=total), collect(n)] in place of sum().",
            "kind=ship | count(as=n) | [sum(n, as=total), collect(n)] | table([n, total])",
        ),
        // The filter on n reads the first step, so its result stays there.
        (
            "kind=ship | count(as=n) | n > 5 | table([user, n], limit=max)",
            DROPPED,
            "To keep user, write [count(as=n), collect(user)] in place of count().",
            "kind=ship | [count(as=n), collect(user)] | n > 5 | table([user, n], limit=max)",
        ),
    ]);
    for step in [
        "math:abs(size, as=a)",
        "formatTime(\"%F\", field=size, as=day)",
    ] {
        advises(
            &format!("kind=ship | groupBy(user, limit=max) | {step}"),
            DROPPED,
            "For a number, sum(size, as=size) or max(size, as=size) can take the place of selectLast().",
        );
    }
    // A list that is read again, three steps, and steps that no form can show.
    answers(&[
        (
            "kind=ship | groupBy(user, limit=max) | select([user, size]) | sum(size)",
            "To keep size, write function=[count(), collect(size)] in groupBy(). A further key changes the groups. collect() writes all values into one text, so for a calculation in a later step use selectLast(), sum() or max().",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | table([user, size], limit=max)",
            "To keep size, write function=[count(), collect(size)] in groupBy(). A further key changes the groups.",
        ),
        (
            "kind=ship | select([user]) | table([user, size], limit=max) | sort(size, limit=5)",
            "To keep size, write [user, size] in select().",
        ),
        // Only the time and the sum are read again.
        (
            "kind=ship | groupBy(user, limit=max) | table([@timestamp, user, size], limit=500) | sort(@timestamp, limit=100)",
            "To keep @timestamp and size, write function=[count(), max(@timestamp, as=last_time), collect(size)] in groupBy() and read last_time. A further key changes the groups.",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | groupBy(user, function=[sum(size), collect(port)], limit=max) | sort(size, limit=5)",
            "To keep port and size, write function=[count(), sum(size, as=size), collect(port)] in the earlier groupBy(). A further key changes the groups.",
        ),
        (
            "kind=ship | groupBy([host, user], limit=max) | groupBy(host, limit=max) | sort(size, limit=5)",
            "To keep it, name it in each earlier select([...]) or table([...]), and add selectLast([size]) to the functions of each earlier groupBy() or bucket(). A further key changes the groups.",
        ),
        (
            "kind=ship | groupBy([host, user], limit=max) | groupBy(host, limit=max) | select([host]) | table([host, size], limit=max)",
            "To keep it, name it in each earlier select([...]) or table([...]), and add collect(size) to the functions of each earlier groupBy() or bucket(). A further key changes the groups.",
        ),
        (
            "kind=ship | groupBy([user, host], limit=max) | top(host) | table([host, size], limit=max)",
            "To keep it, name it in each earlier select([...]) or table([...]), and add collect(size) to the functions of each earlier groupBy() or bucket(). A further key changes the groups.",
        ),
        (
            "kind=ship | groupBy(host, limit=max) | select([host]) | min(@timestamp)",
            "To keep it, name it in each earlier select([...]) or table([...]). groupBy() and bucket() do not pass it on, so add min(@timestamp, as=first_time) to the functions of each earlier groupBy() or bucket() and use first_time in the steps after it.",
        ),
        (
            "kind=ship | case { dock=1 | select([user]); * | select([host]) } | avg(size)",
            "To keep it, name it in each earlier select([...]) or table([...]). groupBy() and bucket() do not pass on each value of it, so put avg(size) in their functions.",
        ),
        (
            "kind=ship | count(as=n) | n > 5 | table([user, n], limit=max)",
            "To keep user, write [count(as=n), collect(user)] in place of count().",
        ),
        (
            "kind=ship | top(user) | select([user]) | table([user, size], limit=max)",
            "To keep it, name it in each earlier select([...]) or table([...]), and add collect(size) to the functions of each earlier groupBy() or bucket(). A further key changes the groups.",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | neighbor([user], prefix=prev) | table([user, prev.size], limit=max)",
            "To get prev.size, write function=[count(), collect(size)] in groupBy() and [user, size] in neighbor().",
        ),
        // The table has no such column.
        (
            "defineTable(query={kind=dock}, include=[dock, crew], name=\"docks\") | kind=ship | groupBy(dock, limit=max) | match(file=\"docks\", field=dock, column=dock, include=[crew]) | concat([size], as=text)",
            "To keep size, write function=[count(), collect(size)] in groupBy(). A further key changes the groups.",
        ),
        (
            "kind=ship | groupBy(user, function=percentile(size, percentiles=[50, 90], as=p), limit=max) | drop(p_50) | sort(_percentile, limit=5)",
            "percentile(size, percentiles=[50, 90], as=p) writes its results to p_50 and p_90.",
        ),
        // The session has both names.
        (
            "kind=ship | session(function=count(as=durations)) | select([durations]) | _duration > 5",
            "Put the filter on _duration before select(). To keep _duration in the result, write [durations, _duration] in select().",
        ),
        // These two join the values into one text.
        (
            "kind=ship | select([user]) | series(collect=[port]) | sort(size, limit=5)",
            "series() does not pass on each value of size.",
        ),
        (
            "kind=ship | series(collect=[port], separator=\",\") | sum(size)",
            "series() does not pass on each value of size.",
        ),
        (
            "kind=ship | selfJoin(user, where=[{port=1}, {port=2}], collect=[port]) | sort(size, limit=5)",
            "selfJoin() does not pass on each value of size.",
        ),
    ]);
}

/// A list of the numbers in one text has no average, and a number that many events share is one key.
#[test]
fn a_calculation_needs_each_value() {
    let average = "groupBy() does not pass on each value of size. For a result in each group, put avg(size) in its functions. For a result over all events, leave groupBy() out.";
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
            "The earlier groupBy() does not pass on each value of port. For a result in each group, put count(port, distinct=true) in its functions under a name of its own. For a result over all events, leave the earlier groupBy() out.",
            "kind=ship | groupBy(host, function=count(port, distinct=true), limit=max)",
        ),
        (
            "kind=ship | top(user) | percentile(size)",
            DROPPED,
            "top() does not pass on each value of size. For a result over all events, leave top() out.",
            "kind=ship | percentile(size)",
        ),
        (
            "kind=ship | avg(size, as=mean) | avg(size, as=mean)",
            DROPPED,
            "The earlier avg() does not pass on each value of size. For a result over all events, leave the earlier avg() out.",
            "kind=ship | avg(size, as=mean)",
        ),
        // One value for each group cannot give the sum and the largest value of all events.
        (
            "kind=ship | groupBy(user, limit=max) | [sum(size), max(size)]",
            DROPPED,
            "groupBy() does not pass on each value of size. For a result in each group, put [sum(size), max(size)] in its functions. For a result over all events, leave groupBy() out.",
            "kind=ship | groupBy(user, function=[sum(size), max(size)], limit=max)",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | [min(@timestamp), max(@timestamp)]",
            DROPPED,
            "put [min(@timestamp), max(@timestamp)] in its functions. For a result over all events, leave groupBy() out.",
            "kind=ship | [min(@timestamp), max(@timestamp)]",
        ),
        (
            "kind=ship | select([user]) | groupBy(user, limit=max) | count(port, distinct=true)",
            DROPPED,
            "Write [user, port] in select(). groupBy() does not pass on each value of port.",
            "kind=ship | select([user, port]) | count(port, distinct=true)",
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
        "avg(a) in its functions.",
        "count(b) in its functions under a name of its own.",
        "percentile(c) in its functions.",
        "range(d) in its functions.",
        "stdDev(e) in its functions.",
    ] {
        advises(
            query,
            DROPPED,
            &format!("For a result in each group, put {function}"),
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
                "put avg(size) in its functions. For a result over all events, leave {name}() out."
            ),
        );
    }
    // Another step, or another function of the same step, reads the result of the group.
    answers(&[
        (
            "kind=ship | groupBy(user, limit=max) | _count > 5 | avg(size)",
            "groupBy() does not pass on each value of size. For a result in each group, put avg(size) in its functions.",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | [sum(_count, as=n), avg(size, as=mean)]",
            "groupBy() does not pass on each value of size. For a result in each group, put avg(size, as=mean) in its functions.",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | select([user]) | avg(size)",
            "groupBy() does not pass on each value of size. For a result in each group, put avg(size) in its functions.",
        ),
        // This count is a number of groups.
        (
            "kind=ship | groupBy(user, limit=max) | [count(as=users), avg(size)]",
            "groupBy() does not pass on each value of size. For a result in each group, put avg(size) in its functions.",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | groupBy(user, function=avg(size), limit=max)",
            "The earlier groupBy() does not pass on each value of size. For a result in each group, put avg(size) in its functions.",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | _count > 5 | count(port, distinct=true)",
            "groupBy() does not pass on each value of port. For a result in each group, put count(port, distinct=true) in its functions under a name of its own.",
        ),
        // The list goes into the group as a whole.
        (
            "kind=ship | groupBy(user, limit=max) | [collect(size), avg(size)]",
            "groupBy() does not pass on each value of size. For a result in each group, put [collect(size), avg(size)] in its functions. For a result over all events, leave groupBy() out.",
        ),
        // Too long to show, or with a value that can change.
        (
            "kind=ship | groupBy(user, limit=max) | [avg(http_response_body_bytes), percentile(http_response_body_bytes, percentiles=[50, 90, 95, 99]), range(http_response_body_bytes)]",
            "groupBy() does not pass on each value of http_response_body_bytes. For a result in each group, put this calculation in its functions. For a result over all events, leave groupBy() out.",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | avg(?{measure=size})",
            "groupBy() does not pass on each value of size. For a result in each group, put this calculation in its functions. For a result over all events, leave groupBy() out.",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | percentile(network_http_response_body_bytes, percentiles=[1, 5, 10, 25, 50, 75, 90, 95, 99], accuracy=0.001, as=response_size)",
            "groupBy() does not pass on each value of network_http_response_body_bytes. For a result in each group, put this calculation in its functions. For a result over all events, leave groupBy() out.",
        ),
        // selectLast() passes on one event of each group with all of its fields.
        (
            "kind=ship | groupBy(host, function=selectLast([user]), limit=max) | avg(size)",
            "To keep size, write [user, size] in selectLast().",
        ),
        (
            "kind=ship | sum(paid) | count(as=n) | count(as=m) | table([_sum, n, m], limit=max)",
            "An aggregate passes on only its result. Put all in one step: write [sum(paid), count(as=n), count(as=m)].",
        ),
        // The step in between reads the first count.
        (
            "kind=ship | count(as=n) | n > 5 | avg(size)",
            "An aggregate passes on only its result. Put both in one step: write [count(as=n), avg(size)] in place of count().",
        ),
    ]);
    // With a rounded time in place of bucket(), the calculation still has each value.
    advises(
        "kind=ship | bucket(span=1h) | groupBy([_bucket, host], function=avg(size), limit=max)",
        DROPPED,
        r#"'size' is not among the known projected/aggregate outputs. Available fields are _bucket, _count. bucket() is an aggregate and drops the other fields. To keep host and size, write hour := formatTime("%F %H:00", field=@timestamp) | groupBy([hour, host], function=avg(size), limit=max) in place of both steps."#,
    );
    advises(
        "kind=ship | groupBy(user, limit=max) | groupBy(user, function=[avg(size), collect(host)], limit=max)",
        DROPPED,
        "To keep host, write function=[count(), collect(host)] in the earlier groupBy().",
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
        // The functions are too long for the message.
        (
            "kind=ship | groupBy(user, function=sum(bytes_that_the_server_sent_to_the_client, as=sent_to_the_client), function=sum(bytes_that_the_client_sent_to_the_server, as=sent_to_the_server), limit=max) | sent_to_the_server > 5",
            DROPPED,
            "Put the functions of groupBy() in one list.",
            "kind=ship | groupBy(user, function=[sum(bytes_that_the_server_sent_to_the_client, as=sent_to_the_client), sum(bytes_that_the_client_sent_to_the_server, as=sent_to_the_server)], limit=max) | sent_to_the_server > 5",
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
    const KEYS: &str = "To keep it, name it in each earlier select([...]) or table([...]), and add it to the keys of each earlier groupBy() or bucket(). A further key changes the groups.";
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
            "To keep it, name it in each earlier select([...]) or table([...]), and add sum(size, as=size) to the functions of each earlier groupBy() or bucket(). A further key changes the groups.",
        ),
        (
            "kind=ship | sort(size) | table([port, size]) | head(?{rows=500})",
            "CQL_SORT_HEAD",
            "Use table([...], sortby=FIELD, order=ORDER, limit=N) to set its order, or set the intended limit in sort and use select([...]).",
        ),
        (
            "kind=ship | sort(size, limit=max) | table([port, size], limit=max) | head(?{rows=500})",
            "CQL_SORT_HEAD",
            "Use table([...], sortby=FIELD, order=ORDER, limit=N) to set its order, or set the intended limit in sort and use select([...]).",
        ),
        (
            "kind=ship | sort(size) | table([port, size], limit=max) | head(?{rows=500})",
            "CQL_DEFAULT_ROW_LIMIT",
            "Set limit=max (or an explicit limit), or move aggregation before sort().",
        ),
        (
            "kind=ship | groupBy(user, limit=max) | select([user, ?{metric=_count}]) | table([user, size], limit=max)",
            DROPPED,
            "To keep it, name it in each earlier select([...]) or table([...]), and add collect(size) to the functions of each earlier groupBy() or bucket(). A further key changes the groups.",
        ),
        (
            "kind=ship | select([user, ?{metric=size}]) | groupBy(user, limit=max) | avg(port)",
            DROPPED,
            "To keep it, name it in each earlier select([...]) or table([...]). groupBy() and bucket() do not pass on each value of it, so put avg(port) in their functions.",
        ),
        (
            "kind=ship | groupBy(user, function=avg(?{metric=size}), limit=max) | avg_size > 5",
            DROPPED,
            "avg(size) writes its result to _avg, so write _avg.",
        ),
        (
            "kind=ship | groupBy(?{key=user}, function=avg(size), limit=max) | avg_size > 5",
            DROPPED,
            "To read it as avg_size, write avg(size, as=avg_size).",
        ),
        (
            "kind=ship | groupBy(user, function=avg(?{metric=size}), as=mean, limit=max) | mean > 5",
            DROPPED,
            "To name the result, move as=mean into the function in groupBy().",
        ),
        (
            "kind=ship | groupBy(user, function=sum(?{metric=size}, as=total), function=max(port, as=top), limit=max) | top > 5",
            DROPPED,
            "Put the functions of groupBy() in one list.",
        ),
        (
            "kind=ship | sum(?{metric=size}) | sum(port)",
            DROPPED,
            "An aggregate passes on only its result. Put both in one step, and give each result its own name with as=.",
        ),
        (
            "kind=ship | groupBy(user, function=sum(?{metric=size}), limit=max) | _count > 5",
            DROPPED,
            "No earlier count() writes _count. Add count() to the aggregate functions before this step.",
        ),
        (
            "kind=ship | table([user], limit=max) | match(file=\"sites.csv\", field=user, include=[?{column=dept}], strict=false) | site=*",
            DROPPED,
            "If site is a column of sites.csv, add site to include in match(). Otherwise, to keep site, write [user, site] in table().",
        ),
        (
            "kind=ship | table([user], limit=max) | join({kind=?{sort=dock}}, field=user) | site=*",
            DROPPED,
            "If the query in join() has site, write include=[site] in join(). Otherwise, to keep site, write [user, site] in table().",
        ),
        (
            "kind=ship | sort(-size, limit=?{rows=500})",
            "CQL_UNSUPPORTED_ARGUMENT_EXPRESSION",
            "Write a form such as sort(_count, order=desc).",
        ),
        (
            "kind=ship | table([@timestamp, user], limit=max, sortby=@timestamp) | neighbor([?{key=user}], prefix=prev) | prev.port=*",
            DROPPED,
            "To get prev.port, write [@timestamp, user, port] in table() and add port to the fields of neighbor().",
        ),
        (
            "kind=ship | groupBy(?{key=user}, limit=max) | avg(size)",
            DROPPED,
            "put avg(size) in its functions. For a result over all events, leave groupBy() out.",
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
        // The head() after the table says how many rows are asked for.
        (
            "kind=ship | sort(size) | table([port, size]) | head(500)",
            DEFAULT_LIMIT,
            "table() has its own order, so write table([port, size], sortby=size, order=desc, limit=500) in place of sort(), table() and head().",
            "kind=ship | table([port, size], sortby=size, order=desc, limit=500)",
        ),
        (
            "kind=ship | sort(size, limit=1000) | table([port, size]) | head(500)",
            SORT_HEAD,
            "Use table([port, size], sortby=size, order=desc, limit=500) in place of table() and head() to set its order",
            "kind=ship | table([port, size], sortby=size, order=desc, limit=500)",
        ),
        (
            "kind=ship | sort(size) | table([port, size], limit=20) | head(500)",
            DEFAULT_LIMIT,
            "so write table([port, size], sortby=size, order=desc, limit=20) in place of sort(), table() and head().",
            "kind=ship | table([port, size], sortby=size, order=desc, limit=20)",
        ),
        (
            "kind=ship | sort(size) | port=west | table([port, size]) | head(500)",
            DEFAULT_LIMIT,
            "Write table([port, size], sortby=size, order=desc, limit=500) in place of table() and head(), and leave sort() out.",
            "kind=ship | port=west | table([port, size], sortby=size, order=desc, limit=500)",
        ),
        (
            "kind=ship | sort(size) | drop(size) | table([port]) | head(500)",
            DEFAULT_LIMIT,
            "Write sort(size, limit=500) in place of sort() and select([port]) in place of table() and head().",
            "kind=ship | sort(size, limit=500) | drop(size) | select([port])",
        ),
        // tail() does not read the order of the table.
        (
            "kind=ship | sort(size, limit=max) | table([port, size], limit=max) | tail(5)",
            SORT_HEAD,
            "Use table([port, size], sortby=size, order=desc, limit=max) to set its order",
            "kind=ship | table([port, size], sortby=size, order=desc, limit=max)",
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
        (
            "kind=ship | sort(size, order=asc) | sort(port) | table([port, size]) | head(500)",
            DEFAULT_LIMIT,
            "so write table([port, size], sortby=[port, size], order=[desc, asc], limit=500) in place of both sorts, table() and head().",
            "kind=ship | table([port, size], sortby=[port, size], order=[desc, asc], limit=500)",
        ),
    ]);
    // The first sort cuts the rows, so the second one orders fewer of them.
    advises(
        "kind=ship | sort(size, limit=10) | sort(port) | head(3)",
        SORT_HEAD,
        "Use sort(port, limit=3)",
    );
    // The first sort tells 1 from 01, so one key cannot stand for both sorts.
    advises(
        "kind=ship | sort([size, port], type=string) | sort(size) | head(3)",
        SORT_HEAD,
        "Use sort(size, limit=3)",
    );
}

#[test]
fn a_chart_is_scaled_on_the_field_it_returns() {
    const UNIT: &str = "CQL_CHART_UNIT";
    for (function, unit, field, divisor) in [
        ("function=count(as=hits), ", "MB", "hits", "1000000"),
        ("function=count(), ", "MB", "_count", "1000000"),
        ("", "MB", "_count", "1000000"),
        ("function=sum(size), ", "GB", "_sum", "1000000000"),
        (
            "function=sum(size), ",
            "bytes/bucket to Ki bytes/bucket",
            "_sum",
            "1024",
        ),
        ("function=[sum(size), count()], ", "MB", "_sum", "1000000"),
        ("function=selectLast([size]), ", "MB", "size", "1000000"),
    ] {
        for chart in ["timeChart", "bucket"] {
            let scaled = format!("{field} := {field} / {divisor}");
            follows(&[(
                &format!("kind=ship | {chart}({function}span=1d, unit=\"{unit}\")"),
                UNIT,
                &format!(
                    "Leave out unit. For another scale, calculate after the chart, such as {scaled}."
                ),
                &format!("kind=ship | {chart}({function}span=1d) | {scaled}"),
            )]);
        }
    }
    follows(&[
        (
            r#"kind=ship | timeChart(function=sum(size, as=load), span=1d, unit="bytes to TB")"#,
            UNIT,
            "Leave out unit and calculate after the chart, such as load := load / 1000000000000.",
            "kind=ship | timeChart(function=sum(size, as=load), span=1d) | load := load / 1000000000000",
        ),
        // A rate per time also depends on the span, and the chart reads G.
        (
            r#"kind=ship | timeChart(function=sum(size, as=load), span=1h, unit="bytes to TB/day")"#,
            UNIT,
            "does not change the scale. Use the prefix G.",
            r#"kind=ship | timeChart(function=sum(size, as=load), span=1h, unit="bytes to GB/day")"#,
        ),
        // The unit belongs to the second function, and the first one keeps its own.
        (
            r#"kind=ship | timeChart(function=[sum(size), max(size)], span=1h, unit=["bytes/bucket to Mbytes/day", "MB"])"#,
            UNIT,
            r#"Write a name such as "events" in its place. For another scale, calculate after the chart, such as _max := _max / 1000000."#,
            r#"kind=ship | timeChart(function=[sum(size), max(size)], span=1h, unit=["bytes/bucket to Mbytes/day", "events"]) | _max := _max / 1000000"#,
        ),
    ]);
    for (function, unit, advice) in [
        // This name has no plain form in a calculation.
        (
            r#"sum(size, as="all loads")"#,
            "MB",
            "Leave out unit. For another scale, calculate after the chart.",
        ),
        // The chart takes the first letter for a prefix, but the name says nothing about a scale.
        (
            "sum(size)",
            "ms",
            "Leave out unit. For another scale, calculate after the chart.",
        ),
        // One division by the size of the prefix does not convert these.
        (
            "sum(size)",
            "KB to MB",
            "Leave out unit. For another scale, calculate after the chart.",
        ),
        (
            "sum(size)",
            "events/s to K events",
            "Leave out unit. For another scale, calculate after the chart.",
        ),
        (
            "sum(size)",
            "TB to bytes",
            "Leave out unit and calculate after the chart.",
        ),
        (
            "sum(size)",
            "TB to GB/hour",
            "Leave out unit and calculate after the chart.",
        ),
    ] {
        advises(
            &format!("kind=ship | timeChart(function={function}, span=1d, unit=\"{unit}\")"),
            UNIT,
            advice,
        );
    }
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
    // SQL reads a word without quotes as a column.
    for (condition, note) in [
        (
            "dock = pier",
            "Write dock=pier | select([crew]). This compares with the text pier. For a field of that name, write test(dock == pier) as a step of its own.",
        ),
        (
            "dock != pier AND load = 5",
            "Write dock != pier AND load = 5 | select([crew]). This compares with the text pier. For a field of that name, write test(dock != pier) as a step of its own.",
        ),
        (
            "dock = pier OR load = 5",
            "Write (dock = pier OR load = 5) | select([crew]). This compares with the text pier.",
        ),
        (
            "dock = pier AND port = harbor AND quay = pier",
            "Write dock = pier AND port = harbor AND quay = pier | select([crew]). This compares with the texts harbor and pier. For fields of those names, write test(dock == pier) | test(port == harbor) | test(quay == pier) as steps of their own.",
        ),
        (
            "dock = pier AND (port = harbor OR load = 5)",
            "Write dock = pier AND (port = harbor OR load = 5) | select([crew]). This compares with the texts harbor and pier.",
        ),
        ("dock = \"pier\"", "Write dock=\"pier\" | select([crew])."),
        ("open = true", "Write open=true | select([crew])."),
    ] {
        let statement = format!("SELECT crew FROM ships WHERE {condition}");
        let found = check(&statement).diagnostics;
        assert!(
            found.iter().any(|found| found.message.ends_with(note)),
            "{statement}: {found:?}"
        );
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

#[test]
fn a_correction_for_every_stage_takes_little_time() {
    let start = std::time::Instant::now();
    let result = check(&["where x=1"; 100].join(" | "));
    let time = start.elapsed();
    let corrected = |diagnostic: &&cqlmatic::contracts::Diagnostic| {
        diagnostic.code == "CQL_BARE_COMMAND_WORD" && diagnostic.message.contains(" Write x=1.")
    };
    let corrected = result.diagnostics.iter().filter(corrected).count();
    assert_eq!(corrected, 100, "{:?}", result.diagnostics.first());
    // An unoptimized build needs one to two seconds.
    assert!(time.as_secs() < 20, "{time:?}");
}
