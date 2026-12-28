use cqlmatic::{
    app,
    contracts::{Acceptance, Analysis, CheckRequest, Context, Outcome},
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
