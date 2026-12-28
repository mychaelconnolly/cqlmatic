use cqlmatic::{app, contracts::*};
use proptest::prelude::*;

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

fn form(query: &str, expected: &str) -> Analysis {
    let result = check(query);
    assert!(
        result.diagnostics.iter().any(|d| {
            d.message
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .contains(
                    &expected
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>(),
                )
        }),
        "{query}: expected {expected:?}, got {:?}",
        result.diagnostics
    );
    result
}

fn repair(query: &str, expected: &str, corrected: &str) {
    for query in [query.to_owned(), format!("{query} // note")] {
        let result = form(&query, expected);
        assert_ne!(result.outcome, Outcome::Ready, "{query}");
    }
    let result = check(corrected);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{corrected}: {:?}",
        result.diagnostics
    );
}

#[test]
fn a_comment_behind_a_step_does_not_change_its_advice() {
    let said = |query: &str| {
        let result = check(query);
        let messages = result.diagnostics.into_iter().map(|d| (d.code, d.message));
        (result.outcome, messages.collect::<Vec<_>>())
    };
    for steps in [
        &["fruit is null"][..],
        &["fruit is not null"],
        &["rare fruit"],
        &["x := trunc(size)"],
        &["x := bin(size, 100)"],
        &[r#"x := grower.split("@")[0]"#],
        &["x := size > 5 ? 1 : 2"],
        &["bucket(span=2 hours, function=count())"],
        &["stats avg(size) as mean, stdev(size) as spread by crate_id"],
        &["stats count by fruit", "sort -count", "head 7"],
        &[
            "stats count by fruit, crate_id",
            "where count > 3",
            "sort - count",
            "head 40",
        ],
        &["bin _time span=10m", "stats count by _time, crate_id"],
        &[
            "where size == 4",
            "summarize count() by fruit",
            "order by count_ desc",
            "take 6",
        ],
        &[
            "groupBy(fruit, limit=max)",
            "sort _count desc",
            "head 30000",
        ],
        &["sum(size, as=stock)", "share = stock/3"],
    ] {
        let steps = [&["#type=orchard"], steps].concat();
        let plain = said(&steps.join(" | "));
        assert!(!plain.1.is_empty(), "{steps:?}");
        for between in [" // a note\n| ", " /* a note */ | "] {
            let query = format!("{} // a note", steps.join(between));
            assert_eq!(said(&query), plain, "{query}");
        }
    }
}

#[test]
fn comment_spelling() {
    for (query, expected, fixed) in [
        (
            "## orchard\nfruit=pear",
            "// orchard",
            "// orchard\nfruit=pear",
        ),
        (
            "# Orchard list\nfruit=pear",
            "// Orchard list",
            "// Orchard list\nfruit=pear",
        ),
        (
            "--Orchard list for July\nfruit=pear",
            "// Orchard list for July",
            "// Orchard list for July\nfruit=pear",
        ),
        (
            "--- the July list\nfruit=pear",
            "// the July list",
            "// the July list\nfruit=pear",
        ),
        (
            "size=4 # stock\n| count()",
            "// stock",
            "size=4 // stock\n| count()",
        ),
        (
            "size=4 -- stock\n| count()",
            "// stock",
            "size=4 // stock\n| count()",
        ),
        (
            "#fruit queue notes\nsize=4",
            "// fruit queue notes",
            "// fruit queue notes\nsize=4",
        ),
        (
            "fruit=pear\n # index\n| count()",
            "// index",
            "fruit=pear\n // index\n| count()",
        ),
        (
            "fruit=pear | # stage note\n count()",
            "// stage note",
            "fruit=pear | // stage note\n count()",
        ),
        ("count() # tally", "// tally", "count() // tally"),
        ("count() -- tally", "// tally", "count() // tally"),
        (
            "fruit=pear | join({groupBy(crate_id, limit=max) -- by crate\n}, field=crate_id, max=100)",
            "// by crate",
            "fruit=pear | join({groupBy(crate_id, limit=max) // by crate\n}, field=crate_id, max=100)",
        ),
        (
            "size=4 # JSON? {\n| count()",
            "// JSON? {",
            "size=4 // JSON? {\n| count()",
        ),
        (
            "case { ready=yes # note\n | label := 1; * }",
            "// note",
            "case { ready=yes // note\n | label := 1; * }",
        ),
    ] {
        repair(query, expected, fixed);
    }
}

proptest! {
    #[test]
    fn generated_comment_placement(
        value in 0_u16..4096,
        note in "[a-z]{2,12} [a-z]{2,12}",
        position in 0..6_usize,
        op in prop::sample::select(vec!["=", ">=", "<="]),
        aggregate in prop::sample::select(vec!["count()", "sum(stock)", "max(stock)"]),
    ) {
        let filter = format!("stock{op}{value}");
        let (before, after) = match position {
            0 => ("".into(), format!("\n{filter} | {aggregate}")),
            1 => (format!("{filter} "), format!("\n| {aggregate}")),
            2 => (format!("{filter} | "), format!("\n {aggregate}")),
            3 => (format!("{filter} | {aggregate} "), "".into()),
            4 => (format!("{filter}\n  "), format!("\n| {aggregate}")),
            _ => (format!("{filter} | {aggregate}\n  "), "\n".into()),
        };
        prop_assert_eq!(check(&format!("{before}// {note}{after}")).outcome, check(&format!("{filter} | {aggregate}")).outcome);
        for marker in ["#", "--"] {
            let source = format!("{before}{marker} {note}{after}");
            let outcome = form(&source, &format!("// {note}")).outcome;
            prop_assert_ne!(outcome, Outcome::Ready, "{:?}", source);
        }
    }
}

#[test]
fn fallback_time_declarations_and_reserved_text() {
    for word in ["else", "default", "otherwise", "_", "ELSE", "OtherWise"] {
        let fixed = "case { fresh=yes | cost := 6; * | cost := 2 | item := 8 }";
        let query = fixed.replace("; *", &format!("; {word}"));
        repair(&query, "* | cost := 2 | item := 8", fixed);
    }
    for (name, value, span) in [
        ("start", "-8h", "8h"),
        ("start", "\"-5d\"", "5d"),
        ("start", "-28m", "28m"),
        ("start", "-6w", "6w"),
        ("start", "-12s", "12s"),
    ] {
        let fixed = format!("setTimeInterval(start={span}) | count()");
        repair(
            &format!("{name}={value} | count()"),
            &format!("setTimeInterval(start={span})"),
            &fixed,
        );
    }
    for query in ["end=now", "end=\"now\"", "end=-4h", "start=now"] {
        assert_eq!(check(query).outcome, Outcome::NeedsFix, "{query}");
    }
    for (keyword, operator, target) in [
        ("var", "=", "charge"),
        ("const", "=", "new_value"),
        ("var", ":=", "units"),
        ("CONST", ":=", "budget"),
        ("let", ":=", "tally"),
        ("let", "=", "width"),
    ] {
        let fixed = format!("{target} := 47");
        repair(
            &format!("fruit=pear | {keyword} {target} {operator} 47"),
            &fixed,
            &format!("fruit=pear | {fixed}"),
        );
    }
    for query in [
        "oak if ash",
        "if",
        "tag=x | iF | count()",
        "not IF",
        "not If",
        "tag=x or if",
    ] {
        let result = check(query);
        assert_ne!(result.outcome, Outcome::Ready, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_RESERVED_WORD"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn text_templates_are_warnings() {
    for (query, expected) in [
        (
            r#"label := "${fruit}-${basket}""#,
            r#"format("%s-%s", field=[fruit, basket])"#,
        ),
        (
            r#"label := "{fruit}/{basket}""#,
            r#"format("%s/%s", field=[fruit, basket])"#,
        ),
        (
            r#"label := "cart: {basket} (25%)""#,
            r#"format("cart: %s (25%%)", field=[basket])"#,
        ),
        (
            r#"label := "{row.kind}={row.kind}""#,
            r#"format("%s=%s", field=[row.kind, row.kind])"#,
        ),
        (
            r#"label := "item={#type}""#,
            r#"format("item=%s", field=[#type])"#,
        ),
    ] {
        let result = form(query, expected);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            check(&format!("label := {expected}")).outcome,
            Outcome::Ready
        );
    }
}

#[test]
fn ordinary_lookalikes_are_ready() {
    for query in [
        "#type=orchard",
        "#note",
        "#topic equals",
        "#12 reboot",
        "case { fresh=yes | cost := 6; true | cost := 2 }",
        "item=pear #note",
        "#note item=pear",
        "#note=pear green",
        "item=pear --force",
        "log --force",
        "--force",
        "item=pear | --force | count()",
        "--force --quiet",
        "--force or --quiet",
        "--force quietly",
        "-----BEGIN RSA PRIVATE KEY-----",
        "item=pear--force",
        r##""# note""##,
        r#"detail="-- orchard""#,
        r##"detail="# 5""##,
        r###""## illustrated""###,
        "item=pear // note\n| count()",
        "/* # not a line comment */ item=pear",
        "item=/x# m-- k/",
        r#"note="some $text {and words}""#,
        "case { fresh=yes | cost := 6; * | cost := 2 }",
        r#"case { fresh=yes | cost := 6; "else" | cost := 2 }"#,
        r#"case { else=on | cost := 6; * | cost := 2 }"#,
        "case { otherwise on | cost := 6; * | cost := 2 }",
        "case { else | cost := 6; * | cost := 2 }",
        "start=5",
        "start=october",
        "end=2030",
        "end!=now",
        "end=nowhere",
        "start := -1 | start=-2",
        "start := -3 | start=\"-4h\"",
        "item=start",
        "if=5",
        "item=if",
        r#""if""#,
        "if-none",
        r#"label := if(size > 3, then="wide", else="narrow")"#,
        r#"label := "{stock:03d}""#,
        r#"label := "{x}-{not a field}""#,
        r#"label := "a dollar $5""#,
        "path=usr/bin",
        "bucket(span=2h, function=count())",
        "fruit=pear | tally := count()",
        "case { fresh=yes | cost := 6; _=small | cost := 2 }",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
        if query.starts_with("label :=") {
            assert!(
                !result
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "CQL_TEXT_TEMPLATE"),
                "{query}"
            );
        }
    }
}

#[test]
fn borrowed_control_flow() {
    for (written, fixed) in [
        (
            "grade := fresh ? 1 : 2",
            "grade := if(fresh, then=1, else=2)",
        ),
        (
            "grade := if true then 1 else 2",
            "grade := if(true, then=1, else=2)",
        ),
        (
            r#"if basket IN ("dry", "fresh") { grade := 9 } else { grade := 2 }"#,
            r#"case { in(basket, values=["dry", "fresh"]) | grade := 9; * | grade := 2 }"#,
        ),
        (
            "grade := CASE WHEN size == 19 THEN 1 END",
            "case { test(size == 19) | grade := 1; * }",
        ),
        (
            "case { fresh=yes : charge := 4; default : charge := 9 }",
            "case { fresh=yes | charge := 4; * | charge := 9 }",
        ),
        (
            r#"case { fresh == "yes" => charge := 4; _ => charge := 9 }"#,
            r#"case { fresh="yes" | charge := 4; * | charge := 9 }"#,
        ),
        (
            "case { size>=7 -> charge := 4; otherwise -> charge := 9 }",
            "case { size>=7 | charge := 4; * | charge := 9 }",
        ),
        (
            "case { size>=7 | charge := 4, * | charge := 9 }",
            "case { size>=7 | charge := 4; * | charge := 9 }",
        ),
        (
            "if (size>=7) { charge := 4 } else { charge := 9 }",
            "case { size>=7 | charge := 4; * | charge := 9 }",
        ),
        (
            "if size>=7 { charge := 4 } else if size=3 { charge := 2 } else { charge := 9 }",
            "case { size>=7 | charge := 4; size=3 | charge := 2; * | charge := 9 }",
        ),
        (
            "charge := case when size>=7 then 4 when size=3 then 2 else 9 end",
            "case { size>=7 | charge := 4; size=3 | charge := 2; * | charge := 9 }",
        ),
        (
            "charge := case when size>=7 then 4 end",
            "case { size>=7 | charge := 4; * }",
        ),
        (
            "charge := case { size>=7: 4; default: 9 }",
            "case { size>=7 | charge := 4; * | charge := 9 }",
        ),
        (
            "charge := case { size>=7 | 4; * | 9 }",
            "case { size>=7 | charge := 4; * | charge := 9 }",
        ),
        (
            r#"label := size>=7 ? "wide" : "short""#,
            r#"label := if(size>=7, then="wide", else="short")"#,
        ),
        (
            r#"label := if size>=7 then "wide" else "short""#,
            r#"label := if(size>=7, then="wide", else="short")"#,
        ),
        (
            r#"label := size == 7 ? "wide" : "short""#,
            r#"label := if(size==7, then="wide", else="short")"#,
        ),
    ] {
        repair(written, fixed, fixed);
    }
}

/// `field:(a or b)` in a branch is a filter from another language, not a branch label.
#[test]
fn a_colon_before_values_does_not_separate_a_branch() {
    for query in [
        "case { grade:(dry or fresh) }",
        r#"case { grade:(5 or 7) | note := "low"; * | note := "high" }"#,
        r#"case { grade: (5 or 7) | note := "low"; * | note := "high" }"#,
    ] {
        let result = check(query);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("grade |")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn deeply_nested_conditions_keep_the_parse_budget() {
    let depth = MAX_DEPTH * 4;
    let query = format!(
        "if ({}stock>=4{}) {{ label := 1 }} else {{ label := 2 }}",
        "(".repeat(depth),
        ")".repeat(depth)
    );
    let result = check(&query);
    assert_ne!(result.outcome, Outcome::Ready);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("Write case"))
    );
}

#[test]
fn borrowed_values_and_aggregate_forms() {
    for (written, expected, fixed) in [
        (
            "item=pear | join({bucket(field=crate_id, span=2 hours, function=count(), limit=100)}, field=crate_id, max=100)",
            "span=2h",
            "item=pear | join({bucket(field=crate_id, span=2h, function=count(), limit=100)}, field=crate_id, max=100)",
        ),
        (
            "bucket(span=3 hours,minSpan=5 minutes,function=count())",
            "bucket(span=3h, minSpan=5m, function=count())",
            "bucket(span=3h, minSpan=5m, function=count())",
        ),
        (
            r#"label := fruit ?? "dried""#,
            r#"coalesce([fruit, "dried"])"#,
            r#"label := coalesce([fruit, "dried"])"#,
        ),
        (
            r#"label := fruit ?? basket ?? "empty""#,
            r#"coalesce([fruit, basket, "empty"])"#,
            r#"label := coalesce([fruit, basket, "empty"])"#,
        ),
        (
            r#"label := f"{fruit}-{basket}""#,
            r#"format("%s-%s", field=[fruit, basket])"#,
            r#"label := format("%s-%s", field=[fruit, basket])"#,
        ),
        (
            "label := `25% ${fruit}`",
            r#"format("25%% %s", field=[fruit])"#,
            r#"label := format("25%% %s", field=[fruit])"#,
        ),
        (
            "groupBy(basket) having _count > 8",
            "groupBy(basket) | _count > 8",
            "groupBy(basket) | _count > 8",
        ),
        (
            "groupBy(basket, limit=max) having _count >= 11",
            "groupBy(basket, limit=max) | _count >= 11",
            "groupBy(basket, limit=max) | _count >= 11",
        ),
        (
            "bucket(span=3 hours, function=count())",
            "span=3h",
            "bucket(span=3h, function=count())",
        ),
        (
            "bucket(span=2 minutes, function=count())",
            "span=2m",
            "bucket(span=2m, function=count())",
        ),
        (
            "timeChart(span=47 seconds, function=count())",
            "span=47s",
            "timeChart(span=47s, function=count())",
        ),
        (
            "timeChart(span=4 d, function=count())",
            "span=4d",
            "timeChart(span=4d, function=count())",
        ),
        (
            "setTimeInterval(start=6 weeks)",
            "start=6w",
            "setTimeInterval(start=6w)",
        ),
        (
            "setTimeInterval(start=9 day)",
            "start=9d",
            "setTimeInterval(start=9d)",
        ),
        (
            "cartons = (size/12)",
            "cartons := size/12",
            "cartons := size/12",
        ),
        (
            "sum(size, as=stock) | share = stock/3",
            "share := stock/3",
            "sum(size, as=stock) | share := stock/3",
        ),
        (
            "stock = sum(size)",
            "sum(size, as=stock)",
            "sum(size, as=stock)",
        ),
        (
            "groupBy(basket, function=(stock := count()))",
            "function=count(as=stock)",
            "groupBy(basket, function=count(as=stock))",
        ),
        (
            "groupBy(basket, function=stock=count())",
            "function=count(as=stock)",
            "groupBy(basket, function=count(as=stock))",
        ),
        (
            "groupBy(basket, function=[stock=count(), total=sum(size)])",
            "function=[count(as=stock), sum(size, as=total)]",
            "groupBy(basket, function=[count(as=stock), sum(size, as=total)])",
        ),
        (
            "groupBy(basket, limit=max) | sort _count desc | head 50000",
            "sort(_count, order=desc, limit=50000)",
            "groupBy(basket, limit=max) | sort(_count, order=desc, limit=50000)",
        ),
        (
            "groupBy(basket) | sort 7 _count desc",
            "sort(_count, order=desc, limit=7)",
            "groupBy(basket) | sort(_count, order=desc, limit=7)",
        ),
        (
            "groupBy(basket) | sort _count desc",
            "sort(_count, order=desc, limit=max)",
            "groupBy(basket) | sort(_count, order=desc, limit=max)",
        ),
        (
            "summarize count() by bin(TimeGenerated, 1h), basket",
            "Use bucket() to aggregate by time interval. Write bucket(span=1h, field=[basket], function=count(), limit=500).",
            "bucket(span=1h, field=[basket], function=count(), limit=500)",
        ),
        (
            "groupBy(basket, limit=max) | limit 7",
            "head(7)",
            "groupBy(basket, limit=max) | head(7)",
        ),
        (
            "groupBy(basket) | _count > 2 | head 3",
            "head(3)",
            "groupBy(basket) | _count > 2 | head(3)",
        ),
    ] {
        repair(written, expected, fixed);
    }
}

#[test]
fn aggregates_side_by_side_form_one_list() {
    for (query, corrected) in [
        (
            "fruit=pear | count(), sum(size)",
            "fruit=pear | stats(function=[count(), sum(size)])",
        ),
        (
            "fruit=pear | min(size); max(size); avg(size) | _avg > 5",
            "fruit=pear | stats(function=[min(size), max(size), avg(size)]) | _avg > 5",
        ),
        (
            "fruit=pear | count(as=n) sum(size)",
            "fruit=pear | stats(function=[count(as=n), sum(size)])",
        ),
        (
            "n := count(), stock := sum(size)",
            "stats(function=[count(as=n), sum(size, as=stock)])",
        ),
        (
            "groupBy(basket), sum(size)",
            "groupBy(basket, function=sum(size))",
        ),
        (
            "groupBy([basket], function=count(), limit=max), min(size), max(size) | sort(_min)",
            "groupBy([basket], limit=max, function=[count(), min(size), max(size)]) | sort(_min)",
        ),
        (
            "bucket(span=1h, function=[count()]), sum(size)",
            "bucket(span=1h, function=[count(), sum(size)])",
        ),
        (
            "min(size), max(size) by basket, crate_id",
            "groupBy([basket, crate_id], function=[min(size), max(size)])",
        ),
        (
            "groupBy(basket, function={count(), sum(size)}, limit=max)",
            "groupBy(basket, function=[count(), sum(size)], limit=max)",
        ),
    ] {
        let result = check(query);
        let repaired = result.diagnostics.iter().find_map(|d| {
            let span = d.span.as_ref()?;
            let (_, form) = d.message.strip_suffix('.')?.split_once(" Write ")?;
            Some([&query[..span.start], form, &query[span.end..]].concat())
        });
        assert_eq!(repaired.as_deref(), Some(corrected), "{query}");
        assert_eq!(check(corrected).outcome, Outcome::Ready, "{corrected}");
    }
    for (query, expected) in [
        (
            "groupBy(basket), sort(_count)",
            "a pipe, as in groupBy(basket) | sort(_count).",
        ),
        ("top(basket), top(fruit)", "a pipe, as in x := 5 | y := 6."),
        (
            "sum(size), sum(weight)",
            "a form such as stats(function=[count(as=n), sum(a, as=total)]).",
        ),
        (
            "count(), sum(size)/12",
            "a form such as stats(function=[count(as=n), sum(a, as=total)]).",
        ),
    ] {
        form(query, expected);
    }
}
