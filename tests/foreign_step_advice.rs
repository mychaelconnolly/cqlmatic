use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Outcome, Severity},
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

#[test]
fn borrowed_assignments_reuse_checked_function_forms() {
    for (command, replacement) in [
        ("extend key = tolower(label)", "key := lower(label)"),
        ("eval key=toupper(label)", "key := upper(label)"),
        ("eval key=floor(depth)", "key := math:floor(depth)"),
        ("eval key=trim(label)", "key := text:trim(label)"),
        (
            r#"eval key=trim(format("%s \\right\"end", field=label))"#,
            r#"key := text:trim(format("%s \\right\"end", field=label))"#,
        ),
        (
            "extend key=bin(depth, 0.5)",
            "key := depth / 0.5 | key := math:floor(key) * 0.5",
        ),
        (
            "extend low=tolower(label), high=toupper(label)",
            "low := lower(label) | high := upper(label)",
        ),
    ] {
        let query = format!("#type=sample | {command}");
        let result = check(&query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(&format!("Write {replacement}."))),
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            check(&format!("#type=sample | {replacement}")).outcome,
            Outcome::Ready,
            "{replacement}"
        );
    }

    for command in [
        "extend key=tolower(_time)",
        "extend key=bin(TimeGenerated, 1d)",
        "extend key=bin(depth, 0)",
        "eval key=trim(label, marks)",
        r#"eval key=tolower("literal text")"#,
        "eval key=unknown(label)",
    ] {
        let query = format!("#type=sample | {command}");
        let result = check(&query);
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("Write key :=")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn borrowed_count_advice_describes_the_repair_once() {
    let result = check("#type=sample | stats count");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("Write count().")),
        "{:?}",
        result.diagnostics
    );
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("groupBy()"))
    );

    let result = check("#type=sample | stats dc(actor) as actors by machine");
    assert!(
        result.diagnostics.iter().any(|d| d.message.contains(
            "Write groupBy([machine], function=count(actor, distinct=true, as=actors), limit=max)."
        )),
        "{:?}",
        result.diagnostics
    );
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_UNSUPPORTED_FUNCTION"),
        "{:?}",
        result.diagnostics
    );

    let result = check("#type=sample | stats dc(actor) as machine by machine");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_FUNCTION"),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn eql_sequence_advice_names_ordered_correlation() {
    let result = check(
        r#"sequence by appliance [process where action == "open"] [file where action == "save"]"#,
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("correlate()")
                && d.message.contains("sequence=true")
                && d.message.contains("matching keys")),
        "{:?}",
        result.diagnostics
    );
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("For a list")),
        "{:?}",
        result.diagnostics
    );
    let result = check("sequence by appliance [1, 2]");
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("EQL"))
    );
}

#[test]
fn borrowed_top_explains_its_missing_percent_output() {
    let result = check("#type=sample | top 12 region | where percent > 7");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("By default, the suggested top()")
                && d.message.contains("has no percent output")
                && d.message.contains("percent=true")),
        "{:?}",
        result.diagnostics
    );
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("`test(a > 5)`")
                && !d.message.contains("Write percent")
                && !d.message.contains("Write _count >")
                && !d.message.contains("To search for the words")
                && !d.message.contains("Try a form such as")),
        "{:?}",
        result.diagnostics
    );

    assert_eq!(
        check("#type=sample | top(region, limit=12, percent=true) | percent > 7").outcome,
        Outcome::Ready
    );

    let result = check("#type=sample | top 12 percent | where percent > 7");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("Write percent > 7.")),
        "{:?}",
        result.diagnostics
    );
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("has no percent output"))
    );
}

#[test]
fn stage_repairs_treat_comments_as_spacing() {
    for (prefix, stage, form) in [
        (
            "#type=sample | ",
            "bin _time span=10m | stats count as n by _time | where n > 100",
            "bucket(span=10m, function=count(as=n))",
        ),
        (
            "groupBy(site, function=[sum(a, as=part), sum(b, as=total)]) | ",
            "share = part/total",
            "share := part/total",
        ),
    ] {
        let layout = |spacing: &str| {
            let query = format!(
                "{prefix}{}",
                stage
                    .split_ascii_whitespace()
                    .collect::<Vec<_>>()
                    .join(spacing)
            );
            let result = check(&query);
            assert!(
                result.diagnostics.iter().any(|d| d.message.contains(form)),
                "{query}: {:?}",
                result.diagnostics
            );
            (
                result.outcome,
                result
                    .diagnostics
                    .into_iter()
                    .map(|d| d.code)
                    .collect::<Vec<_>>(),
            )
        };
        let baseline = layout(" ");
        assert_eq!(layout(" /* note */ "), baseline);
        assert_eq!(layout(" // note\n"), baseline);
    }
}

#[test]
fn borrowed_rows_keep_their_opening_and_accept_independent_repairs() {
    for (query, text) in [
        (
            "#type=sample | sort by user, bytes",
            "Use sort() to order rows.",
        ),
        (
            "#type=sample | group by user, host",
            "Use groupBy() to aggregate rows by field.",
        ),
        (
            "#type=sample GROUP BY user, host",
            "GROUP is searched as event text. Write | groupBy(",
        ),
        (
            "#type=sample | group by user | order by _count desc",
            "Write groupBy([user], limit=max).",
        ),
    ] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains(text)),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("permits row operations")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let result = check("selfJoinFilter(field=user, where=[{kind=login limit 10}, {kind=logout}])");
    assert!(
        result.diagnostics.iter().any(|d| d
            .message
            .contains("Use head() in a pipeline that permits row operations.")),
        "{:?}",
        result.diagnostics
    );
    let query = "#type=sample | groupBy([user], function=count(as=n), limit=max) | sort(n, order=desc) | limit 2";
    let result = check(query);
    let diagnostic = result
        .diagnostics
        .iter()
        .find(|d| d.message.contains("Write sort(n, order=desc, limit=2)."))
        .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics));
    let span = diagnostic.span.as_ref().unwrap();
    let mut repaired = query.to_owned();
    repaired.replace_range(span.start..span.end, "sort(n, order=desc, limit=2)");
    assert_eq!(check(&repaired).outcome, Outcome::Ready, "{repaired}");
}

#[test]
fn borrowed_where_prefers_the_complete_filter() {
    for (condition, expected) in [
        ("user=bob and host=web1", "user=bob and host=web1"),
        ("user=bob or host=web1", "(user=bob or host=web1)"),
        ("user=bob host=web1", "user=bob host=web1"),
        ("user!=bob", "user!=bob"),
        ("user==bob", "user=bob"),
        (
            r#"status=403 and user="bob""#,
            r#"status=403 and user="bob""#,
        ),
        (
            r#"status == 403 and user=="a==b""#,
            r#"status=403 and user="a==b""#,
        ),
        ("bytes > cap", "test(bytes > cap)"),
    ] {
        let query = format!("#type=sample | where {condition}");
        let result = check(&query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(&format!("Write {expected}."))),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in ["#type=sample | where user!=bob", "where user!=bob"] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d
                .message
                .contains("For the field bob, write test(user != bob).")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn borrowed_where_reads_every_line_of_the_filter() {
    for (condition, expected) in [
        ("status=403\n    and user=bob", "status=403 and user=bob"),
        (
            "status=403 // refused\n    and user=\"bob\" // the account\n",
            "status=403 and user=\"bob\"",
        ),
        (
            "user=\"bob\"\r\n\tor user=\"eve\"",
            "(user=\"bob\" or user=\"eve\")",
        ),
    ] {
        let query = format!("#type=sample\n| where {condition}\n| count()");
        let result = check(&query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(&format!("Write {expected}."))),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn borrowed_where_names_the_field_reading_only_where_a_step_can_take_it() {
    for (condition, expected) in [
        (
            "status=403 and user=bob",
            "This compares with the text bob. For a field of that name, write test(user == bob) as a step of its own.",
        ),
        (
            "user=bob and host=web1",
            "This compares with the texts bob and web1. For fields of those names, write test(user == bob) | test(host == web1) as steps of their own.",
        ),
        (
            "user=bob or host=web1",
            "This compares with the texts bob and web1.",
        ),
        (
            "status=403 and (user=bob or host=web1)",
            "This compares with the texts bob and web1.",
        ),
    ] {
        let result = check(&format!("#type=sample | where {condition}"));
        assert!(
            result.diagnostics.iter().any(|d| d
                .message
                .contains(&format!("{expected} To search for the words"))),
            "{condition}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn borrowed_cidr_remains_one_alternative() {
    for condition in [
        r#"src=cidr("192.0.2.0/24") OR action=deny"#,
        r#"action=deny OR src=cidr("192.0.2.0/24")"#,
        r#"| where src=cidr("192.0.2.0/24") or action=deny"#,
        r#"WHERE src=cidr("192.0.2.0/24") OR action=deny"#,
        r#"| where src=CIDR ("192.0.2.0/24") OR action=deny"#,
    ] {
        let query = format!("#type=sample {condition}");
        let result = check(&query);
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_OR_FREE_TEXT"),
            "{query}: {:?}",
            result.diagnostics
        );
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| {
                d.message.contains("case {")
                    && d.message.contains("cidr(src")
                    && d.message.contains("action")
            })
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics));
        let span = diagnostic.span.as_ref().unwrap();
        let form = diagnostic
            .message
            .split_once(" Write ")
            .unwrap()
            .1
            .trim_end_matches('.');
        let mut repaired = query.clone();
        repaired.replace_range(span.start..span.end, form);
        assert_eq!(check(&repaired).outcome, Outcome::Ready, "{repaired}");
    }
}

#[test]
fn command_steps_show_a_checked_replacement() {
    for (written, outcome, expected) in [
        (
            r#"stats count as calls by dock"#,
            Outcome::NeedsFix,
            r#"groupBy([dock], function=count(as=calls), limit=max)"#,
        ),
        (
            r#"chart sum(depth) as total by dock"#,
            Outcome::Invalid,
            r#"groupBy([dock], function=sum(depth, as=total), limit=max)"#,
        ),
        (r#"stats count()"#, Outcome::Invalid, r#"count()"#),
        (r#"summarize count()"#, Outcome::Invalid, r#"count()"#),
        (
            r#"stats count by dock"#,
            Outcome::NeedsFix,
            r#"groupBy([dock], function=count(), limit=max)"#,
        ),
        (
            r#"stats count() by dock"#,
            Outcome::Invalid,
            r#"groupBy([dock], function=count(), limit=max)"#,
        ),
        (
            r#"count by dock"#,
            Outcome::NeedsFix,
            r#"groupBy([dock], function=count(), limit=max)"#,
        ),
        (
            r#"summarize count() by dock"#,
            Outcome::Invalid,
            r#"groupBy([dock], function=count(), limit=max)"#,
        ),
        (
            r#"summarize total=count() by dock"#,
            Outcome::Invalid,
            r#"groupBy([dock], function=count(as=total), limit=max)"#,
        ),
        (
            r#"stats sum(depth) as total by dock, route"#,
            Outcome::Invalid,
            r#"groupBy([dock, route], function=sum(depth, as=total), limit=max)"#,
        ),
        (
            r#"top 10 dock"#,
            Outcome::NeedsFix,
            r#"top(dock, limit=10)"#,
        ),
        (
            r#"top limit=10 dock"#,
            Outcome::NeedsFix,
            r#"top(dock, limit=10)"#,
        ),
        (
            r#"sort -depth"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=desc, limit=10000)"#,
        ),
        (
            r#"sort - depth"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=desc, limit=10000)"#,
        ),
        (
            r#"sort depth desc"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=desc, limit=10000)"#,
        ),
        (
            r#"sort by depth desc"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=desc, limit=max)"#,
        ),
        (
            r#"order by depth desc"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=desc, limit=max)"#,
        ),
        (
            r#"sort depth"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=asc, limit=10000)"#,
        ),
        (
            r#"sort +depth"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=asc, limit=10000)"#,
        ),
        (
            r#"sort depth asc"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=asc, limit=10000)"#,
        ),
        (
            r#"sort by depth asc"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=asc, limit=max)"#,
        ),
        (
            r#"order by depth"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=desc, limit=max)"#,
        ),
        (
            r#"sort by depth"#,
            Outcome::NeedsFix,
            r#"sort(depth, order=desc, limit=max)"#,
        ),
        (r#"head 10"#, Outcome::NeedsFix, r#"head(10)"#),
        (r#"take 10"#, Outcome::NeedsFix, r#"head(10)"#),
        (r#"limit 10"#, Outcome::NeedsFix, r#"head(10)"#),
        (r#"tail 10"#, Outcome::NeedsFix, r#"tail(10)"#),
        (
            r#"rename dock as route"#,
            Outcome::NeedsFix,
            r#"rename(field=dock, as=route)"#,
        ),
        (
            r#"table dock route"#,
            Outcome::NeedsFix,
            r#"table([dock, route], limit=max)"#,
        ),
        (
            r#"fields dock route"#,
            Outcome::NeedsFix,
            r#"select([dock, route])"#,
        ),
        (r#"fields - dock"#, Outcome::NeedsFix, r#"drop([dock])"#),
        (
            r#"eventstats sum(depth)"#,
            Outcome::Invalid,
            r#"[sum(depth, as=total), sort(depth, limit=max)]"#,
        ),
        (
            r#"eventstats sum(depth) as total by dock"#,
            Outcome::Invalid,
            r#"groupBy([dock], function=[sum(depth, as=total), sort(depth, limit=max)], limit=max)"#,
        ),
        (
            r#"eventstats avg(depth) as mean by dock, pier"#,
            Outcome::Invalid,
            r#"groupBy([dock, pier], function=[avg(depth, as=mean), sort(depth, limit=max)], limit=max)"#,
        ),
        (
            r#"eventstats max(depth)"#,
            Outcome::Invalid,
            r#"[max(depth, as=overall), sort(depth, limit=max)]"#,
        ),
        (
            r#"eventstats count as total by dock"#,
            Outcome::NeedsFix,
            r#"groupBy([dock], function=[count(as=total), sort(@timestamp, limit=max)], limit=max)"#,
        ),
        (
            r#"distinct dock"#,
            Outcome::NeedsFix,
            r#"groupBy([dock], function=[], limit=max)"#,
        ),
        (r#"regex dock="x.*""#, Outcome::NeedsFix, r#"dock=/x.*/"#),
        (
            r#"rex field=dock "(?<x>.*)""#,
            Outcome::NeedsFix,
            r#"regex("(?<x>.*)", field=dock, strict=false)"#,
        ),
        (
            r#"search dock=mooring"#,
            Outcome::NeedsFix,
            r#"dock=mooring"#,
        ),
        (
            r#"where depth > tide"#,
            Outcome::Invalid,
            r#"test(depth > tide)"#,
        ),
        (
            r#"fillnull dock tide"#,
            Outcome::NeedsFix,
            r#"default(field=[dock, tide], value=0)"#,
        ),
        (
            r#"fillnull value="no // tide" dock tide // for the report"#,
            Outcome::NeedsFix,
            r#"default(field=[dock, tide], value="no // tide")"#,
        ),
        (
            r#"fillnull /* for the report */ value=0 dock, tide"#,
            Outcome::Invalid,
            r#"default(field=[dock, tide], value=0)"#,
        ),
        (
            r#"rex "berth (?P<tide>[0-9]+)""#,
            Outcome::NeedsFix,
            r#"regex("berth (?<tide>[0-9]+)", field=@rawstring, strict=false)"#,
        ),
        (
            r#"rex "(?<tide>[0-9]+)" field=dock"#,
            Outcome::NeedsFix,
            r#"regex("(?<tide>[0-9]+)", field=dock, strict=false)"#,
        ),
        (
            r#"parse dock "x*y" as tide"#,
            Outcome::NeedsFix,
            r#"regex("x(?<tide>.*)y", field=dock, strict=false)"#,
        ),
    ] {
        let result = check(written);
        assert_eq!(
            result.outcome, outcome,
            "{written}: {:?}",
            result.diagnostics
        );
        let messages: Vec<_> = result
            .diagnostics
            .iter()
            .map(|d| d.message.as_str())
            .collect();
        let matching: Vec<_> = messages
            .iter()
            .filter(|message| message.contains(expected))
            .collect();
        assert_eq!(matching.len(), 1, "{written}: {messages:?}");
        let word = written.split_whitespace().next().unwrap();
        for forbidden in [
            format!("\"{word}\" |"),
            "write stats()".into(),
            "timechart |".into(),
        ] {
            assert!(
                !messages.iter().any(|message| message.contains(&forbidden)),
                "{written}: {messages:?}"
            );
        }
        if written.starts_with("eventstats ") {
            assert!(matching[0].contains("returns every row"), "{messages:?}");
            assert_eq!(
                matching[0].contains("none of the group fields are left out"),
                written.contains(" by "),
                "{messages:?}"
            );
        }
        if result.outcome == Outcome::Ready {
            assert_eq!(
                result
                    .diagnostics
                    .iter()
                    .filter(|d| d.severity == Severity::Warning)
                    .count(),
                1,
                "{written}"
            );
        }
        assert_eq!(check(expected).outcome, Outcome::Ready, "{expected}");
    }
    let query = check("#type=arrive | stats count() by dock | sort(_count, limit=12)");
    assert_eq!(query.outcome, Outcome::Invalid);
    assert_eq!(
        query
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count(),
        1
    );
    assert!(
        query.diagnostics[0]
            .message
            .contains("groupBy([dock], function=count(), limit=max)")
    );
}

#[test]
fn quoted_commands_and_commands_inside_event_text_are_quiet() {
    for word in [
        "stats",
        "summarize",
        "count",
        "timechart",
        "make-series",
        "top",
        "sort",
        "order",
        "head",
        "take",
        "limit",
        "tail",
        "rename",
        "table",
        "fields",
        "eventstats",
        "streamstats",
        "dedup",
        "distinct",
        "regex",
        "rex",
        "lookup",
        "search",
        "where",
        "SELECT",
        "fillnull",
        "transaction",
        "parse",
    ] {
        for query in [
            format!("cpu {word} failed"),
            format!("\"{word} count() by dock\""),
        ] {
            let result = check(&query);
            assert_eq!(result.outcome, Outcome::Ready, "{query}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .all(|d| d.severity == Severity::Info),
                "{query}: {:?}",
                result.diagnostics
            );
        }
    }

    let result = check("transaction dock");
    assert_eq!(result.outcome, Outcome::Ready);
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| d.severity == Severity::Info)
    );
}

#[test]
fn correlate_reports_one_shared_key_repair_or_one_export_problem() {
    for name in ["on", "by", "key", "keys", "join"] {
        let result = check(&format!(
            "correlate(approach: {{#type=arrive}}, leave: {{#type=leave}}, {name}=dock)"
        ));
        let errors: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1, "{name}: {errors:?}");
        assert!(errors[0].message.contains("globalConstraints=[dock]"));
    }
    let result = check(
        "correlate(approach: {#type=arrive} include: [vessel], leave: {#type=leave}, globalConstraints=[dock]) | drop([approach.vessel]) | table([approach.vessel, leave.route], limit=100)",
    );
    assert_eq!(result.outcome, Outcome::NeedsFix);
    let exports: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_UNEXPORTED_FIELD")
        .collect();
    let dropped: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_DROPPED_FIELD")
        .collect();
    assert_eq!(exports.len(), 1, "{exports:?}");
    assert_eq!(dropped.len(), 1, "{dropped:?}");
    assert!(exports[0].message.contains("leave.route"));
    assert!(dropped[0].message.contains("approach.vessel"));
}

#[test]
fn commands_with_unresolved_row_semantics_name_a_function() {
    for (query, function) in [
        ("eventstats sum(depth) where dock=moor", "groupBy()"),
        ("eventstats sum(depth) as depth", "stats()"),
        ("eventstats sum(depth) as dock by dock", "groupBy()"),
        ("groupBy(dock) | eventstats count as total", "stats()"),
        ("trendline sma5(depth) as trend", "slidingWindow()"),
        ("timechart count()", "timeChart()"),
        ("make-series count() on tide", "timeChart()"),
        ("streamstats sum(depth)", "accumulate()"),
        ("lookup slip.csv dock", "match()"),
        (
            "SELECT dock, count(*) FROM berths GROUP BY dock LIMIT 5",
            "groupBy()",
        ),
        ("fillnull value=0", "default()"),
        ("fillnull", "default()"),
        (r#"rex field=dock mode=sed "s/a/b/""#, "replace()"),
        ("transaction dock maxspan=1h", "session()"),
        ("transaction dock maxpause=1h", "session()"),
        (
            r#"transaction dock tide startswith="east" endswith="west" maxspan=2h"#,
            "session()",
        ),
        (r#"transaction dock startswith="east""#, "session()"),
        (r#"transaction dock endswith="west""#, "session()"),
    ] {
        let result = check(query);
        assert_ne!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(function)),
            "{query}: {result:?}"
        );
        assert!(command_replacement(query).is_none(), "{query}: {result:?}");
    }
}

fn command_replacement(query: &str) -> Option<String> {
    check(query).diagnostics.iter().find_map(|diagnostic| {
        diagnostic
            .message
            .rsplit_once(" Write ")
            .and_then(|(_, form)| {
                let form = form
                    .split_once(" For the field ")
                    .map_or(form, |(first, _)| first);
                form.strip_suffix(" To search for the words, put them in double quotes.")
                    .unwrap_or(form)
                    .strip_suffix('.')
            })
            .map(str::to_owned)
    })
}

#[test]
fn exact_conditions_preserve_precedence_presence_and_time_units() {
    for (written, expected) in [
        (
            "where heat > 4 or draw > 1 and charge < 3",
            "heat > 4 or (draw > 1 and charge < 3)",
        ),
        (
            "where (heat > 4 or draw > 1) and charge < 3",
            "(heat > 4 or draw > 1) and charge < 3",
        ),
        (
            "search heat > 4 or draw > 1 and charge < 3",
            "heat > 4 or draw > 1 and charge < 3",
        ),
        ("search heat!=7", "heat=* heat!=7"),
        ("search NOT heat=7", "NOT heat=7"),
    ] {
        assert_eq!(
            checked_replacement("#type=alpha | ", written, ""),
            expected,
            "{written}"
        );
    }

    for written in [
        "where _time > 8",
        "where Tick > ago(1h)",
        "eval drift = _time - other",
    ] {
        let query = format!("#type=alpha | {written}");
        assert!(command_replacement(&query).is_none(), "{query}");
    }
}

#[test]
fn timestamp_moves_and_grouping_use_checked_forms() {
    for (written, expected) in [
        (
            "stats min(_time) as start by bay",
            "groupBy([bay], function=min(@timestamp, as=start), limit=max)",
        ),
        ("stats max(_time) as stop", "max(@timestamp, as=stop)"),
        ("rename _time as seen", "rename(field=@timestamp, as=seen)"),
        ("eval seen = _time", "seen := @timestamp"),
        (
            "stats values(depth) by bay",
            "groupBy([bay], function=collect([depth]), limit=max)",
        ),
        ("summarize by bay", "groupBy([bay], function=[], limit=max)"),
    ] {
        assert_eq!(
            checked_replacement("#type=alpha | ", written, ""),
            expected,
            "{written}"
        );
        if written.contains("_time") {
            let result = check(&format!("#type=alpha | {written}"));
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.message.contains("counts milliseconds")),
                "{result:?}"
            );
        }
    }
}

#[test]
fn unsupported_aggregates_and_bracketed_searches_get_command_guidance() {
    for (written, expected) in [
        ("stats mosaic(depth) as combined by bay", "Use groupBy()"),
        ("join bay [search state=open]", "join({"),
        ("append [search state=open]", "or before groupBy()"),
        ("appendcols [search state=open]", "or before groupBy()"),
    ] {
        let result = check(&format!("#type=alpha | {written}"));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(expected)),
            "{result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("AND and OR cannot combine")
                    && !d.message.contains("Put text containing brackets"))
        );
    }
}

fn checked_replacement(prefix: &str, step: &str, suffix: &str) -> String {
    let query = format!("{prefix}{step}{suffix}");
    let replacement = command_replacement(&query)
        .unwrap_or_else(|| panic!("{query}: {:?}", check(&query).diagnostics));
    let repaired = format!("{prefix}{replacement}{suffix}");
    let result = check(&repaired);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{repaired}: {:?}",
        result.diagnostics
    );
    replacement
}

#[test]
fn ranked_counts_keep_each_groups_limit_and_avoid_key_collisions() {
    for (command, order) in [("rare", "asc"), ("top", "desc")] {
        let repair = checked_replacement(
            "kind=sample | ",
            &format!("{command} limit=2 shade by panel"),
            "",
        );
        if command == "top" {
            assert_eq!(
                repair,
                "groupBy([panel], function=top(shade, limit=2), limit=max)"
            );
        } else {
            assert!(
                repair.starts_with("groupBy([panel], function={groupBy([shade]"),
                "{repair}"
            );
            assert!(
                repair.contains(&format!("order={order}, limit=2)}}")),
                "{repair}"
            );
        }

        let repair = checked_replacement(
            "kind=sample | ",
            &format!("{command} limit=0 _count by panel"),
            "",
        );
        assert!(
            repair.contains("count(as=") && !repair.contains("limit=0"),
            "{repair}"
        );
        assert!(!repair.contains("count(as=_count)"), "{repair}");
    }
}

#[test]
fn delta_preserves_distance_and_requires_understood_options() {
    let repair = checked_replacement("kind=sample | ", "delta height AS change P=2", "");
    assert!(
        repair.contains("distance=2") && repair.contains("change := height - previous.height"),
        "{repair}"
    );
    let query = "kind=sample | delta height as change p=2 reset=true";
    let result = check(query);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("neighbor()")),
        "{result:?}"
    );
    assert!(command_replacement(query).is_none(), "{result:?}");
}

#[test]
fn concrete_repairs_see_the_pipeline_input() {
    let repair = checked_replacement(
        "select([height, panel]) | ",
        "eventstats count as total by panel",
        "",
    );
    assert!(repair.contains("sort(@timestamp,"), "{repair}");

    for (query, function) in [
        ("groupBy(panel) | delta _count as change", "neighbor()"),
        ("drop(height) | stats sum(height) by panel", "groupBy()"),
        ("select([panel]) | chart sum(height) by panel", "groupBy()"),
        ("select([panel]) | table height", "table()"),
        ("select([panel]) | fields - height", "drop()"),
        ("select([panel]) | fields height", "select()"),
        ("drop(panel) | sort panel desc", "sort()"),
        ("drop(panel) | rename panel as dock", "rename()"),
        ("drop(panel) | rare limit=5 panel", "groupBy()"),
        ("drop(panel) | top limit=5 panel", "top()"),
        ("drop(panel) | distinct panel", "groupBy()"),
        ("drop(panel) | search panel=outer", "filter"),
        ("drop(height) | where height > 7", "filter"),
        (r#"drop(panel) | regex panel="outer""#, "regex()"),
        (r#"drop(panel) | rex FIELD=panel "(?<dock>.+)""#, "regex()"),
        (r#"select([height]) | parse panel "x*y" AS dock"#, "regex()"),
        (
            "drop(@timestamp) | timechart span=1h count()",
            "timeChart()",
        ),
        (r#"flag := 1 | parse panel "x*y" as flag"#, "regex()"),
        ("flag := 1 | stats count as flag by panel", "groupBy()"),
        (
            "flag := 1 | eventstats sum(height) as flag by panel",
            "groupBy()",
        ),
        ("flag := 1 | rename panel as flag", "rename()"),
        ("flag := 1 | fillnull value=0 flag", "default()"),
        (r#"flag := 1 | regex panel="(?<flag>.+)""#, "regex()"),
        (r#"state := 1 | rex FIELD=panel "(?<state>.+)""#, "regex()"),
        ("_count := 1 | rare limit=5 panel", "groupBy()"),
        ("flag := 1 | delta height as flag", "neighbor()"),
        (
            "previous.height := 1 | delta height as change",
            "neighbor()",
        ),
        (
            "kind=sample | delta height as previous.height",
            "neighbor()",
        ),
        ("kind=sample | stats count as panel by panel", "groupBy()"),
        (
            "kind=sample | eventstats count as panel by panel",
            "groupBy()",
        ),
        ("kind=sample | rare limit=5 panel by panel", "groupBy()"),
        ("kind=sample | top limit=5 panel by panel", "top()"),
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(function)),
            "{query}: {result:?}"
        );
        assert!(command_replacement(query).is_none(), "{query}: {result:?}");
    }
}

#[test]
fn ordinary_text_needs_a_complete_command_shape() {
    for step in [
        "delta stream state=closed",
        "delta stream is running",
        "chart stage (phase=warm or phase=cold)",
        "stats stage (phase=warm or phase=cold)",
        "summarize results (phase=warm or phase=cold)",
        "chart stage by panel",
        "stats count reports state=closed",
        "parse operation was denied",
    ] {
        let query = format!("kind=sample | {step}");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn command_keywords_ignore_case_and_fields_keep_their_spelling() {
    for (command, expected) in [
        ("RARE LIMIT=5 #zone.Code BY #zone.Site", "#zone.Code"),
        ("TOP LIMIT=5 #zone.Code BY #zone.Site", "#zone.Site"),
        ("STATS count AS Total BY #zone.Code", "as=Total"),
        (
            "CHART sum(Height) AS Total BY #zone.Code",
            "sum(Height, as=Total)",
        ),
        ("SORT BY #zone.Code DESC", "#zone.Code"),
        ("RENAME #zone.Code AS #zone.Site", "as=#zone.Site"),
        ("TABLE #zone.Code #zone.Site", "#zone.Code"),
        ("FIELDS - #zone.Code", "#zone.Code"),
        ("DISTINCT #zone.Code", "#zone.Code"),
        ("EVENTSTATS count AS Total BY #zone.Code", "#zone.Code"),
        ("FILLNULL VALUE=0 #zone.Code", "#zone.Code"),
        (
            r#"REX FIELD=#zone.Code "(?<detail>.+)""#,
            "field=#zone.Code",
        ),
        (r#"REGEX #zone.Code="outer""#, "#zone.Code"),
        (r#"PARSE #zone.Code "x*y" AS Detail"#, "?<Detail>"),
        ("SEARCH #zone.Code=outer", "#zone.Code"),
        ("WHERE Height > 7", "Height"),
        ("TIMECHART SPAN=1h COUNT()", "span=1h"),
        ("HEAD 4", "head(4)"),
        ("TAIL 4", "tail(4)"),
        ("TAKE 4", "head(4)"),
        ("LIMIT 4", "head(4)"),
    ] {
        let repair = checked_replacement("kind=sample | ", command, "");
        assert!(repair.contains(expected), "{command}: {repair}");
    }
    for (command, function) in [
        (r#"PARSE message WITH * "panel=" panel " " *"#, "regex()"),
        (r#"KV PAIRDELIM=";" KVDELIM="=""#, "kvParse()"),
    ] {
        let query = format!("kind=sample | {command}");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(function)),
            "{result:?}"
        );
        assert!(command_replacement(&query).is_none(), "{result:?}");
    }
}

#[test]
fn unsupported_command_suffixes_do_not_get_finished_stages() {
    for step in [
        "stats count as total by panel nonsense=true",
        "chart sum(height) by panel nonsense=true",
        "timechart span=1h count() by panel nonsense=true",
        r#"timechart span=1h,limit=1 count()"#,
        "sort panel desc nonsense=true",
        "head 2 nonsense=true",
        "take 2 nonsense=true",
        "limit 2 nonsense=true",
        "tail 2 nonsense=true",
        "rename panel as dock nonsense=true",
        "table panel nonsense=true",
        "fields - panel nonsense=true",
        "distinct panel nonsense=true",
        "eventstats count as total by panel nonsense=true",
        "search panel=outer nonsense=true OR",
        "where height > 7 nonsense=true",
        r#"regex panel="outer" nonsense=true"#,
        r#"rex FIELD=panel "(?<dock>.+)" nonsense=true"#,
        "fillnull value=0 panel nonsense=true",
        r#"parse panel "x*y" as dock nonsense=true"#,
        "top limit=5 panel nonsense=true",
        "rare limit=5 panel nonsense=true",
    ] {
        let query = format!("kind=sample | {step}");
        assert!(
            command_replacement(&query).is_none(),
            "{query}: {:?}",
            check(&query).diagnostics
        );
    }
}

#[test]
fn week_numbering_and_sunday_zero_keep_the_requested_convention() {
    for specifier in ["%U", "%W"] {
        let result = check(&format!(
            r#"week := formatTime("{specifier}", field=recorded, timezone="UTC")"#
        ));
        let message = &result.diagnostics[0].message;
        assert!(
            message.contains("different")
                && message.contains("ISO")
                && !message.contains(" Write "),
            "{message}"
        );
    }
    let repair = checked_replacement(
        "recorded := 1800000000000 | ",
        r#"weekday := formatTime("%w", field=recorded, timezone="America/Chicago")"#,
        " | select([weekday])",
    );
    assert_eq!(
        repair,
        r#"weekday := time:dayOfWeek(recorded, timezone="America/Chicago") % 7"#
    );
}

#[test]
fn supported_foreign_forms_fit_their_whole_query() {
    for (prefix, command, suffix, expected) in [
        (
            "kind=sample | ",
            "dedup shade",
            "",
            "groupBy([shade], function=tail(1), limit=max)",
        ),
        (
            "kind=sample | ",
            "dedup 3 shade",
            "",
            "groupBy([shade], function=tail(3), limit=max)",
        ),
        (
            "kind=sample | ",
            "timechart span=1h count by shade",
            "",
            "timeChart(span=1h, series=shade, function=count(), limit=500)",
        ),
        (
            "kind=sample | ",
            "bin _time span=5m",
            "",
            "@timestamp := @timestamp - @timestamp % 300000",
        ),
        (
            "kind=sample | ",
            "bin span=5m _time",
            "",
            "@timestamp := @timestamp - @timestamp % 300000",
        ),
        (
            "kind=sample | ",
            "where isnotempty(shade)",
            "",
            r#"(shade=* shade!="")"#,
        ),
        (
            "groupBy(shade, limit=max) | ",
            "where isnotempty(shade)",
            "",
            r#"(shade=* shade!="")"#,
        ),
        (
            "kind=sample | ",
            "let marker = 5",
            " | marker=5",
            "marker := 5",
        ),
        (
            "kind=sample | ",
            "set marker = 5",
            " | marker=5",
            "marker := 5",
        ),
        (
            "groupBy(shade, limit=max) | ",
            "having count > 5",
            "",
            "_count > 5",
        ),
        (
            "groupBy(shade, limit=max) | ",
            "where count > 5",
            "",
            "_count > 5",
        ),
        (
            "groupBy(shade, function=count(as=_n), limit=max) | ",
            "having n > 5",
            "",
            "_n > 5",
        ),
        ("kind=sample | ", "top 5 shade", "", "top(shade, limit=5)"),
        (
            "kind=sample | ",
            "top limit=5 shade by panel",
            "",
            "groupBy([panel], function=top(shade, limit=5), limit=max)",
        ),
        (
            "kind=sample | ",
            "stats count by shade",
            " | count > 5",
            "groupBy([shade], function=count(as=count), limit=max)",
        ),
        (
            "kind=sample | ",
            "summarize count() by shade",
            " | count > 5",
            "groupBy([shade], function=count(as=count), limit=max)",
        ),
    ] {
        assert_eq!(
            checked_replacement(prefix, command, suffix),
            expected,
            "{command}"
        );
    }
    let fallback = checked_replacement("_count := 1 | ", "top limit=5 panel", "");
    assert!(fallback.contains("count(as=_frequency)"), "{fallback}");
    for (command, phrasing) in [
        ("dedup shade", "keeps the newest event for each value"),
        ("timechart span=1h count by shade", "The default is 10."),
        ("bin _time span=5m", "This keeps every event."),
    ] {
        let result = check(&format!("kind=sample | {command}"));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(phrasing)),
            "{result:?}"
        );
    }
}

#[test]
fn contextual_fallbacks_show_examples_without_claiming_a_replacement() {
    for (command, example) in [
        (
            "dedup shade sortby -seen",
            "groupBy([a], function=tail(1), limit=max)",
        ),
        (
            "dedup shade sortby seen",
            "groupBy([a], function=tail(1), limit=max)",
        ),
        (
            "dedup shade keepevents=true",
            "groupBy([a], function=tail(1), limit=max)",
        ),
        (
            "timechart span=1h limit=5 count",
            "timeChart(span=5m, function=count())",
        ),
        (
            "timechart limit=5 span=1h count by shade",
            "timeChart(span=5m, function=count())",
        ),
        (
            "timechart span=1h,limit=5 count",
            "timeChart(span=5m, function=count())",
        ),
        (
            "streamstats sum(height) as peak",
            "sort(@timestamp, order=asc, limit=max) | accumulate(sum(a, as=total))",
        ),
        ("drop(height) | where height > 9", "test(a > 5)"),
    ] {
        let query = format!("kind=sample | {command}");
        let result = check(&query);
        assert_ne!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(command_replacement(&query).is_none(), "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(&format!("such as `{example}`"))),
            "{query}: {result:?}"
        );
        assert_eq!(
            check(&format!("#type=alpha | {example}")).outcome,
            Outcome::Ready,
            "{example}"
        );
    }
}

#[test]
fn parser_command_hints_show_the_same_labeled_examples() {
    for (stage, example) in [
        ("mv-expand samples", "split(a)"),
        ("reverse", "sort(a, order=asc, limit=max)"),
        ("render timechart", "timeChart(span=5m, function=count())"),
        ("format", r#"format("%s", field=a, as=b)"#),
        (
            "lookup sheet.csv shade",
            r#"match(file="example.csv", field=a, column=a, include=[b], strict=false)"#,
        ),
    ] {
        for prefix in ["#type=alpha | ", "groupBy(shade, limit=max) | "] {
            let query = format!("{prefix}{stage}");
            let result = check(&query);
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.message.contains(&format!("such as `{example}`"))),
                "{query}: {result:?}"
            );
        }
    }
}

#[test]
fn the_way_to_search_for_command_text_is_shown_only_where_text_is_allowed() {
    let suffix = "To search for the words, put them in double quotes.";
    for (step, code) in [
        ("take 5", "CQL_BARE_COMMAND_WORD"),
        (r#"parse shade "x*y" as panel"#, "CQL_FOREIGN_STEP"),
    ] {
        let result = check(&format!("kind=sample | {step}"));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == code && d.message.ends_with(suffix)),
            "{result:?}"
        );
        let result = check(&format!("groupBy(shade, limit=max) | {step}"));
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains(suffix)),
            "{result:?}"
        );
    }
}

fn repair_pipeline(prefix: &str, steps: &[String]) -> (Vec<String>, String) {
    let query = format!("{prefix}{}", steps.join(" | "));
    let result = check(&query);
    let mut messages: Vec<_> = result
        .diagnostics
        .iter()
        .filter_map(|diagnostic| {
            if diagnostic.message.contains("such as") || diagnostic.message.contains("for example")
            {
                return None;
            }
            let form = diagnostic
                .message
                .split_once(" Write ")
                .map(|(_, form)| form)
                .or_else(|| diagnostic.message.strip_prefix("For "))
                .or_else(|| {
                    diagnostic
                        .message
                        .split_once(". For ")
                        .map(|(_, forms)| forms)
                })?;
            let form = form
                .strip_suffix(" To search for the words, put them in double quotes.")
                .unwrap_or(form);
            Some((diagnostic.span.as_ref()?.start, form))
        })
        .collect();
    messages.sort_by_key(|(start, _)| *start);
    let messages: Vec<_> = messages.into_iter().map(|(_, form)| form).collect();
    let forms: Vec<_> = messages
        .into_iter()
        .flat_map(|message| {
            message
                .strip_suffix('.')
                .unwrap()
                .split(". For ")
                .map(|part| {
                    part.split_once(", write ")
                        .map_or(part, |(_, form)| form)
                        .to_owned()
                })
        })
        .collect();
    assert_eq!(
        forms.len(),
        steps.len(),
        "{query}: {:?}",
        result.diagnostics
    );
    let repaired = format!("{prefix}{}", forms.join(" | "));
    let result = check(&repaired);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{query} -> {repaired}: {:?}",
        result.diagnostics
    );
    (forms, repaired)
}

#[test]
fn several_borrowed_steps_share_one_ready_repair() {
    let prefix = "#type=alpha | ";
    let mut cases = 0;
    for (key, input, renamed) in [
        ("panel", "height", "reading"),
        ("beacon", "signal", "strength"),
        ("zone", "weight", "mass"),
        ("sector", "width", "span"),
        ("port", "depth", "level"),
    ] {
        for steps in [
            vec![
                format!("stats count by {key}"),
                "where count > 7".into(),
                "sort - count".into(),
            ],
            vec![
                format!("summarize count() by {key}"),
                "where count > 7".into(),
                "order by count desc".into(),
            ],
            vec![
                format!("stats count AS n, avg({input}) as mean by {key}"),
                "where n > 7 and mean > 23".into(),
                "sort - mean".into(),
            ],
            vec![
                format!("stats count AS n avg({input}) as mean by {key}"),
                "where n > 7 and mean > 23".into(),
            ],
            vec![
                format!("stats dc({input}) as total by {key}"),
                "where total > 7".into(),
                "sort - total".into(),
            ],
            vec![
                format!("search {key}=near"),
                format!("rename {input} AS {renamed}"),
                format!("stats sum({renamed}) as total by {key}"),
                "where total > 23".into(),
                "sort - total".into(),
            ],
            vec![format!("dedup {key}"), "stats count".into()],
            vec![
                format!("table _time, {key}, {input}"),
                "sort - _time".into(),
            ],
            vec![
                format!("eval {renamed} = {input} / 2"),
                format!("stats sum({renamed}) AS total by {key}"),
            ],
        ] {
            let (forms, repaired) = repair_pipeline(prefix, &steps);
            if steps[1] == "where count > 7" {
                assert!(forms[0].contains("count(as=count)"), "{repaired}");
                assert_eq!(forms[1], "count > 7");
                assert!(forms[2].starts_with("sort(count,"), "{repaired}");
            }
            if steps[1] == "sort - _time" {
                assert!(forms[0].starts_with("table([@timestamp,"), "{repaired}");
                assert!(forms[1].starts_with("sort(@timestamp,"), "{repaired}");
            }
            cases += 1;
        }
    }
    assert!(cases >= 40);
}

#[test]
fn an_untranslatable_command_does_not_hide_a_ready_prefix() {
    let query =
        "#type=alpha | stats count by panel | where count > 7 | timechart span=1h limit=5 count";
    let result = check(query);
    let messages: Vec<_> = result
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.message.as_str())
        .collect();
    assert!(
        messages.iter().any(|message| message
            .contains("Write groupBy([panel], function=count(as=count), limit=max).")),
        "{messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("Write count > 7.")),
        "{messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("such as `timeChart(")),
        "{messages:?}"
    );
    let prefix = "#type=alpha | groupBy([panel], function=count(as=count), limit=max) | count > 7";
    assert_eq!(check(prefix).outcome, Outcome::Ready);

    let query = "#type=alpha | table _time, panel | timechart span=2h limit=5 count";
    let result = check(query);
    assert!(
        result.diagnostics.iter().any(|diagnostic| diagnostic
            .message
            .contains("Write table([@timestamp, panel], limit=max).")),
        "{result:?}"
    );
}

#[test]
fn the_repair_respects_stage_boundaries_and_output_names() {
    let (forms, _) = repair_pipeline(
        "#type=alpha | ",
        &["where reading = 7".into(), "stats count by panel".into()],
    );
    assert_eq!(forms[0], "reading=7");

    let (forms, _) = repair_pipeline(
        "#type=alpha | note=/left|right/ /* | fields a */ | ",
        &[
            "stats earliest(_time) as first, latest(_time) as last by panel".into(),
            "eval elapsed = last - first".into(),
        ],
    );
    assert!(forms[0].contains("min(@timestamp, as=first)"), "{forms:?}");
    assert!(forms[0].contains("max(@timestamp, as=last)"), "{forms:?}");
    assert_eq!(forms[1], "elapsed := (last - first) / 1000");

    let result = check("#type=alpha | stats max(_time) as seen by panel | where seen > 8");
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("Write seen > 8")),
        "{result:?}"
    );
    let (forms, _) = repair_pipeline(
        "#type=alpha | ",
        &[
            "stats distinct_count(shade) as tones by panel".into(),
            "where tones > 3".into(),
        ],
    );
    assert!(
        forms[0].contains("count(shade, distinct=true, as=tones)"),
        "{forms:?}"
    );

    let (forms, _) = repair_pipeline(
        "#type=alpha | ",
        &[
            "summarize count() by panel".into(),
            "order by count_ desc".into(),
        ],
    );
    assert!(forms[0].contains("count(as=count_)"), "{forms:?}");

    let (forms, _) = repair_pipeline(
        "#type=alpha | ",
        &[
            "stats values(shade) as tones, count by panel".into(),
            "where count > 3".into(),
        ],
    );
    assert!(
        forms[0].contains("{collect([shade]) | tones := rename(shade)}"),
        "{forms:?}"
    );
    let query = "#type=alpha | select([panel]) | stats values(shade) as tones by panel";
    let result = check(query);
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "CQL_UNSUPPORTED_FUNCTION"
                && diagnostic.message.matches("collect()").count() == 1
                && diagnostic.message.contains("such as `collect(")
        }),
        "{result:?}"
    );

    let grouped_bucket = checked_replacement(
        "#type=alpha | bucket(span=5m) | ",
        "stats count by _time",
        "",
    );
    assert!(
        grouped_bucket.starts_with("groupBy([_bucket],"),
        "{grouped_bucket}"
    );

    let long_query = format!(
        "#type=alpha | {}",
        vec!["search panel=near"; 200].join(" | ")
    );
    let result = check(&long_query);
    assert_ne!(result.outcome, Outcome::Ready);
}

#[test]
fn adjacent_sort_limits_and_time_groups_share_a_single_step() {
    for (written, form, omitted) in [
        (
            "stats count by meter | sort - count | head 4",
            "sort(count, order=desc, limit=4)",
            "Leave out head 4: sort() already keeps 4 rows.",
        ),
        (
            "bin span=20m _time | stats sum(load) as total by _time, rack",
            "bucket(span=20m, field=[rack], function=sum(load, as=total), limit=500)",
            "Leave out stats sum(load) as total by _time, rack:",
        ),
        (
            "bin span=20m _time | summarize count() by _time",
            "bucket(span=20m, function=count())",
            "Leave out summarize count() by _time:",
        ),
    ] {
        let query = format!("#type=alpha | {written}");
        let result = check(&query);
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains(form)),
            "{result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(omitted)),
            "{result:?}"
        );
        let prefix = if written.starts_with("stats") {
            "#type=alpha | groupBy([meter], function=count(as=count), limit=max) | "
        } else {
            "#type=alpha | "
        };
        assert_eq!(check(&format!("{prefix}{form}")).outcome, Outcome::Ready);
    }
    assert_eq!(
        checked_replacement(
            "#type=alpha | ",
            "summarize count() by bin(TimeGenerated, 20m), rack",
            ""
        ),
        "bucket(span=20m, field=[rack], function=count(), limit=500)"
    );
}

#[test]
fn steps_after_a_rounded_time_read_the_rounded_value() {
    for (rounding, reading, form) in [
        (
            "bin _time span=5m",
            "table _time, rack",
            "table([@timestamp, rack], limit=max)",
        ),
        (
            "bin span=5m _time",
            "sort - _time",
            "sort(@timestamp, order=desc, limit=10000)",
        ),
        (
            "bin timestamp span=5m",
            "fields timestamp, rack",
            "select([@timestamp, rack])",
        ),
        (
            "bin TimeGenerated span=5m",
            "eval seen = TimeGenerated",
            "seen := @timestamp",
        ),
    ] {
        let (forms, repaired) =
            repair_pipeline("#type=alpha | ", &[rounding.into(), reading.into()]);
        assert_eq!(
            forms,
            ["@timestamp := @timestamp - @timestamp % 300000", form],
            "{repaired}"
        );
    }
}

#[test]
fn unavailable_forms_do_not_hide_later_steps_and_syntax_advice_names_each_command() {
    let result =
        check("#type=alpha | eval slope = unknown_adjustment(height/5, 2) | table port, slope");
    let messages: Vec<_> = result
        .diagnostics
        .iter()
        .map(|d| d.message.as_str())
        .collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("For table, write table([port, slope], limit=max).")),
        "{messages:?}"
    );
    assert!(
        messages
            .iter()
            .all(|m| !m.contains("slope := 1") && !m.contains("Write slope :=")),
        "{messages:?}"
    );

    let result = check("#type=alpha | search sensor=near* | fields _time, sensor");
    assert!(
        result.diagnostics.iter().any(|d| d.message.contains(
            "For search, write sensor=near*. For fields, write select([@timestamp, sensor])."
        )),
        "{result:?}"
    );
}

#[test]
fn a_row_selector_without_event_time_keeps_other_stage_replacements() {
    let result =
        check("#type=alpha | stats count by bay | sort count | tail 5 | fields bay, count");
    let messages: Vec<_> = result
        .diagnostics
        .iter()
        .map(|d| d.message.as_str())
        .collect();
    for expected in [
        "For stats, write groupBy([bay], function=count(as=count), limit=max).",
        "For sort, write sort(count, order=asc, limit=10000).",
        "For fields, write select([bay, count]).",
    ] {
        assert!(
            messages.iter().any(|message| message.contains(expected)),
            "{messages:?}"
        );
    }
    assert!(
        messages
            .iter()
            .all(|message| !message.contains("write tail(5)")),
        "{messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("Use tail()")),
        "{messages:?}"
    );
    assert_eq!(
        checked_replacement("#type=alpha | ", "tail 5", ""),
        "tail(5)"
    );
}

#[test]
fn borrowed_forms_fit_their_surrounding_query() {
    for (step, form) in [
        (
            "stats count(eval(heat>=8)) as large by rack",
            "groupBy([rack], function={heat>=8 | count(as=large)}, limit=max)",
        ),
        (
            "summarize large=countif(heat >= 8) by rack",
            "groupBy([rack], function={heat >= 8 | count(as=large)}, limit=max)",
        ),
        (
            "stats stdevp(heat) as spread by rack",
            "groupBy([rack], function=stdDev(heat, as=spread), limit=max)",
        ),
        (
            "eventstats sum(heat) as total, avg(heat) as mean by rack",
            "groupBy([rack], function=[sum(heat, as=total), avg(heat, as=mean), sort(@timestamp, limit=max)], limit=max)",
        ),
        (
            "stats median(heat) as mid by rack",
            "groupBy([rack], function={percentile(heat, percentiles=[50], as=mid) | mid := rename(mid_50)}, limit=max)",
        ),
        (
            "stats p75(heat) as upper by rack",
            "groupBy([rack], function={percentile(heat, percentiles=[75], as=upper) | upper := rename(upper_75)}, limit=max)",
        ),
        (
            "stats latest(bearing) as mark by rack",
            "groupBy([rack], function={selectLast([bearing]) | mark := rename(bearing)}, limit=max)",
        ),
        (
            "stats earliest(bearing) as mark by rack",
            "groupBy([rack], function={selectFromMin(@timestamp, include=[bearing]) | mark := rename(bearing)}, limit=max)",
        ),
        (
            "stats list(bearing) by rack",
            "groupBy([rack], function=collect([bearing]), limit=max)",
        ),
        (
            "summarize arg_max(TimeGenerated, *) by rack",
            "groupBy([rack], function=tail(1), limit=max)",
        ),
        (
            "summarize arg_min(heat, *) by rack",
            "groupBy([rack], function=sort(heat, order=asc, limit=1), limit=max)",
        ),
        (
            "summarize arg_max(heat, bearing, height) by rack",
            "groupBy([rack], function=selectFromMax(heat, include=[heat, bearing, height]), limit=max)",
        ),
        (
            "summarize started = min(TimeGenerated)",
            "min(@timestamp, as=started)",
        ),
        (
            "summarize arg_max(Timestamp, bearing) by rack",
            "groupBy([rack], function=selectFromMax(field=@timestamp, include=[bearing]), limit=max)",
        ),
        (
            "order by TimeGenerated",
            "sort(@timestamp, order=desc, limit=max)",
        ),
        (
            "stats range(heat) as spread by rack",
            "groupBy([rack], function=range(heat, as=spread), limit=max)",
        ),
        (
            "streamstats count as n by rack",
            "groupBy([rack], function={sort(@timestamp, order=asc, limit=max) | accumulate(count(as=n))}, limit=max)",
        ),
        (
            r#"stats sum(heat) as "Total Heat" by rack"#,
            r#"groupBy([rack], function=sum(heat, as="Total Heat"), limit=max)"#,
        ),
        (r#"where dock == "port""#, r#"dock="port""#),
        (r#"where dock="a*b""#, r#"dock="a*b""#),
        ("where observed=expected", "observed=expected"),
        (r#"where NOT dock="near""#, r#"NOT dock="near""#),
        ("where not(heat == 200)", "not(heat=200)"),
        ("where len(route) > 100", "test(length(route) > 100)"),
        (
            "where mvcount(sensors) > 1",
            r#"test(array:length("sensors[]") > 1)"#,
        ),
        (
            r#"where cidrmatch("192.0.2.0/24", address)"#,
            r#"cidr(address, subnet="192.0.2.0/24")"#,
        ),
        ("where isempty(dock)", r#"not (dock=* dock!="")"#),
        (r#"where route has "south""#, r#"route=/\bsouth\b/i"#),
        (r#"where route !contains "south""#, "route!=/south/i"),
        (r#"where dock =~ "NEAR""#, r#"dock=/\ANEAR\z/i"#),
        (r#"where match(route, "^/south")"#, r#"route=/^\/south/"#),
        (
            "where TimeGenerated > ago(1h)",
            "test(@timestamp > now() - 3600000)",
        ),
        ("where heat between (4 .. 8)", "(heat>=4 heat<=8)"),
        ("where isnotnull(dock)", "dock=*"),
        ("where not isnull(dock)", "dock=*"),
        ("where isnull(dock)", "dock!=*"),
        (
            "where isnotempty(dock) and heat > 8",
            r#"(dock=* dock!="") and heat > 8"#,
        ),
        (
            r#"where dock in ("near", "far")"#,
            r#"in(dock, values=["near", "far"])"#,
        ),
        (
            "where dock IN (near, far)",
            r#"in(dock, values=["near", "far"])"#,
        ),
        (r#"where like(route, "%south%")"#, r#"route="*south*""#),
        (r#"where route startswith "/south""#, r"route=/\A\/south/i"),
        (r#"where route endswith "/south""#, r"route=/\/south\z/i"),
        (r#"where route contains "south""#, "route=/south/i"),
        ("where heat <> 200", "test(heat != 200)"),
        ("search stalled", r#""stalled""#),
        (r#"search "offline unit""#, r#""offline unit""#),
        ("search stalled unit", r#""stalled" "unit""#),
        (
            r#"where dock in ("near", "far") and heat > 8"#,
            r#"in(dock, values=["near", "far"]) | heat > 8"#,
        ),
        (
            r#"eval hour = strftime(_time, "%H")"#,
            r#"hour := formatTime("%H", field=@timestamp)"#,
        ),
        (
            r#"eval band = if(heat >= 8, "hot", "cold")"#,
            r#"case { heat >= 8 | band := "hot"; * | band := "cold" }"#,
        ),
        (
            r#"extend band = iff(heat < 8, "cold", "hot")"#,
            r#"case { heat < 8 | band := "cold"; * | band := "hot" }"#,
        ),
        (
            "eval half = round(heat / 2)",
            "half := heat / 2 | half := round(half)",
        ),
        (
            "eval ratio = round(heat / 2, 1)",
            "ratio := (heat / 2) * 10 | ratio := round(ratio) | ratio := ratio / 10",
        ),
        (
            r#"eval band = if(match(route, "^/south"), 1, 0)"#,
            r#"case { route=/^\/south/ | band := 1; * | band := 0 }"#,
        ),
        (
            r#"eval band = case(heat>=8, "hot", heat>=4, "warm", true(), "cold")"#,
            r#"case { heat>=8 | band := "hot"; heat>=4 | band := "warm"; * | band := "cold" }"#,
        ),
        (
            r#"extend section = extract("^/([^/]+)", 1, route)"#,
            r#"regex("^/(?<section>[^/]+)", field=route, strict=false)"#,
        ),
        (
            "extend band = bin(heat, 1000)",
            "band := heat / 1000 | band := math:floor(band) * 1000",
        ),
        ("extend width = strlen(label)", "width := length(label)"),
        ("eval width = len(label)", "width := length(label)"),
        (
            "extend bay = coalesce(dock, slip)",
            "bay := coalesce([dock, slip])",
        ),
        (
            r#"eval address = dock . "%" . slip"#,
            r#"address := format("%s%%%s", field=[dock, slip])"#,
        ),
        (
            r#"extend address = dock + "@" + slip"#,
            r#"address := format("%s@%s", field=[dock, slip])"#,
        ),
        (
            r#"extend address = strcat(dock, "@", slip)"#,
            r#"address := format("%s@%s", field=[dock, slip])"#,
        ),
        ("eval heat = 1, pressure = 2", "heat := 1 | pressure := 2"),
        (
            "rename dock as bay, hold as berth",
            "rename([[dock, bay], [hold, berth]])",
        ),
        (
            "rename dock as bay hold as berth",
            "rename([[dock, bay], [hold, berth]])",
        ),
        (
            "project bay = dock, mass",
            "rename(field=dock, as=bay) | select([bay, mass])",
        ),
        ("project-rename bay = dock", "rename(field=dock, as=bay)"),
        ("project-away mass", "drop([mass])"),
        ("top 4 by load", "sort(load, order=desc, limit=4)"),
        ("top 4 by load asc", "sort(load, order=asc, limit=4)"),
        ("head limit=4", "head(4)"),
        ("sort 6 - load", "sort(load, order=desc, limit=6)"),
        ("sort 0 - load", "sort(load, order=desc, limit=max)"),
        (
            "sort - load, + dock",
            "sort([load, dock], order=[desc, asc], limit=10000)",
        ),
        (
            "sort -load dock",
            "sort([load, dock], order=[desc, asc], limit=10000)",
        ),
        (
            "chart count over dock by region",
            "groupBy([dock, region], function=count(), limit=max)",
        ),
        ("spath", "parseJson()"),
        ("spath input=packet", "parseJson(field=packet)"),
        ("iplocation address", "ipLocation(address)"),
        (
            "lookup depots.csv depot OUTPUT city",
            r#"match(file="depots.csv", field=depot, column=depot, include=[city], strict=false)"#,
        ),
        (
            "lookup depots.csv name AS depot OUTPUT city, street",
            r#"match(file="depots.csv", field=depot, column=name, include=[city, street], strict=false)"#,
        ),
    ] {
        assert_eq!(
            checked_replacement("#type=alpha | ", step, ""),
            form,
            "{step}"
        );
    }
    let result = check("#type=alpha | stats stdev(heat) as spread by rack");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("divides by the number of events")
                && d.message.contains("one less")
                && d.message.contains("stdDev(heat, as=spread)")),
        "{result:?}"
    );
    let (forms, _) = repair_pipeline(
        "#type=alpha | ",
        &["stats max(heat) by rack".into(), "sort - max(heat)".into()],
    );
    assert_eq!(forms[1], "sort(_max, order=desc, limit=10000)");
}

#[test]
fn location_advice_does_not_leave_later_stages_reading_unprefixed_outputs() {
    for query in [
        "#type=alpha | iplocation beacon | table beacon, City, Region | where isnotnull(City)",
        "#type=alpha | iplocation beacon | table([beacon, City], limit=max)",
    ] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d
                .message
                .contains("output starts with the input field name")),
            "{result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("Write ipLocation(")
                    && !d.message.contains("Write table(")),
            "{result:?}"
        );
    }
    let (forms, _) = repair_pipeline(
        "#type=alpha | ",
        &["iplocation beacon".into(), "stats count by Country".into()],
    );
    assert_eq!(
        forms,
        [
            "ipLocation(beacon)",
            "groupBy([beacon.country], function=count(), limit=max)",
        ]
    );
}

#[test]
fn borrowed_bucket_and_distinct_count_share_time_keys() {
    let result = check("#type=alpha | bucket _time span=20m | stats dc(bearing) by _time");
    assert!(
        result.diagnostics.iter().any(|d| d.message.contains(
            r#"Write bucket(span=20m, function=count(bearing, distinct=true, as="dc(bearing)"))."#
        )),
        "{result:?}"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("Leave out stats dc(bearing) by _time")),
        "{result:?}"
    );
}

#[test]
fn assignments_at_the_start_also_need_cql_syntax() {
    for (query, form) in [
        (r#"eval x=lower(user) | x="a""#, "x := lower(user)"),
        (r#"eval x=5 | (x="a" or x="b")"#, "x := 5"),
        (r#"extend x=tolower(user) | x="a""#, "x := lower(user)"),
    ] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains(form)),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            !result.diagnostics.iter().any(|d| matches!(
                d.code.as_str(),
                "CQL_FILTER_CONTRADICTION" | "CQL_OR_NO_EFFECT"
            )),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "eval x=5 | x=6\n// cqlmatic accept CQL_BARE_FUNCTION_NAME: these words are intentional",
        "eval x=5 | x=6 | x=7",
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FILTER_CONTRADICTION"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}
