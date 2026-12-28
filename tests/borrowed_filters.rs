use cqlmatic::{app, contracts::*};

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

fn warns(query: &str, code: &str, hint: &str, spelling: &str) -> Analysis {
    let result = check(query);
    assert_eq!(
        result.validation.status,
        Acceptance::Accepted,
        "{query}: {:?}",
        result.diagnostics
    );
    assert_eq!(
        result.outcome,
        Outcome::NeedsFix,
        "{query}: {:?}",
        result.diagnostics
    );
    let warnings: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .collect();
    assert_eq!(warnings.len(), 1, "{query}: {:?}", result.diagnostics);
    assert!(
        warnings[0].message.contains(hint),
        "{query}: {:?}",
        warnings[0]
    );
    let span = warnings[0].span.as_ref().unwrap();
    assert_eq!(&query[span.start..span.end], spelling, "{query}");
    result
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

const OPERATOR: &str = "CQL_OPERATOR_TEXT";
const GLUED: &str = "CQL_FILTER_GLUED_TEXT";
const NULL: &str = "CQL_NULL_TEXT";
const COMMAND: &str = "CQL_BARE_COMMAND_WORD";

#[test]
fn literal_tilde_values_do_not_get_operator_advice() {
    for query in [
        r#"rank=3 path="~/home/bin""#,
        r#"a="~" /x/"#,
        "a=1 b=~blog /x/",
    ] {
        ready(query);
    }
}

#[test]
fn arithmetic_covers_the_whole_expression() {
    for (query, hint) in [
        (
            "bytesOut + bytesIn > 1000",
            "test(bytesOut + bytesIn > 1000)",
        ),
        ("a * 2 > 10", "test(a * 2 > 10)"),
        ("bytes % 1024 = 0", "test(bytes % 1024 == 0)"),
        ("bytes / 1024 / 1024 > 10", "test(bytes / 1024 / 1024 > 10)"),
        ("a - b >= 5", "test(a - b >= 5)"),
        ("bytes > 10 * 1024 * 1024", "test(bytes > 10 * 1024 * 1024)"),
        ("x > 5 + 3", "test(x > 5 + 3)"),
        ("x = a * 2", "x := a * 2"),
        ("x = a + b * 2", "x := a + b * 2"),
        ("x = bytes / 1024 / 1024", "x := bytes / 1024 / 1024"),
        ("x = a % 2", "x := a % 2"),
        (r#"x = "a" + b"#, r#"x := format("a%s", field=b)"#),
        (
            r#"x = user.name + "@" + host.name"#,
            r#"x := format("%s@%s", field=[user.name, host.name])"#,
        ),
        (
            r#"x = "id-" + a + "%" + b"#,
            r#"x := format("id-%s%%%s", field=[a, b])"#,
        ),
        (r#"x = a + " ms""#, r#"x := format("%s ms", field=a)"#),
        ("total = bytesIn+bytesOut", "total := bytesIn + bytesOut"),
    ] {
        for wrapped in [
            query.into(),
            format!("a=1 and ({query}) or b=2"),
            format!("case {{ {query}; * }}"),
        ] {
            warns(&wrapped, GLUED, hint, query);
        }
        ready(hint);
    }
    let query = "ok=1 user + peer > 5";
    warns(
        query,
        GLUED,
        "Write test(user + peer > 5) as a step of its own, behind a pipe.",
        "user + peer > 5",
    );
    assert!(
        !check(query)
            .diagnostics
            .iter()
            .any(|d| d.message.contains("case {"))
    );
    ready("ok=1 | test(user + peer > 5)");
    let branch = "case { a=1; test(user + peer > 5) }";
    warns("ok=1 or user + peer > 5", GLUED, branch, "user + peer > 5");
    ready(branch);
    let query = "not user + peer > 5";
    warns(query, GLUED, "Write not test(user + peer > 5).", query);
    ready("not test(user + peer > 5)");
    for query in [
        "login - user=bob",
        "a + b = c",
        "login - code=500",
        "error * code=500",
        "total!=bytesIn - bytesOut",
        "total=bytesIn AND + bytesOut",
        "total=bytesIn +",
        "tz=UTC+1",
        "host=web-01",
        r#"total=bytesIn + "bytesOut""#,
        r#"total="bytesIn" + bytesOut"#,
        r#"total=a + "@" + b=c"#,
    ] {
        ready(query);
    }
}

#[test]
fn other_languages_operator_spellings() {
    for (query, hint) in [
        (r#"user has "x""#, "user=/"),
        (r#"user has_cs "x""#, "user=/"),
        (r#"user contains_cs "x""#, r#"user="*x*""#),
        (r#"user startswith_cs "x""#, r#"user="x*""#),
        (r#"user endswith_cs "x""#, r#"user="*x""#),
        (r#"user hasprefix "x""#, r"user=/\bx/i"),
        (r#"user hassuffix "x""#, "user=/"),
        (r#"user !has "x""#, "user!=/"),
        (r#"user !contains "x""#, "user!=/"),
        (r#"user !startswith "x""#, "user!=/"),
        (r#"user !endswith "x""#, "user!=/"),
        (r#"user not contains "x""#, "user!=/"),
        (r#"user not has "x""#, "user!=/"),
        (r#"user does not contain "x""#, "user!=/"),
        (r#"user does not start with "x""#, r"user!=/\Ax/"),
        (r#"user does not equal "x""#, r#"user!="x""#),
        (r#"user not startswith "x""#, r"user!=/\Ax/i"),
        (r#"user not matches "x""#, "user!=/x/"),
        (r#"user not equals "x""#, r#"user!="x""#),
        (r#"user icontains "x""#, "user=/x/i"),
        (r#"user not ilike "%x%""#, r"user!=/\A[\s\S]*x[\s\S]*\z/i"),
        (r#"user beginswith "x""#, r"user=/\Ax/"),
        (r#"CommandLine has "-enc""#, r"CommandLine=/-enc\b/i"),
        (r#"user starts with "x""#, "user=/"),
        (r#"user ends with "x""#, "user=/"),
        (r#"user matches "x""#, "user=/x/"),
        (r#"user matches regex "x""#, "user=/x/"),
        (r#"user rlike "x""#, "user=/x/"),
        (r#"user ilike "%x%""#, "user=/"),
        (r#"user ilike "x_y""#, r"user=/\Ax[\s\S]y\z/i"),
        (r#"user regexp "x""#, "user=/x/"),
        (r#"user eq "x""#, r#"user="x""#),
        (r#"user ne "x""#, r#"user!="x""#),
        ("bytes gt 5", "bytes>5"),
        ("bytes ge 5", "bytes>=5"),
        ("bytes lt 5", "bytes<5"),
        ("bytes le 5", "bytes<=5"),
        (r#"user gt "x""#, "user>NUMBER"),
        (r#"user eq "x*y""#, r"user=/\Ax\*y\z/"),
        (r#"user is "x""#, r#"user="x""#),
        (r#"user is not "x""#, r#"user!="x""#),
        ("bytes between (5 .. 10)", "bytes>=5 bytes<=10"),
        ("bytes between (5..10)", "bytes>=5 bytes<=10"),
        ("bytes not between 5 and 10", "not (bytes>=5 bytes<=10)"),
        (
            r#"stamp between "2026-01-01" and "2026-01-02""#,
            "parseTimestamp",
        ),
        (
            r#"@timestamp between "2026-01-01" and "2026-01-02""#,
            "time range",
        ),
        ("port=80..90", "port>=80 port<=90"),
        ("a=1 & b=2", "use and"),
        (r#"user = not "bob""#, r#"user!="bob""#),
        ("user = NOT bob", r#"user="NOT bob""#),
    ] {
        for wrapped in [
            query.into(),
            format!("marker=1 ({query})"),
            format!("case {{ {query}; * }}"),
        ] {
            warns(&wrapped, OPERATOR, hint, query);
        }
    }
    for (query, hint) in [
        ("CommandLine not null", "CommandLine=*"),
        ("exists CommandLine", "CommandLine=*"),
        ("bytes IS NOT NULL", "bytes=*"),
    ] {
        warns(query, NULL, hint, query);
        warns(&format!("not ({query})"), NULL, hint, query);
    }
    warns("bytes IS NULL", NULL, "Write bytes!=*.", "bytes IS NULL");
    warns(
        "not bytes between (5 .. 10)",
        OPERATOR,
        "Write not (bytes>=5 bytes<=10).",
        "not bytes between (5 .. 10)",
    );
    ready("not (bytes>=5 bytes<=10)");
    let has = r#"user has "x""#;
    for query in [
        format!("a=1 or {has}"),
        format!("{has} or a=1"),
        format!("join(query={{ {has} }}, field=id)"),
    ] {
        warns(&query, OPERATOR, r"user=/\bx\b/i", has);
    }
    warns(
        r#"!user has "x""#,
        OPERATOR,
        r"not (user=/\bx\b/i)",
        r#"!user has "x""#,
    );
    for query in [
        r"user=/\bx\b/i",
        r"user!=/\bx\b/i",
        r"user=/\Ax\*y\z/",
        r"user=/\A[\s\S]*x[\s\S]*\z/i",
        r#"not user=*"#,
        "test(bytes > 10 * 1024 * 1024)",
    ] {
        ready(query);
    }
    warns(
        "ImageFileName starts with cmd",
        OPERATOR,
        r"ImageFileName=/\Acmd/",
        "ImageFileName starts with cmd",
    );
    for query in [
        "user has left",
        "user has 5 failed logins",
        "PowerShell has stopped working",
        "explorer.exe has stopped working",
        "access_token has expired",
        "VALUE IS NULL",
        "value is null",
        "user not gt 5",
        "gap between 5 and seven",
        "queue is empty",
        "a contains b",
        "user & group",
        r#""user has x""#,
        r#"user "has" "x""#,
        r#"user has and "x""#,
        "service starts with errors",
        "job does not contain errors",
        "user.name icontains b=1",
        "a=1 or & b=2",
    ] {
        ready(query);
    }
}

#[test]
fn colon_filters_and_literal_colons() {
    for (query, hint) in [
        (r#"process.name:"cmd.exe""#, r#"process.name="cmd.exe""#),
        (r#"user:"bob""#, r#"user="bob""#),
        ("process.name:cmd.exe", r#"process.name="cmd.exe""#),
        ("process.name: cmd.exe", r#"process.name="cmd.exe""#),
        ("process.name:\ncmd.exe", r#"process.name="cmd.exe""#),
        (
            "user.name:(bob or alice)",
            r#"in(user.name, values=["bob", "alice"])"#,
        ),
        ("user.name:*", "user.name=*"),
        ("source.port:443", "source.port=443"),
        ("EventID:4688", "EventID=4688"),
        ("source.ip:192.0.2.1", r#"source.ip="192.0.2.1""#),
        ("event_id: 4624", r#"event_id="4624""#),
        // Rules for Elastic put spaces around the colon.
        (r#"process.name : "cmd.exe""#, r#"process.name="cmd.exe""#),
        ("event.code : 4624", r#"event.code="4624""#),
        ("user.name : *", "user.name=*"),
        ("process.name :cmd.exe", r#"process.name="cmd.exe""#),
        ("_exists_:user", "user=*"),
    ] {
        for wrapped in [
            query.into(),
            format!("marker=1 and ({query})"),
            format!("case {{ {query}; * }}"),
        ] {
            let expected = if query == "user.name:(bob or alice)" && wrapped.starts_with("marker=")
            {
                r#"(user.name="bob" or user.name="alice")"#
            } else {
                hint
            };
            warns(&wrapped, OPERATOR, expected, query);
        }
        ready(hint);
    }
    warns(
        "not _exists_:user",
        OPERATOR,
        "not user=*",
        "not _exists_:user",
    );
    warns(
        "a=1 or user.name:(bob or alice)",
        OPERATOR,
        r#"(user.name="bob" or user.name="alice")"#,
        "user.name:(bob or alice)",
    );
    ready(r#"a=1 or (user.name="bob" or user.name="alice")"#);
    let range = r#"cidr(source.ip, subnet="10.0.0.0/8")"#;
    let ranges = r#"cidr(source.ip, subnet=["10.0.0.0/8", "192.0.2.0/24"])"#;
    for (query, step) in [
        ("source.ip:10.0.0.0/8", range),
        (r#"source.ip : "10.0.0.0/8""#, range),
        ("source.ip:(10.0.0.0/8 or 192.0.2.0/24)", ranges),
    ] {
        warns(query, OPERATOR, &format!("Write {step}. "), query);
        let negated = format!("not {query}");
        warns(&negated, OPERATOR, &format!("Write not {step}. "), &negated);
        let own = format!("Write {step} as a step of its own");
        warns(&format!("a=1 {query}"), OPERATOR, &own, query);
        let branch = format!("case {{ a=1; {step} }}");
        warns(&format!("a=1 or {query}"), OPERATOR, &branch, query);
        for cql in [step, &format!("not {step}"), &branch] {
            ready(cql);
        }
    }
    // A comparison, a call or `and` after the value belongs to a filter, another plain word to a message.
    for next in [
        "a=1",
        "a = 1",
        "and a=1",
        "| count()",
        r#""text""#,
        "user.id: 7",
    ] {
        let query = format!("process.name: cmd.exe {next}");
        let hints = check(&query).diagnostics;
        let hint = r#"process.name="cmd.exe""#;
        assert!(
            hints.iter().any(|d| d.message.contains(hint)),
            "{query}: {hints:?}"
        );
    }
    for filter in [
        "process.name:cmd.exe",
        "process.name : cmd.exe",
        r#"process.name: "cmd.exe""#,
    ] {
        let query = format!("{filter} failed");
        warns(&query, OPERATOR, r#"process.name="cmd.exe""#, filter);
    }
    for query in ["objectArray:eval", "path=~/bin/x"] {
        assert!(!check(query).diagnostics.iter().any(|d| d.code == OPERATOR));
    }
    for query in [
        "https://example.com/file",
        r#"C:\Windows\System32"#,
        "12:34:56",
        "2001:db8::1",
        "aa:bb:cc:dd:ee:ff",
        "foo::bar",
        "example.com:443",
        "web_01:8080",
        "web.grid:8080",
        "Started : done",
        r#"Started : "done""#,
        "10.0.0.1:443",
        "user_name:",
        "java.lang.Error: text",
        "NetworkManager: connection activated",
        "sshd.service: Deactivated successfully",
        "a=1 pam_unix: authentication failure",
        "app.py: line 5",
        r#"java.lang.Error: "text""#,
        r#"Target Dashboard: "Detailed Server Analysis""#,
        r#"after: "Login + 5m" before: "Logout""#,
        r#""process.name:cmd.exe""#,
    ] {
        ready(query);
    }
}

#[test]
fn time_modifiers_are_comparisons() {
    for (query, hint) in [
        ("earliest=-24h", "setTimeInterval(start=24h)"),
        ("latest=now", "time range"),
        ("earliest=-1d@d", "time range"),
    ] {
        for wrapped in [
            query.into(),
            format!("a=1 and ({query})"),
            format!("case {{ {query}; * }}"),
        ] {
            warns(&wrapped, OPERATOR, hint, query);
        }
    }
    for query in [
        "earliest=red",
        "earliest:=\"old\" | earliest=-24h",
        "earliest=-1h | earliest:=\"old\"",
        "eval(earliest=24) | earliest=-24h",
        "earliest:=24 | case { earliest=-24h; * }",
        "latest=\"now\"",
    ] {
        ready(query);
    }
    ready("setTimeInterval(start=24h)");
}

#[test]
fn borrowed_commands_need_a_command_shape() {
    for (query, hint) in [
        ("eventstats count by user", "sort(@timestamp, limit=max)"),
        ("streamstats count", "accumulate"),
        ("mvexpand files", "split"),
        ("mv-expand files", "split"),
        ("makeresults", "createEvents"),
        ("inputlookup example.csv", "readFile"),
        ("appendcols", "join"),
        ("group_by host", "groupBy"),
        ("group by X", "groupBy"),
        ("having X > 5", "X > 5"),
        ("having count > 5", "count > 5"),
        ("filter X > 5", "X > 5"),
        ("let X = 5", "Use an assignment"),
        ("set X = 5", "Use an assignment"),
        ("bin X span=1h", "math:floor()"),
        ("transaction X maxspan=5m", "session()"),
        (
            "chart count by X",
            "groupBy([X], function=count(), limit=max)",
        ),
        ("render timechart", "timeChart()"),
        ("render piechart", "Leave this step out"),
        ("render table", "Leave this step out"),
        ("render barchart with (title=X)", "Leave this step out"),
        ("bin span=1h X", "math:floor()"),
        ("reverse", "sort()"),
        ("uniq", "groupBy()"),
        (
            "rare X",
            "groupBy([X], limit=max) | sort(_count, order=asc, limit=10)",
        ),
        (
            "rare limit=5 X by Y",
            "groupBy([Y], function={groupBy([X], limit=max) | sort(_count, order=asc, limit=5)}, limit=max)",
        ),
        (
            "delta X",
            "neighbor([X], prefix=previous) | delta := X - previous.X",
        ),
        (
            "delta X as change",
            "neighbor([X], prefix=previous) | change := X - previous.X",
        ),
        ("unwind X", "split()"),
        ("flatten X", "split()"),
        (
            "aggregate count by X",
            "groupBy([X], function=count(), limit=max)",
        ),
        ("facet by X", "groupBy()"),
        (r#"grok X "%{IP:ip}""#, "regex()"),
        (r#"dissect X "%{user} %{host}""#, "regex()"),
        (r#"parse X with * "user=" user " " *"#, "regex()"),
        ("enrich users on X", "match()"),
        (r#"kv pairdelim=";" kvdelim="=""#, "kvParse()"),
    ] {
        warns(&format!("a=1 | {query}"), COMMAND, hint, query);
    }
    for (word, arguments, hint) in [
        ("filldown", " X", "selectLast()"),
        ("fieldsummary", "", "fieldstats()"),
        ("getschema", "", "fieldstats()"),
        ("addtotals", " row=true", "Use an assignment"),
        ("addcoltotals", "", "appendAggregation()"),
        ("autoregress", " X p=1", "neighbor()"),
        ("accum", " X", "accumulate()"),
        ("timeslice", " 1h", "bucket()"),
        ("inputcsv", " example.csv", "readFile()"),
        ("outputlookup", " example.csv", "cannot write a file"),
        ("makemv", r#" delim="," X"#, "splitString()"),
        ("nomv", " X", "concatArray()"),
        ("mvcombine", " X", "collect()"),
        ("mv_expand", " X", "split()"),
        ("strcat", r#" X ":" Y pair"#, "format()"),
        ("rangemap", " field=X low=0-10", "case { ... }"),
        ("xmlkv", "", "parseXml()"),
        ("parse-kv", " X", "kvParse()"),
        ("erex", " X", "regex()"),
        ("xyseries", " X Y Z", "transpose()"),
        ("geostats", " count by X", "worldMap()"),
        ("project-keep", " X", "select()"),
    ] {
        for query in [
            format!("{word}{arguments}"),
            format!("a=1 | {word}{arguments}"),
        ] {
            let result = check(&query);
            assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.code == COMMAND && d.message.contains(hint)),
                "{query}: {:?}",
                result.diagnostics
            );
        }
        ready(&format!(r#"a=1 | "{word}""#));
    }
    for query in [
        "group by X",
        "having X > 5",
        "filter X > 5",
        "let X = 5",
        "set X = 5",
        "bin X span=1h",
        "transaction X",
        "a=1 | group health",
        "a=1 | chart ready",
        "a=1 | chart of all hosts",
        "a=1 | render failed",
        "rare X",
        "delta X",
        "reverse",
        "a=1 | reverse shell",
        "a=1 | uniq -c",
        "a=1 | flatten",
        "a=1 | parse failed",
        "a=1 | parse error with text",
        "a=1 | transaction failed",
        "a=1 | bin sh",
        "a=1 | grok",
        "a=1 | enrich",
        "a=1 | extract failed",
    ] {
        ready(query);
    }
}

#[test]
fn a_function_cannot_be_a_filter_value() {
    for (query, expression) in [
        ("x = lower(user)", "lower(user)"),
        ("x = length(a) + 5", "length(a) + 5"),
    ] {
        let assign = format!("x := {expression}");
        let compare = format!("test(x == {expression})");
        let result = warns(query, GLUED, &assign, query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(&compare))
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FILTER_PAREN_SPLIT")
        );
        ready(&assign);
        ready(&compare);
    }
    for (query, call) in [
        ("x = cidr(a)", "cidr"),
        ("x = regex(a)", "regex"),
        ("x = wildcard(a)", "wildcard"),
        ("x = test(a)", "test"),
        ("x = splitString(a)", "splitString"),
    ] {
        warns(
            query,
            GLUED,
            &format!("Call {call}() in its own stage."),
            query,
        );
    }
    ready("x=custom(user)");
}

#[test]
fn a_pipe_beside_two_bare_alternatives_is_ambiguous() {
    let query = "#event_simpleName=CreateService|ModifyServiceBinary";
    let result = check(query);
    assert_eq!(result.outcome, Outcome::Ready);
    let d = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_OR_FREE_TEXT")
        .unwrap();
    let hint =
        r##"in(field="#event_simpleName", values=["CreateService", "ModifyServiceBinary"])"##;
    assert!(d.message.contains(hint), "{d:?}");
    ready(hint);
    let query = "source=demo #event_simpleName=CreateService|ModifyServiceBinary";
    assert!(
        check(query)
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_OR_FREE_TEXT" && d.message.contains(hint))
    );
    for query in [
        "#type=a |error",
        "#type=a| error",
        "#type=a|error timeout",
        "#type=a|count()",
        r#"#type="a"|error"#,
    ] {
        let result = check(query);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_OR_FREE_TEXT"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let query = "#type=a|error|count()";
    ready(query);
    assert!(
        check(query)
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_OR_FREE_TEXT")
    );
}

#[test]
fn ordinary_phrases_can_start_with_function_names() {
    for phrase in [
        "session has expired",
        "window closed",
        "duration exceeded",
        "test failed",
        "start requested",
        "end reached",
        "hash changed",
        "now running",
        "partition removed",
        "range exceeded",
        "sample collected",
        "series ended",
        "neighbor joined",
        "default changed",
        "percentage dropped",
    ] {
        ready(phrase);
        ready(&format!("ok=1 | {phrase}"));
    }
    for phrase in [
        "session",
        "sample 10",
        "window 5",
        "test a>5",
        "default field=x",
        "session by user",
        "sort opened for root",
    ] {
        let query = format!("ok=1 | {phrase}");
        assert!(
            check(&query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_BARE_FUNCTION_NAME"),
            "{query}"
        );
    }
}

#[test]
fn filter_repairs_keep_negation_and_values() {
    let cases = [
        (
            "port in (7, 29)",
            "in(port, values=[7, 29])",
            "!in(port, values=[7, 29])",
        ),
        (
            "port=[7, 29]",
            "in(port, values=[7, 29])",
            "!in(port, values=[7, 29])",
        ),
        (
            "port=(7 OR 29)",
            "in(port, values=[7, 29])",
            "!in(port, values=[7, 29])",
        ),
        (
            r#"contains(actor, "ops")"#,
            r#"actor="*ops*""#,
            r#"actor!="*ops*""#,
        ),
        (
            r#"startsWith(actor, "ops")"#,
            r#"actor="ops*""#,
            r#"actor!="ops*""#,
        ),
        (
            r#"endsWith(actor, "ops")"#,
            r#"actor="*ops""#,
            r#"actor!="*ops""#,
        ),
        ("isnull(actor)", "not actor=*", "actor=*"),
        (
            "isempty(actor)",
            r#"(not actor=* or actor="")"#,
            r#"(actor=* actor!="")"#,
        ),
        (
            r#"lower(actor)="ops""#,
            r#"test(lower(actor) == "ops")"#,
            r#"!test(lower(actor) == "ops")"#,
        ),
        ("size > 3*256", "test(size > 3*256)", "!test(size > 3*256)"),
        (
            "size > ceiling",
            "test(size > ceiling)",
            "!test(size > ceiling)",
        ),
        ("actor==ops", "actor=ops", "not actor=ops"),
        (
            r#"cidr(addr, subnet="192.0.2.0/26")"#,
            r#"cidr(addr, subnet="192.0.2.0/26")"#,
            r#"!cidr(addr, subnet="192.0.2.0/26")"#,
        ),
        (
            r#"actor contains "a.b*""#,
            r"actor=/a\.b\*/i",
            r"actor!=/a\.b\*/i",
        ),
        (
            r#"actor startswith "a/b""#,
            r"actor=/\Aa\/b/i",
            r"actor!=/\Aa\/b/i",
        ),
        (
            r#"actor endswith "a[b""#,
            r"actor=/a\[b\z/i",
            r"actor!=/a\[b\z/i",
        ),
        (
            r#"actor in~ ("ops", "lab")"#,
            r#"in(actor, values=["ops", "lab"], ignoreCase=true)"#,
            r#"!in(actor, values=["ops", "lab"], ignoreCase=true)"#,
        ),
        (
            r#"actor has_any ("ops", "lab")"#,
            r"(actor=/\bops\b/i or actor=/\blab\b/i)",
            r"not (actor=/\bops\b/i or actor=/\blab\b/i)",
        ),
        (
            r#"actor has_all ("ops", "lab")"#,
            r"(actor=/\bops\b/i actor=/\blab\b/i)",
            r"not (actor=/\bops\b/i actor=/\blab\b/i)",
        ),
        ("actor is null", "actor!=*", "actor=*"),
        ("actor IS NOT NULL", "actor=*", "actor!=*"),
        (
            "actor:(ops OR lab)",
            r#"in(actor, values=["ops", "lab"])"#,
            r#"!in(actor, values=["ops", "lab"])"#,
        ),
        ("actor:*", "actor=*", "actor!=*"),
        ("actor:ops*", r#"actor="ops*""#, r#"actor!="ops*""#),
        ("status:>=503", "status>=503", "not status>=503"),
        (
            "size:[1 TO 5]",
            "(size>=1 size<=5)",
            "not (size>=1 size<=5)",
        ),
        ("size:[10 TO *]", "size>=10", "not size>=10"),
        ("actor:/op+s/", "actor=/op+s/", "actor!=/op+s/"),
    ];
    for (written, positive, negative) in cases {
        for (written, expected) in [
            (written.to_owned(), positive),
            (format!("not ({written})"), negative),
        ] {
            let query = format!("#type=demo {written} | count()");
            let result = check(&query);
            assert!(
                result.diagnostics.iter().any(|d| {
                    expected.starts_with("cidr(") && d.message.contains(expected)
                        || d.message.match_indices("rite ").any(|(at, _)| {
                            d.message[at + 5..]
                                .strip_prefix(expected)
                                .is_some_and(|tail| tail.starts_with(['.', ' ']))
                        })
                }),
                "{query}: want {expected}: {:?}",
                result.diagnostics
            );
            ready(expected);
        }
    }
}

#[test]
fn filter_repair_respects_placement_and_quoted_searches() {
    for query in [
        "user:(ops or lab)",
        "| error:(timeout)",
        "not a:(d)",
        "case { a:b:(d); * }",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SYNTAX" && d.message.contains("in("))
        );
    }
    for query in [
        "user.name:(ops or lab)",
        "user-name:(ops or lab)",
        "#user:(ops or lab)",
        "@user:(ops or lab)",
        "user: (ops or lab)",
    ] {
        warns(query, OPERATOR, "Write in(", query);
    }
    for query in [
        r#""actor is null""#,
        "error:404",
        "actor:ops",
        "log reports actor is null",
        "http://localhost",
        "https://intranet",
    ] {
        ready(query);
    }
    for (query, expected) in [
        ("#type=demo | actor is null", "actor!=*"),
        ("#type=demo actor IS NOT NULL", "actor=*"),
        (r#"actor not like "ops*""#, r#"not actor like "ops*""#),
        (r#"not (actor not like "ops*")"#, r#"actor like "ops*""#),
        (
            r#"actor !in~ ("ops", "lab")"#,
            r#"!in(actor, values=["ops", "lab"], ignoreCase=true)"#,
        ),
        (
            r#"not actor in~ ("ops", "lab")"#,
            r#"!in(actor, values=["ops", "lab"], ignoreCase=true)"#,
        ),
        (
            r#"actor=ops or ip=192.0.2.0/26"#,
            r#"case { actor = "ops"; cidr(ip, subnet="192.0.2.0/26") }"#,
        ),
        (
            r#"actor=ops or not ip=192.0.2.0/26"#,
            r#"case { actor = "ops"; not cidr(ip, subnet="192.0.2.0/26") }"#,
        ),
        (
            "#type=demo not /* exclude */ port in (7, 29)",
            "write !in(port, values=[7, 29])",
        ),
        (
            "#type=demo not // exclude\n port in (7, 29)",
            "write !in(port, values=[7, 29])",
        ),
        (
            "#type=demo not (/* exclude */ port in (7, 29) /* old ports */)",
            "write !in(port, values=[7, 29])",
        ),
        (
            "ok=1 or host_id:(ops or lab)",
            r#"Write (host_id="ops" or host_id="lab")."#,
        ),
        (
            "ok=1 and not host_id:(ops or lab)",
            r#"Write not (host_id="ops" or host_id="lab")."#,
        ),
        ("url=/a/ or /b/", "whole event"),
        ("not (url=/a/ or /b/)", "whole event"),
        (
            "not (rack=1 port in (7, 29))",
            "negation applies to the whole group",
        ),
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(expected)),
            "{query}: want {expected}: {:?}",
            result.diagnostics
        );
    }
}
