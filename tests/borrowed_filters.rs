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
    for query in [
        "objectArray:eval",
        "path=~/bin/x",
        "bash ~/bin/",
        "bash ~/.ssh/config",
        "bash.exe ~/.ssh/",
        "user~/bin/x",
        r#""~/bin/""#,
        "PROGRA~1",
    ] {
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
                result.diagnostics.iter().any(|d| d.message.contains(hint)),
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
    for (query, hint) in [
        ("x = cidr(a)", "Use cidr()"),
        ("x = regex(a)", "x=/a/"),
        ("x = wildcard(a)", "x=\"a\""),
        ("x = test(a)", "test(x == test(a))"),
        ("x = splitString(a)", "calculate it in a step before"),
    ] {
        warns(query, GLUED, hint, query);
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
    // A name with a space keeps its quotes.
    for (query, hint) in [
        (r#""User Name"=root or null"#, r#""User Name"!=*"#),
        (r#""User Name"=root or null"#, r#""User Name"="null""#),
        (r#""User Name"=root or admin"#, r#""User Name"="admin""#),
        (
            r#""User Name"=root or admin"#,
            r#"in("User Name", values=["#,
        ),
    ] {
        let result = check(query);
        let mut found = result.diagnostics.iter();
        let found = found.find(|d| d.code == "CQL_OR_FREE_TEXT").unwrap();
        assert!(found.message.contains(hint), "{found:?}");
        assert!(!found.message.contains(" User Name"), "{found:?}");
        if !hint.ends_with('[') {
            ready(&format!("{query} or {hint}"));
        }
    }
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
        "chart values missing",
        "stats sum mismatch detected",
        "stats max retries exceeded",
        "stats min memory reached",
        "stats of max retries exceeded by user",
        "stats min max avg",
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
        "stats sum bytes",
        "stats max bytes by user",
        "stats sum bytes as total by user",
        "stats earliest @timestamp latest @timestamp by user",
        "stats sum bytes avg bytes by user",
        "stats count avg bytes by host",
        "stats first user last user by host",
        "stats sum bytes count by host",
        "timechart avg cpu max cpu by host",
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

#[test]
fn command_words_inside_filters_show_cql() {
    let prefix = "#kind=synthetic";
    for (tail, replacement) in [
        ("where AccountName=bob", "AccountName=bob"),
        (
            r#"WhErE AccountName="bob" HostName=x"#,
            r#"AccountName="bob" HostName=x"#,
        ),
        ("HAVING _count>5", "_count>5"),
        (
            "where cidr(RemoteIP, subnet=\"192.0.2.0/24\")",
            "| cidr(RemoteIP, subnet=\"192.0.2.0/24\")",
        ),
        (
            "ORDER BY AccountName",
            "| sort(AccountName, order=asc, limit=max)",
        ),
        (
            "SORT BY @timestamp DESC",
            "| sort(@timestamp, order=desc, limit=max)",
        ),
        (
            "GROUP BY AccountName, HostName",
            "| groupBy([AccountName, HostName], limit=max)",
        ),
        (
            "ORDER BY timestamp",
            "| sort(timestamp, order=asc, limit=max)",
        ),
        ("AccountName=bob LIMIT 10", "AccountName=bob | head(10)"),
        (
            "AccountName=bob ORDER BY @timestamp DESC LIMIT 10",
            "AccountName=bob | sort(@timestamp, order=desc, limit=10)",
        ),
        (
            "ORDER /* explanation */ BY AccountName",
            "| sort(AccountName, order=asc, limit=max)",
        ),
    ] {
        let result = check(&format!("{prefix} {tail}"));
        assert_ne!(
            result.outcome,
            Outcome::Ready,
            "{tail}: {:?}",
            result.diagnostics
        );
        let hint = replacement
            .split_once(" | ")
            .map_or(replacement.trim_start_matches("| "), |(_, step)| step);
        assert!(
            result.diagnostics.iter().any(|d| matches!(
                d.code.as_str(),
                COMMAND | "CQL_SYNTAX" | "CQL_FUNCTION_FILTER_COMPOSITION"
            ) && d.message.contains(hint)),
            "{tail}: {:?}",
            result.diagnostics
        );
        ready(&format!("{prefix} {replacement}"));
    }
}

#[test]
fn commands_inside_filters_respect_scope_and_text() {
    for query in [
        "#kind=synthetic rate limit 10",
        "#kind=synthetic sorted by name",
        "#kind=synthetic error where",
        r#"#kind=synthetic order by "timestamp""#,
        "#kind=synthetic order by",
        "#kind=synthetic group by details extra words",
        "#kind=synthetic limit 10 more",
        "#kind=synthetic error where x=1",
        "#kind=synthetic where message",
        r#"#kind=synthetic "where AccountName=bob" "order by id" "limit 10""#,
    ] {
        ready(query);
    }
    for (query, spelling, replacement) in [
        (
            "selfJoinFilter(field=AccountName, where=[{#kind=first WhErE AccountName=bob}, {#kind=second}])",
            "WhErE AccountName=bob",
            "AccountName=bob",
        ),
        (
            "case { #kind=synthetic WhErE AccountName=bob; * }",
            "WhErE AccountName=bob",
            "AccountName=bob",
        ),
        (
            "join({#kind=synthetic order by @timestamp desc}, field=AccountName)",
            "order by @timestamp desc",
            "| sort(@timestamp, order=desc, limit=max)",
        ),
        (
            "#kind=synthetic (region=west WhErE AccountName=bob)",
            "WhErE AccountName=bob",
            "AccountName=bob",
        ),
        (
            "#kind=synthetic /* explanation */ OrDeR BY @timestamp DESC",
            "OrDeR BY @timestamp DESC",
            "| sort(@timestamp, order=desc, limit=max)",
        ),
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == COMMAND
                    && d.message.contains(replacement.trim_start_matches("| "))),
            "{query}: {:?}",
            result.diagnostics
        );
        ready(&query.replace(spelling, replacement));
    }
    let result = check("case { #kind=synthetic LIMIT 10; * }");
    assert!(
        result.diagnostics.iter().any(|d| d.code == COMMAND
            && d.message.contains("after the conditional")
            && !d.message.contains("Write | head(10)")),
        "{:?}",
        result.diagnostics
    );
    ready("case { #kind=synthetic; * } | head(10)");
    for (tail, form) in [
        (
            "ORDER BY _count DESC",
            "sort(_count, order=desc, limit=max)",
        ),
        ("limit 10", "head(10)"),
    ] {
        let prefix = "#kind=synthetic | groupBy(AccountName, limit=max) | _count>5";
        let result = check(&format!("{prefix} {tail}"));
        assert_eq!(
            result.validation.status,
            Acceptance::Rejected,
            "{:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error && d.message.contains(form)),
            "{:?}",
            result.diagnostics
        );
        ready(&format!("{prefix} | {form}"));
    }
}

#[test]
fn borrowed_equality_words_accept_bare_values() {
    for (bad, good) in [
        ("name eq bob", "name=bob"),
        ("name NeQ bob", "name!=bob"),
        ("source.ip EQ 192.0.2.5", "source.ip=192.0.2.5"),
        ("AccountName ne bob", "AccountName!=bob"),
    ] {
        warns(&format!("#kind=synthetic {bad}"), OPERATOR, good, bad);
        ready(&format!("#kind=synthetic {good}"));
    }
    for text in ["hello ne world", "session has expired", "test failed"] {
        ready(text);
    }
}

#[test]
fn known_calls_as_comparison_values_show_the_intended_filter() {
    for (bad, good, replacement) in [
        (
            r#"RemoteIP = cidr("192.0.2.0/24")"#,
            r#"cidr(RemoteIP, subnet="192.0.2.0/24")"#,
            r#"| cidr(RemoteIP, subnet="192.0.2.0/24")"#,
        ),
        (
            r#"RemoteIP != cidr(["192.0.2.0/24", "::1/128"])"#,
            r#"!cidr(RemoteIP, subnet=["192.0.2.0/24", "::1/128"])"#,
            r#"| !cidr(RemoteIP, subnet=["192.0.2.0/24", "::1/128"])"#,
        ),
        (
            r#"RemoteIP = cidr(subnet="192.0.2.0/24")"#,
            r#"cidr(RemoteIP, subnet="192.0.2.0/24")"#,
            r#"| cidr(RemoteIP, subnet="192.0.2.0/24")"#,
        ),
        (
            r#"Message = regex("run.*")"#,
            "Message=/run.*/",
            "Message=/run.*/",
        ),
        (
            r#"Message = regex("run.*", flags="i")"#,
            "Message=/run.*/i",
            "Message=/run.*/i",
        ),
        (
            r#"Message != regex("run.*")"#,
            "Message!=/run.*/",
            "Message!=/run.*/",
        ),
        (
            r#"AccountName = wildcard("*adm*")"#,
            r#"AccountName="*adm*""#,
            r#"AccountName="*adm*""#,
        ),
        (
            r#"AccountName = wildcard("*adm*", ignoreCase=true)"#,
            r#"wildcard(field=AccountName, pattern="*adm*", ignoreCase=true)"#,
            r#"| wildcard(field=AccountName, pattern="*adm*", ignoreCase=true)"#,
        ),
        (
            r#"AccountName = lower("BOB")"#,
            r#"test(AccountName == lower("BOB"))"#,
            r#"| test(AccountName == lower("BOB"))"#,
        ),
        (
            "n = length(x)",
            "test(n == length(x))",
            "| test(n == length(x))",
        ),
    ] {
        let result = check(&format!("#kind=synthetic {bad}"));
        assert_ne!(
            result.outcome,
            Outcome::Ready,
            "{bad}: {:?}",
            result.diagnostics
        );
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains(good)),
            "{bad}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_FILTER_PAREN_SPLIT"),
            "{bad}: {:?}",
            result.diagnostics
        );
        ready(&format!("#kind=synthetic {replacement}"));
    }
    for bad in ["@timestamp > ago(1h)", r#"@timestamp >= now("-1h")"#] {
        let result = check(&format!("#kind=synthetic {bad}"));
        assert_eq!(
            result.validation.status,
            Acceptance::Rejected,
            "{:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_FILTER_PAREN_SPLIT"),
            "{:?}",
            result.diagnostics
        );
    }
    let unknown = check("#kind=synthetic a=foo(b=1)");
    assert!(
        unknown
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_FILTER_PAREN_SPLIT"),
        "{:?}",
        unknown.diagnostics
    );
    let stage_only = check("#kind=synthetic n=splitString(x)");
    assert!(
        stage_only
            .diagnostics
            .iter()
            .any(|d| (d.code == GLUED || d.code == "CQL_SYNTAX")
                && d.message.contains("A filter compares with a fixed value.")
                && d.message.contains("calculate it in a step before")
                && !d.message.contains("test(")),
        "{:?}",
        stage_only.diagnostics
    );
}

#[test]
fn grouped_and_negated_command_conditions_keep_their_filter() {
    for (written, form) in [
        (
            "where (AccountName=bob or AccountName=eve)",
            "(AccountName=bob or AccountName=eve)",
        ),
        ("HaViNg (_count>2 or _count=0)", "(_count>2 or _count=0)"),
        ("where not AccountName=bob", "not AccountName=bob"),
        ("where !(AccountName=bob)", "!(AccountName=bob)"),
        (
            r#"where (cidr(RemoteIP, subnet="192.0.2.0/24"))"#,
            r#"| cidr(RemoteIP, subnet="192.0.2.0/24")"#,
        ),
        (
            r#"having !(cidr(RemoteIP, subnet="192.0.2.0/24"))"#,
            r#"| !cidr(RemoteIP, subnet="192.0.2.0/24")"#,
        ),
    ] {
        let result = check(&format!("#kind=synthetic {written}"));
        assert_ne!(
            result.outcome,
            Outcome::Ready,
            "{written}: {:?}",
            result.diagnostics
        );
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains(form)),
            "{written}: {:?}",
            result.diagnostics
        );
        ready(&format!("#kind=synthetic {form}"));
    }
    ready("status=500 where (the disk)");
    ready("status=500 where not (the disk)");
}

#[test]
fn comma_separated_sort_keys_keep_field_names_and_directions() {
    for (written, form) in [
        (
            "ORDER BY @timestamp DESC, AccountName ASC",
            "sort([@timestamp, AccountName], order=[desc, asc], limit=max)",
        ),
        ("sort by a, b", "sort([a, b], order=desc, limit=max)"),
        (
            "order by a, b desc limit 8",
            "sort([a, b], order=[asc, desc], limit=8)",
        ),
    ] {
        let result = check(&format!("#kind=synthetic {written}"));
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains(form)),
            "{written}: {:?}",
            result.diagnostics
        );
        ready(&format!("#kind=synthetic | {form}"));
    }
}

#[test]
fn stage_repairs_take_precedence_over_comparison_value_advice() {
    for (written, form) in [
        (
            "stats total=count() by owner",
            "groupBy([owner], function=count(as=total), limit=max)",
        ),
        (
            "summarize total=count() by owner",
            "groupBy([owner], function=count(as=total), limit=max)",
        ),
        ("n=count()", "count(as=n)"),
        (
            r#"eval body=coalesce(detail, "")"#,
            r#"body := coalesce([detail, ""])"#,
        ),
        (
            "eval a=if(EventCode=3, 1, 0), b=if(EventCode=4, 1, 0)",
            "case { test(EventCode == 3) | a := 1; * | a := 0 } | case { test(EventCode == 4) | b := 1; * | b := 0 }",
        ),
        ("extend a=length(b)", "a := length(b)"),
        ("eval a=length(b)", "a := length(b)"),
        ("set a=lower(b)", "Use an assignment"),
    ] {
        let query = format!("#type=synthetic | {written}");
        let result = check(&query);
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains(form)),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            !result.diagnostics.iter().any(|d| d
                .message
                .starts_with("A filter compares with a fixed value.")),
            "{query}: {:?}",
            result.diagnostics
        );
        if written.starts_with("set") {
            ready("#type=synthetic | a := lower(b)");
        } else {
            ready(&format!("#type=synthetic | {form}"));
        }
    }
}

#[test]
fn borrowed_clauses_keep_their_full_condition_and_order() {
    for (written, expected) in [
        ("#kind=web WHERE status=403 OR test(bytes>1000)", "case {"),
        (
            "#kind=web WHERE status=403 OR (status=401 user=bob)",
            "OR (status=401 user=bob)",
        ),
        (
            "#kind=web WHERE user=alice\nAND status=403",
            "Leave out WHERE",
        ),
        (
            "#kind=web GROUP BY host ORDER BY _count DESC LIMIT 10",
            "groupBy([host], limit=max) | sort(_count, order=desc, limit=10)",
        ),
        (
            "#kind=web GROUP BY host LIMIT 10",
            "groupBy([host], limit=max) | head(10)",
        ),
        (
            "#kind=web GROUP BY host HAVING count(*)>1",
            "groupBy([host], limit=max) | _count>1",
        ),
        (
            "#kind=web | GROUP BY host ORDER BY count(*) DESC",
            "groupBy([host], limit=max) | sort(_count, order=desc, limit=max)",
        ),
        (
            "#kind=web ORDER BY user, bytes DESC LIMIT 8",
            "sort([user, bytes], order=[asc, desc], limit=8)",
        ),
        (
            r#"#kind=web ORDER BY "User Name" DESC LIMIT 5"#,
            r#"sort("User Name", order=desc, limit=5)"#,
        ),
        ("#kind=web WHERE status NE failed", "status!=failed"),
        ("#kind=web WHERE status NOT NULL", "status=*"),
        ("#kind=web user.name eq null", "user.name!=*"),
        ("#kind=web user.name neq null", "user.name=*"),
        (r#"#kind=web user LIKE "%admin%""#, r#"user like "admin""#),
        ("#kind=web | where user=bob", "user=bob"),
        ("#kind=web | where status=403", "status=403"),
        (
            "#kind=web | order by user, _count desc",
            "sort([user, _count], order=desc, limit=max)",
        ),
    ] {
        let result = check(written);
        assert_ne!(result.outcome, Outcome::Ready, "{written}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(expected)),
            "{written}: {:?}",
            result.diagnostics
        );
    }
    ready("level=error ORDER BY clause is invalid | count()");
    ready(r#"level=error order by "timestamp""#);
    for query in [
        "case { kind=error limit 5; * }",
        "selfJoinFilter(field=user, where=[{kind=login limit 10}, {kind=logout}])",
        "sort(bytes, order=desc, limit=max) | status=200 limit 10",
    ] {
        let result = check(query);
        assert_ne!(result.outcome, Outcome::Ready, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("Write | head(10)")
                    && !d.message.contains("Write | head(5)")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn borrowed_predicates_keep_pattern_field_and_scope() {
    for (written, expected) in [
        ("msg=regex(err)", "msg=/err/"),
        ("msg=regex(/err/i)", "msg=/err/i"),
        (r#"msg=regex(flags="i", regex="x")"#, "msg=/x/i"),
        (r#"msg=regex("^failed$")"#, "msg=/^failed$/m"),
        (r#"msg=wildcard(adm*)"#, r#"msg="adm*""#),
        (
            r#"ip = cidr ("192.0.2.0/24")"#,
            r#"cidr(ip, subnet="192.0.2.0/24")"#,
        ),
        (r#"NOT msg=regex("failed")"#, "msg!=/failed/"),
    ] {
        let query = format!("#kind=synthetic {written} | count()");
        let result = check(&query);
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.message.contains(expected))
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics));
        let span = warning.span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], written);
        let replacement = if expected.starts_with("cidr(") {
            format!("| {expected}")
        } else {
            expected.into()
        };
        let mut repaired = query;
        repaired.replace_range(span.start..span.end, &replacement);
        ready(&repaired);
    }
    for query in [
        r#"#kind=synthetic | where msg=regex("x")"#,
        r#"#kind=synthetic (msg=regex("failed") or user=alice)"#,
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("msg=/")),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains("test(msg == regex")
                    && !d.message.contains("user=\"failed\"")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn borrowed_clause_layouts_preserve_verdicts_and_checked_edits() {
    use std::collections::BTreeSet;

    let findings = |result: &Analysis| {
        result
            .diagnostics
            .iter()
            .filter(|d| d.severity != Severity::Info)
            .map(|d| d.code.clone())
            .collect::<BTreeSet<_>>()
    };
    for tail in [
        "WHERE status=403 OR user=alice",
        "HAVING severity=high AND status=403",
        "ORDER BY bytes",
        "ORDER BY bytes DESC LIMIT 8",
        "GROUP BY host ORDER BY _count DESC LIMIT 5",
        "LIMIT 10",
    ] {
        for shape in [
            "kind=web {}",
            "kind=web or (region=west {})",
            "kind=web not (region=west {})",
            "(kind=web {})",
            "case { kind=web {}; * }",
            "join({kind=web {}}, field=user)",
            "selfJoinFilter(field=user, where=[{kind=web {}}, {kind=other}])",
            "sort(bytes,order=desc,limit=max) | kind=web {}",
            "groupBy(kind,limit=max) | _count>1 {}",
        ] {
            for suffix in ["", " | count()"] {
                let plain = format!("{}{suffix}", shape.replace("{}", tail));
                let reference = check(&plain);
                assert_ne!(reference.outcome, Outcome::Ready, "{plain}");
                for gap in ["\t", "\n", " /* explanation */ ", " // explanation\n"] {
                    let layout = tail.split_whitespace().collect::<Vec<_>>().join(gap);
                    let query = format!("{}{suffix}", shape.replace("{}", &layout));
                    let result = check(&query);
                    assert_eq!(
                        (result.outcome.clone(), findings(&result)),
                        (reference.outcome.clone(), findings(&reference)),
                        "{query}"
                    );
                }
                for diagnostic in &reference.diagnostics {
                    if !matches!(
                        diagnostic.code.as_str(),
                        COMMAND | "CQL_FREE_TEXT_AFTER_AGGREGATE" | "CQL_SYNTAX"
                    ) {
                        continue;
                    }
                    let Some((_, text)) = diagnostic.message.split_once(" Write ") else {
                        continue;
                    };
                    let Some(span) = &diagnostic.span else {
                        continue;
                    };
                    let Some(form) = text.strip_suffix('.') else {
                        continue;
                    };
                    let mut repaired = plain.clone();
                    repaired.replace_range(span.start..span.end, form);
                    ready(&repaired);
                    if tail.starts_with("WHERE") {
                        assert!(
                            repaired.contains("status=403") && repaired.contains("OR user=alice"),
                            "{repaired}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn predicate_alternatives_and_comment_trivia_are_preserved() {
    let query = "#kind=web WHERE status=403 OR test(bytes>1000) | count()";
    let result = check(query);
    let repair = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_FUNCTION_FILTER_COMPOSITION")
        .unwrap();
    let span = repair.span.as_ref().unwrap();
    let form = repair
        .message
        .split_once(" Write ")
        .unwrap()
        .1
        .trim_end_matches('.');
    let mut repaired = query.to_owned();
    repaired.replace_range(span.start..span.end, form);
    assert!(
        repaired.contains("status")
            && repaired.contains("test(")
            && repaired.ends_with("| count()")
    );
    ready(&repaired);
    for (plain, with_comment, code) in [
        (
            r#"user not contains "admin""#,
            "user // note\n not contains \"admin\"",
            OPERATOR,
        ),
        (
            r#"process.name:("shell" or "runner")"#,
            "process.name:(\"shell\" // note\n or \"runner\")",
            OPERATOR,
        ),
        (
            "#group by host",
            "#group // layout\n by host",
            "CQL_COMMENT_TEXT",
        ),
        (
            "--Find failed logins",
            "--Find /* layout */ failed /* layout */ logins",
            "CQL_COMMENT_TEXT",
        ),
        (
            "#group by host",
            "#group by host // note",
            "CQL_COMMENT_TEXT",
        ),
    ] {
        for query in [plain, with_comment] {
            let result = check(query);
            assert!(
                result.diagnostics.iter().any(|d| d.code == code),
                "{query}: {:?}",
                result.diagnostics
            );
        }
        assert_eq!(
            check(plain).outcome,
            check(with_comment).outcome,
            "{with_comment}"
        );
    }
}

/// The query after its first suggested filter replaces the text at the range of its finding.
fn repaired(query: &str) -> Option<String> {
    let result = check(query);
    result.diagnostics.iter().find_map(|d| {
        let span = d.span.as_ref()?;
        let (_, form) = d
            .message
            .split_once(" Write ")
            .or_else(|| d.message.split_once(" write "))?;
        let form = form.split(". ").next()?.trim_end_matches('.');
        let (before, after) = (&query[..span.start], &query[span.end..]);
        Some(
            match form.strip_suffix(" as a step of its own, between pipes") {
                Some(step) => format!("{} | {step}", format!("{before}{after}").trim_end()),
                None => format!("{before}{form}{after}"),
            },
        )
    })
}

#[test]
fn a_suggested_filter_replaces_exactly_the_text_at_its_range() {
    for (written, meant) in [
        ("NOT user == null", "user=*"),
        ("NOT (user == null)", "user=*"),
        ("NOT (user == null or a=1)", "NOT (user!=* or a=1)"),
        ("NOT user = null", "NOT user!=*"),
        ("user = null host=web1", "user!=* host=web1"),
        ("NOT user is null", "user=*"),
        ("NOT user.name is not null", "user.name!=*"),
        ("NOT isnull(user)", "user=*"),
        ("host=web1 NOT isnull(user)", "host=web1 user=*"),
        ("NOT isnotnull(user)", "user!=*"),
        ("| !isnull(user)", "| user=*"),
        ("| NOT isempty(user)", r#"| (user=* user!="")"#),
        (r#"| NOT startswith(user, "bo")"#, r#"| user!="bo*""#),
        (
            r#"| NOT rlike(user, "bo.*")"#,
            r#"| NOT regex("bo.*", field=user)"#,
        ),
        (
            r#"NOT rlike(user, "bo.*")"#,
            r#"| !regex("bo.*", field=user)"#,
        ),
        (
            r#"user.name equals "bob" host=web1"#,
            r#"user.name="bob" host=web1"#,
        ),
        (r#"NOT user.name equals "bob""#, r#"not user.name="bob""#),
        (
            r#"user.name !~ "bo" and host=web1"#,
            r"user.name!=/\Abo\z/i and host=web1",
        ),
        (
            "user.name not exists and host=web1",
            "not user.name=* and host=web1",
        ),
        (
            "USER.NAME IS NOT EMPTY AND host=web1",
            r#"(USER.NAME=* USER.NAME!="") AND host=web1"#,
        ),
        ("NOT user = lower(other)", "| !test(user == lower(other))"),
        (
            r#"NOT ip = cidr("10.0.0.0/8") host=web1"#,
            r#" host=web1 | !cidr(ip, subnet="10.0.0.0/8")"#,
        ),
        (
            r#""User Name" = lower(other)"#,
            r#"| test(getField("User Name") == lower(other))"#,
        ),
        (
            r#"| where "User Name" > lower(other)"#,
            r#"| test(getField("User Name") > lower(other))"#,
        ),
    ] {
        let query = format!("#kind=synthetic {written}");
        let meant = format!("#kind=synthetic {meant}");
        assert_eq!(
            repaired(&query).as_deref(),
            Some(meant.as_str()),
            "{written}"
        );
        ready(&meant);
    }
}

#[test]
fn a_text_in_a_case_function_is_told_from_a_field() {
    for (written, value) in [
        (r#"user = lower("BOB")"#, Some("bob")),
        (r#"| user == upper("bob")"#, Some("BOB")),
        (r#"| lower(user) == lower("BOB")"#, Some("bob")),
        (r#"| where user == lower("BOB")"#, Some("bob")),
        (
            r#"| where user = lower("BOB") and host = "web1""#,
            Some("bob"),
        ),
        (r#"user = lower("UserName")"#, None),
        (r#"user = lower("other")"#, None),
        ("user = lower(BOB)", None),
    ] {
        let result = check(&format!("#kind=synthetic {written}"));
        let note = " reads a field of that name. For the text, write ";
        let shown = result
            .diagnostics
            .iter()
            .find(|d| d.message.contains("test("));
        let shown = &shown.unwrap_or_else(|| panic!("{written}")).message;
        assert_eq!(shown.contains(note), value.is_some(), "{shown}");
        if let Some(value) = value {
            assert!(shown.contains(&format!("{note}\"{value}\".")), "{shown}");
        }
    }
}
