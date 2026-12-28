use cqlmatic::{app, contracts::*};

fn check(query: &str) -> Analysis {
    app::check(
        CheckRequest {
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
fn bound_regex_spelling_inside_a_filter() {
    for query in [
        "a=1 CommandLine =~ /x/i",
        "a=1 and CommandLine =~ /x/i",
        "not CommandLine =~ /x/i",
        "(CommandLine =~ /x/i)",
        "a=1 CommandLine =~ /x/i or b=2",
        "case { a=1 CommandLine =~ /x/i; * }",
        "join(query={ a=1 CommandLine =~ /x/i }, field=id)",
    ] {
        warns(query, OPERATOR, "CommandLine=/x/i", "CommandLine =~ /x/i");
    }
    warns(
        "a=1 CommandLine=~/x/i",
        OPERATOR,
        "CommandLine=/x/i",
        "CommandLine=~/x/i",
    );
    let query = r#"b =~ "x""#;
    warns(&format!("a=1 {query}"), OPERATOR, r#"b="x""#, query);
    warns(&format!("a=1 {query}"), OPERATOR, "b=/x/", query);
    for query in [
        "CommandLine =~ /x/i",
        "case { CommandLine =~ /x/i; * }",
        "a=1 path=~/bin/x",
        r#"a="~" /x/"#,
        "a=1 b=~blog /x/",
    ] {
        ready(query);
    }
}

#[test]
fn refused_bindings_get_actionable_errors() {
    for (query, hint) in [
        (r#"CommandLine =~ "x""#, "CommandLine=/x/"),
        ("X =~ /x/i and a=1", "X=/x/i"),
        (r#"a=1 ip =~ cidr(subnet="192.0.2.0/24")"#, "pipe"),
    ] {
        let result = check(query);
        assert_ne!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result.diagnostics.iter().any(|d| d.message.contains(hint)),
            "{query}: {:?}",
            result.diagnostics
        );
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
    ] {
        warns(query, NULL, hint, query);
        warns(&format!("not ({query})"), NULL, hint, query);
    }
    warns("bytes IS NOT NULL", NULL, "Write bytes=*.", "bytes IS");
    warns("bytes IS NULL", NULL, "Write not bytes=*.", "bytes IS");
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
        ("source.port:443", r#"source.port="443""#),
        ("EventID:4688", r#"EventID="4688""#),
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
        ("eventstats count by user", "groupBy"),
        ("streamstats count", "accumulate"),
        ("mvexpand files", "split"),
        ("mv-expand files", "split"),
        ("makeresults", "createEvents"),
        ("inputlookup example.csv", "readFile"),
        ("appendcols", "join"),
        ("group_by host", "groupBy"),
        ("group by X", "groupBy"),
        ("having X > 5", "X>5"),
        ("having count > 5", "_count>5"),
        ("filter X > 5", "X>5"),
        ("let X = 5", "X := 5"),
        ("set X = 5", "X := 5"),
        ("bin X span=1h", "bucket"),
        ("transaction X maxspan=5m", "correlate"),
        ("chart count by X", "groupBy(X)"),
        ("render timechart", "timeChart()"),
        ("render piechart", "Leave this step out"),
        ("render table", "Leave this step out"),
    ] {
        warns(&format!("a=1 | {query}"), COMMAND, hint, query);
    }
    for query in [
        "group by X",
        "having X > 5",
        "filter X > 5",
        "let X = 5",
        "set X = 5",
        "bin X span=1h",
        "transaction X maxspan=5m",
        "a=1 | group health",
        "a=1 | chart ready",
        "a=1 | chart of all hosts",
        "a=1 | render failed",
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
