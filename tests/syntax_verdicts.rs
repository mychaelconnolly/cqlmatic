#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{app, contracts::*};

fn assert_check_warnings(test: &str, cases: &[(&str, &[&str])]) {
    let data = std::env::temp_dir().join(format!("cqlmatic-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&data).unwrap();
    let mut failures = Vec::new();
    for (query, expected) in cases {
        let output = cli_support::command_in(&data)
            .args(["check", query, "--json", "--fail-on-warning"])
            .output()
            .unwrap();
        let result: Analysis = serde_json::from_slice(&output.stdout).unwrap();
        let warnings: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .map(|d| d.code.as_str())
            .collect();
        let exit = i32::from(!expected.is_empty());
        let outcome = if expected
            .iter()
            .any(|code| app::BLOCKING_DEFECT_CODES.contains(code))
        {
            Outcome::NeedsFix
        } else {
            Outcome::Ready
        };
        if result.outcome != outcome || warnings != *expected || output.status.code() != Some(exit)
        {
            failures.push(format!(
                "{query:?} expected {outcome:?} / {expected:?} / exit {exit}, got {:?} / {warnings:?} / exit {:?}",
                result.outcome,
                output.status.code(),
            ));
        }
    }
    std::fs::remove_dir_all(&data).unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn sql_statement_warning() {
    let sql = &["CQL_SQL_STATEMENT"];
    let bare = &["CQL_BARE_FUNCTION_NAME"];
    assert_check_warnings(
        "sql-statement",
        &[
            (
                r#"SELECT * FROM idp_auth WHERE source.ip = "203.0.113.7""#,
                sql,
            ),
            ("select * from demo", sql),
            ("SELECT user FROM demo", sql),
            ("select user from demo where status=200", sql),
            (
                "SeLeCt _user.name FrOm app.events /* comment */ | count()",
                bare,
            ),
            (
                "SELECT _user.name FROM app.events /* comment */ | count()",
                sql,
            ),
            ("select([source.ip])", &[]),
            (r#""SELECT" * FROM demo"#, &[]),
            (r#""SELECT * FROM demo""#, &[]),
            ("select=demo", &[]),
            (r#""message contains SELECT" FROM demo"#, &[]),
            ("foo=select", &[]),
            ("select one from several", bare),
            ("SELECT * AND FROM demo", bare),
            ("SELECT * FROM demo AND where x=1", bare),
            ("SELECT * FROM demo WHERE AND x=1", bare),
            ("SELECT * FROM demo \"where\" x=1", bare),
            ("SELECT * FROM demo WHERE other", bare),
            ("SELECT /* comment */ * FROM demo", bare),
        ],
    );
}

#[test]
fn attached_filter_text_warnings() {
    let glued = &["CQL_FILTER_GLUED_TEXT"];
    assert_check_warnings(
        "attached-filter-text",
        &[
            (r#"UserName="admin"i"#, glued),
            ("file=/alpha/i9", glued),
            (r#"UserName="admin" i"#, &[]),
            (r#"x="a"AND id=*"#, &[]),
            (r#"x="a"AND-ready"#, &[]),
            (r#"x="a"id = "b""#, &[]),
            (r#"x="a"id /* comment */ like "b""#, &[]),
            ("x=/a/i id=*", &[]),
            (r#"x=/a\/b/gmidF"#, &[]),
            ("x=/a/mii", &[]),
            ("(x=/a/i)", &[]),
            ("x=/a/i/* comment */ AND id=*", &[]),
            (
                r#"#repo="edr" | ImageFileName=/powershell\.exe/i extra"#,
                &[],
            ),
        ],
    );
    for query in ["x=/a/z", "x=/a/z9"] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_REGEX_FLAGS"),
            "{query}: {result:?}"
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FILTER_GLUED_TEXT"),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn field_exists_text_warning_requires_two_adjacent_bare_terms() {
    let query = "#repo=alpha_repo #event_simpleName=Logon\n  user.name ExIsTs | count()";
    let exists = &["CQL_FIELD_EXISTS_TEXT"];
    assert_check_warnings(
        "field-exists-text",
        &[
            (query, exists),
            (
                "#repo=alpha_repo #event_simpleName=Logon UserName exists",
                exists,
            ),
            (
                "#repo=alpha_repo /* scope */ userId exists kind=logon",
                exists,
            ),
            ("true not quiet FileName exists", exists),
            ("(one OR two) UserName exists", exists),
            ("UserName exists", exists),
            ("#tag exists", exists),
            ("user_name exists", exists),
            ("| user.name exists", exists),
            (
                "source=demo | _user.account.name ExIsTs /* comment */",
                exists,
            ),
            ("source=demo | user.name=*", &[]),
            ("file exists", &[]),
            ("Error exists", &[]),
            ("ERROR exists", &[]),
            (r#""user.name" exists"#, &[]),
            (r#"user.name "exists""#, &[]),
            ("user.name AND exists", &[]),
            ("user.name exists ok", &[]),
            ("user.name=exists", &[]),
            ("exists", &[]),
            ("(user.name) exists", &[]),
            ("(user.name exists)", &[]),
            ("UserName exists OR x", &[]),
            ("UserName OR x exists", &[]),
            ("not UserName exists", &[]),
            ("user.name kind=logon exists", &[]),
            ("user.name /* separator */ exists", &[]),
            ("user.name // separator\nexists", &[]),
            (r#"user.name exists "extra""#, &[]),
            ("user.name | exists", &[]),
            ("?{field=user.name} exists", &[]),
            ("user..name exists", &[]),
        ],
    );
    let result = check(query);
    let diagnostic = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_FIELD_EXISTS_TEXT")
        .unwrap();
    assert!(diagnostic.message.contains("user.name=*"));
    let span = diagnostic.span.as_ref().unwrap();
    assert_eq!(&query[span.start..span.end], "user.name ExIsTs");
    assert_eq!((span.line, span.column), (2, 3));

    let result = check(r#"in(kind, values=["logon"]) AND UserName exists"#);
    for code in ["CQL_FUNCTION_FILTER_COMPOSITION", "CQL_FIELD_EXISTS_TEXT"] {
        assert!(
            result.diagnostics.iter().any(|d| d.code == code),
            "{result:?}"
        );
    }
}

#[test]
fn a_built_in_field_on_its_own_is_a_text_search() {
    let exists = &["CQL_FIELD_EXISTS_TEXT"];
    assert_check_warnings(
        "built-in-field-text",
        &[
            ("a=1 | @timestamp | count()", exists),
            ("#type a=1", exists),
            ("a=1 @id", exists),
            ("case { @rawstring | b := 1; * }", exists),
            ("join({ a=1 | @timestamp }, field=b)", exists),
            ("@timestamp=*", &[]),
            (r#""@timestamp""#, &[]),
            ("not @timestamp", &[]),
            ("@example.com", &[]),
            ("#general", &[]),
        ],
    );
    let result = check("a=1 | @timestamp | count()");
    let found = |d: &&Diagnostic| d.code == "CQL_FIELD_EXISTS_TEXT";
    let diagnostic = result.diagnostics.iter().find(found).unwrap();
    assert!(diagnostic.message.contains("write @timestamp=*."));
    let span = diagnostic.span.as_ref().unwrap();
    assert_eq!((span.start, span.end), (6, 16));
}

#[test]
fn a_phrase_with_a_built_in_field_gets_one_finding() {
    for (query, code, form) in [
        ("@timestamp gt 0", "CQL_OPERATOR_TEXT", "@timestamp>0."),
        (
            "@rawstring contains error",
            "CQL_OPERATOR_TEXT",
            "@rawstring=/error/i.",
        ),
        ("@rawstring is empty", "CQL_NULL_TEXT", "@rawstring=\"\"."),
        (
            "@timestamp exists",
            "CQL_FIELD_EXISTS_TEXT",
            "@timestamp=*.",
        ),
        (
            "select @timestamp user",
            "CQL_BARE_FUNCTION_NAME",
            "write select()",
        ),
        (
            "sort @timestamp desc",
            "CQL_BARE_FUNCTION_NAME",
            "sort(@timestamp, order=desc",
        ),
        ("#repo web_logs", "CQL_COMMENT_TEXT", "#repo=web_logs."),
        (
            "#repo web_logs | count()",
            "CQL_FIELD_EXISTS_TEXT",
            "#repo=VALUE",
        ),
        // `@rawstring=VALUE` would compare the whole event.
        (
            "@rawstring error | count()",
            "CQL_FIELD_EXISTS_TEXT",
            "such as @rawstring=/REGEX/.",
        ),
    ] {
        let mut found = check(query).diagnostics;
        found.retain(|d| d.severity == Severity::Warning);
        assert_eq!(found.len(), 1, "{query} {found:?}");
        assert_eq!(found[0].code, code, "{query}");
        assert!(found[0].message.contains(form), "{query} {found:?}");
    }
}

#[test]
fn bare_field_name_comparison_warning() {
    let literal = &["CQL_FIELD_COMPARE_LITERAL"];
    assert_check_warnings(
        "field-compare-literal",
        &[
            (
                r#"createEvents(["a=1 b=1","a=1 b=2","c=3"]) | kvParse() | a = b"#,
                literal,
            ),
            ("b := 1 | a = b", literal),
            ("b := 1 | a != b", literal),
            (
                r#"#repo=x | regex("(?<b>x)") | a = b"#,
                &["CQL_REGEX_STRICT_DEFAULT", "CQL_FIELD_COMPARE_LITERAL"],
            ),
            (
                "#repo=x | groupBy(a, function=count(as=n)) | a = n",
                literal,
            ),
            ("#repo=x | rename(field=y, as=b) | a = b", literal),
            ("#repo=x | case { k=x | b := 1; b := 2 } | a = b", literal),
            (
                "UserName = TargetUserName | groupBy([TargetUserName], limit=max)",
                literal,
            ),
            ("a=b | b:=2 | a=b", literal),
            ("join({a=dest.ip | dest.ip=*}, field=k, max=10)", literal),
            ("case { user = /(?<b>x)/ | a=b; * }", literal),
            ("user match { x => b := 1 | a=b; * => * }", literal),
            (
                r#"createEvents(["msg='saw' error=1 status=x"]) | kvParse() | status=error"#,
                literal,
            ),
            (r#"a=dest.ip | getField("dest.ip")"#, literal),
            (
                r#"createEvents(["a=1 b=1","a=1 b=2","c=3"]) | kvParse() | test(a == b)"#,
                &[],
            ),
            (
                r#"createEvents(["a=1 b=1","a=1 b=2","c=3"]) | kvParse() | a = "b""#,
                &[],
            ),
            (
                r#"createEvents(["a=1 b=1"]) | kvParse(as=p) | a = b"#,
                &["CQL_SYNTHETIC_FIELD_BEFORE_PARSE"],
            ),
            (r#"b := 1 | a = "b""#, &[]),
            ("a = b | b := 2", &[]),
            (r#"a=b | b:=2 | a="b""#, &[]),
            ("a=targetField | targetField:=2", &[]),
            ("b:=1 | join({a=b}, field=k, max=10)", &[]),
            ("v:=lower(y) | status=_lower", &[]),
            (
                r#"createEvents(["msg=\"saw \\\\\" error=1 status=error"]) | kvParse() | status=error"#,
                literal,
            ),
            (
                r#"createEvents(["msg='saw error=1' status=error"]) | kvParse() | status=error"#,
                &[],
            ),
            (
                r#"createEvents(["msg=\"saw \\\" error=1\" status=error"]) | kvParse() | status=error"#,
                &[],
            ),
            (
                r#"createEvents(["msg='saw \\' error=1' status=error"]) | kvParse() | status=error"#,
                &[],
            ),
            ("error := 1 | rename(error, as=old) | status=error", &[]),
            ("error := 1 | rename(error, as=old) | status=old", literal),
            ("error := 1 | drop([error]) | status=error", &[]),
            (
                "error := 1 | drop([error]) | error := 2 | status=error",
                literal,
            ),
            ("error := 1 | select([status]) | status=error", &[]),
            ("error := 1 | table([status], limit=10) | status=error", &[]),
            (
                "error := 1 | select([status, error]) | status=error",
                literal,
            ),
            (
                "error := 1 | groupBy(status, function=count()) | status=error",
                &[],
            ),
            ("error := 1 | total := count() | total=error", &[]),
            (
                "error := 1 | case { a=1 | drop([error]); * | drop([error]) } | status=error",
                &[],
            ),
            (
                "error := 1 | case { a=1 | drop([error]); * } | status=error",
                literal,
            ),
            ("rename(dest.ip, as=old.ip) | src.ip = dest.ip", &[]),
            (
                r#"createEvents(["status=error error=''"]) | kvParse(excludeEmpty=true) | status=error"#,
                &[],
            ),
            (
                r#"createEvents(["error=1 status=error"]) | @rawstring := "status=error" | kvParse() | status=error"#,
                &[],
            ),
            (
                r#"createEvents(["error=1 status=error"]) | replace("error=1", with="", field=@rawstring) | kvParse() | status=error"#,
                &[],
            ),
            (
                r#"!regex("(?<error>x)", field=message) | status=error"#,
                &[],
            ),
            ("#repo=x | objectClass=user | user=*", &[]),
            ("#repo=x | level=error | table([level, error])", &[]),
            ("#repo=x | event.action=allow", &[]),
            ("#repo=x | FileName=cmd.exe", &[]),
            ("#repo=x | domain=example.com", &[]),
            (r#"a = "b""#, &[]),
            ("#repo=alpha_repo", &[]),
            ("a = 1", &[]),
            ("a = true", &[]),
            ("a = b*", &[]),
            ("user=user", &[]),
        ],
    );
    for (query, fix) in [
        (
            "b := 1 | a = b",
            r#"use `test(a == b)`; to match the literal text, quote it: `a = "b"`"#,
        ),
        (
            "b := 1 | a != b",
            r#"use `test(a != b)`; to match the literal text, quote it: `a != "b"`"#,
        ),
        (
            r#"b:=1 | "Event Name"=b"#,
            r#"use `test(getField("Event Name") == b)`; to match the literal text, quote it: `"Event Name" = "b"`"#,
        ),
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FIELD_COMPARE_LITERAL" && d.message.contains(fix)),
            "{query}: {result:?}"
        );
    }
    let result = check("a=b | b:=2 | a=b");
    let starts: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_FIELD_COMPARE_LITERAL")
        .map(|d| d.span.as_ref().map(|span| span.start))
        .collect();
    assert_eq!(starts, [Some(13)], "{result:?}");
}

#[test]
fn post_aggregate_text_keeps_the_free_text_error() {
    for query in [
        "count() | SELECT * FROM demo",
        "count() | user.name exists",
        "count() | UserName exists",
    ] {
        let result = check(query);
        assert!(result.diagnostics.iter().any(|d| d.code == "CQL_FREE_TEXT_AFTER_AGGREGATE" && d.severity == Severity::Error), "{query}: {result:?}");
        assert!(
            !result.diagnostics.iter().any(|d| matches!(
                d.code.as_str(),
                "CQL_BARE_FUNCTION_NAME" | "CQL_SQL_STATEMENT" | "CQL_FIELD_EXISTS_TEXT"
            )),
            "{query}: {result:?}"
        );
    }
}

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
fn rows(accepted: &[&str], rejected: &[&str]) {
    for q in accepted {
        let r = check(q);
        assert_eq!(r.validation.status, Acceptance::Accepted, "{q}: {r:?}");
    }
    for q in rejected {
        let r = check(q);
        assert_eq!(r.validation.status, Acceptance::Rejected, "{q}: {r:?}");
    }
}

#[test]
fn colon_field_names_require_double_quotes() {
    for (query, name) in [
        ("Vendor.request.aws:s3:arn=*", "Vendor.request.aws:s3:arn"),
        ("a:b != 1", "a:b"),
        ("a:b < 1", "a:b"),
        ("a:b <= 1", "a:b"),
        ("a:b > 1", "a:b"),
        ("a:b >= 1", "a:b"),
        (r#"a:b like "x*""#, "a:b"),
        (r#"x=1 | case { a:b like "x*" | y:=1; * }"#, "a:b"),
        ("#repo=alpha_repo a:b=*", "a:b"),
        (r#"in(kind, values=["logon"]) AND a:b=1"#, "a:b"),
        ("a:b := 1", "a:b"),
        (r#"a:b =~ regex("x")"#, "a:b"),
        ("correlate(q:{x=1}, r:{a:b <=> q.x})", "a:b"),
        ("a:b match { * => true }", "a:b"),
        ("groupBy(a:b)", "a:b"),
        ("select([a:b])", "a:b"),
        ("select(x, a:b)", "a:b"),
        ("count(field=a:b)", "a:b"),
        ("regex(error:timeout)", "error:timeout"),
        ("in(kind, values=[error:timeout])", "error:timeout"),
        ("[a:b := count()]", "a:b"),
        ("groupBy(x, function=[a:b := count()])", "a:b"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert_eq!(result.validation.status, Acceptance::Rejected, "{query}");
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_FIELD_NAME_COLON")
            .unwrap_or_else(|| panic!("{query}: {result:?}"));
        assert_eq!(diagnostic.severity, Severity::Error, "{query}");
        assert!(
            diagnostic.message.contains(&format!("\"{name}\"")),
            "{query}"
        );
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], name, "{query}");
    }
    rows(
        &[
            r#""Vendor.request.aws:s3:arn"=*"#,
            r#""a:b" like "x*""#,
            r#"x=1 | case { "a:b" like "x*" | y:=1; * }"#,
            r#""a:b" := 1"#,
            r#""a:b" =~ regex("x")"#,
            r#""a:b" match { * => true }"#,
            r#"groupBy("a:b")"#,
            r#"select(["a:b"])"#,
            r#"count(field="a:b")"#,
            "eval( /* target */ a:b=1)",
            r#"eval( /* target */ "a:b"=1)"#,
            r#"["a:b" := count()]"#,
            r#"text:contains(string=a, substring="b")"#,
            "x := math:mod(value, divisor=3)",
            "correlate(q:{x=1}, r:{x=2 | x <=> q.x}, within=5m)",
            "x := 1",
            "ip=fe80::1",
            "time=10:00",
            "error:timeout",
            "fe80::1",
            r#"regex("error:timeout")"#,
            r#"in(kind, values=["error:timeout"])"#,
        ],
        &[],
    );
    let parameter = check("count(field=?param)");
    assert_eq!(parameter.validation.status, Acceptance::Unknown);
    assert!(
        parameter
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_PARAMETER")
    );
}

#[test]
fn bound_function_negation_accepts_the_word_not() {
    use cqlmatic::language::parser;
    for (field, call) in [
        ("color", "in(values=[blue])"),
        ("label", "regex(\"round\")"),
        ("address", "cidr(subnet=\"192.0.2.0/24\")"),
    ] {
        let canonical = parser::parse(&format!("{field} =~ !{call}"))
            .unwrap()
            .render();
        for word in ["not", "NOT"] {
            let query = format!("{field} =~ {word} {call}");
            assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
            assert_eq!(
                parser::parse(&query).unwrap().render(),
                canonical,
                "{query}"
            );
        }
        for word in ["Not", "NoT"] {
            let query = format!("{field} =~ {word} {call}");
            assert_eq!(check(&query).outcome, Outcome::Invalid, "{query}");
        }
    }
    assert_eq!(check("label =~ NOT /round/").outcome, Outcome::Invalid);
}

#[test]
fn a_bare_symbol_used_as_a_text_argument_gets_quote_advice() {
    let result = check("splitString(field=description, by=¶)");
    assert_eq!(result.outcome, Outcome::Unsupported, "{result:?}");
    assert!(
        result.diagnostics.iter().any(|d| {
            d.code == "CQL_UNSUPPORTED_SYNTAX" && d.message.contains("in double quotes")
        })
    );
    assert_eq!(
        check(r#"splitString(field=description, by="¶")"#).outcome,
        Outcome::Ready
    );
}

#[test]
fn empty_stages() {
    rows(
        &[
            "x=1 |",
            "x=1 | count() |",
            "x=1 | count() | ",
            "| x=1 | count()",
        ],
        &[
            "x=1 | | count()",
            "x=1 | count() | |",
            "x=1 ||",
            "a=1 || b=2",
        ],
    );
}
#[test]
fn reserved_words() {
    rows(
        &[
            "a=1 or a=3",
            "a=1 OR a=3",
            "a=1 and b=2",
            "a=1 AND b=2",
            "NOT a=1",
            "not a=1",
            "a like 1",
            "x=1 | \"Or\"",
            "x=1 | \"and\"",
            "x=1 | \"true\"",
            "x=1 | where",
            "x=1 | by",
            "x=1 | is",
            "x=1 | null",
            "x=1 | as",
            "in=1",
            "order=asc",
            "Organization=x",
        ],
        &[
            "a=1 Or a=3",
            "a=1 oR a=3",
            "a=1 And b=2",
            "a=1 aNd b=2",
            "Not a=1",
            "a Like 1",
            "a LIKE 1",
            "x=1 | True",
            "x=1 | TRUE",
            "x=1 | False",
            "x=1 | in",
            "x=1 | match",
            "x=1 | case",
        ],
    );
}
#[test]
fn row_limits() {
    rows(
        &[
            "head(200000)",
            "tail(200000)",
            "sort(a, limit=200000)",
            "sort(a, limit=20001)",
            "table([a], limit=200000)",
            "groupBy(a, limit=1000000)",
            "top(a, limit=20000)",
            "head(limit=max)",
            "tail(limit=max)",
            "sort(a, limit=max)",
            "table([a], limit=max)",
            "groupBy(a, limit=max)",
        ],
        &[
            "head(0)",
            "head(-1)",
            "head(200001)",
            "tail(0)",
            "tail(200001)",
            "sort(a, limit=0)",
            "sort(a, limit=200001)",
            "sort(a, limit=10000000)",
            "table([a], limit=0)",
            "table([a], limit=200001)",
            "groupBy(a, limit=0)",
            "groupBy(a, limit=1000001)",
            "top(a, limit=0)",
            "top(a, limit=max)",
            "table([a], type=any)",
        ],
    );
}
#[test]
fn argument_conversion() {
    rows(
        &[
            r#"head(limit="2")"#,
            r#"head("10")"#,
            r#"tail("2")"#,
            r#"sort(a, limit="3")"#,
            r#"top(a, limit="2")"#,
            r#"groupBy(a, limit="5")"#,
            r#"bucket(span=1h, buckets="10")"#,
            r#"sort(a, limit="max")"#,
            r#"groupBy(a, limit="max")"#,
            "head(limit=1.0)",
            r#"replace(regex="1", with=7, field=a)"#,
            "replace(regex=1, with=7, field=a)",
            "lower(a, as=5)",
            "rename(a, as=1)",
            r#"in(a, values=["1"], ignoreCase="true")"#,
            r#"count(a, distinct="true")"#,
            r#"sort(a, reverse="true")"#,
            "in(a, values=[1], ignoreCase=True)",
            "in(a, values=[1], ignoreCase=TRUE)",
            "in(a, values=1)",
            r#"in(a, values="1")"#,
            "in(a, values=x)",
            "in(a, values=[true])",
            "in(a, values=[])",
            "sort(a, order=ascending)",
            "sort(a, order=descending)",
            "sort(a, order=Asc)",
            "sort(a, order=DESC)",
            r#"sort(a, order="asc")"#,
            r#"sort(a, type="number")"#,
        ],
        &[
            r#"head(limit="abc")"#,
            "head(1.5)",
            r#"top(a, limit="x")"#,
            r#"tail(limit="200001")"#,
            r#"sort(a, limit="0")"#,
            "in(a, values=[1], ignoreCase=1)",
            r#"in(a, values=[1], ignoreCase="yes")"#,
            "count(a, distinct=yes)",
            "in(a, values=[[1]])",
            "in(a, values={a=1})",
            "sort(a, order=bogus)",
            "sort(a, type=Number)",
        ],
    );
}
#[test]
fn regex_literal_flags() {
    rows(
        &[
            "a=/a1/g",
            "a=/a1/gm",
            "a=/x/gi",
            "a=/x/gmidF",
            "a=/x/ii",
            "a=/a1/i",
            "a=/a1/m",
            "a=/x/dF",
            "a=/x/gg",
        ],
        &["a=/a1/iz", "a=/x/s", "a=/x/u", "a=/x/x", "/x/gg"],
    );
    assert_ne!(
        check(r#"regex("x", flags=g)"#).validation.status,
        Acceptance::Accepted
    );
}
#[test]
fn parameter_defaults() {
    rows(
        &[r#"a=?{p="1"}"#, "a=?{p=1}", r#"head(limit=?{p="2"})"#],
        &["head(limit=?{p=0})"],
    );
    assert_eq!(check("a=?p").validation.status, Acceptance::Unknown);
}
#[test]
fn quotation_marks() {
    rows(
        &[
            r#"a="1""#,
            r#""a"=1"#,
            r#"a="it's""#,
            r#"a="say “hi”""#,
            "a=/it's/",
            "// don't",
            "a=O’Brien",
        ],
        &[
            "a=“1”",
            "in(a, values=[“1”])",
            "a=‘1’",
            "a='1'",
            "in(a, values=['1'])",
            "`a`=1",
            "a=`1`",
        ],
    );
    assert_eq!(check("a=it's").validation.status, Acceptance::Unknown);
}
#[test]
fn string_escapes() {
    rows(
        &[
            r#"p="C:\Windows\cmd.exe""#,
            r#"p="a\sb""#,
            r#"p="a\qb""#,
            r#"p="a\*b""#,
            r#"p="a\x41b""#,
            r#"p="a\0b""#,
            r#"p="x\$y""#,
            r#"p="x\/y""#,
            r#"p="C:\\Windows\\cmd.exe""#,
            r#"p="a\u0041b""#,
            r#"p="\U0001F600""#,
            r#"p="C:\temp\new.exe""#,
        ],
        &[r#"p="\u{1F600}""#, "p=\"x\\"],
    );
    let control = |q: &str| {
        let r = check(q);
        let found: Vec<_> = r
            .diagnostics
            .into_iter()
            .filter(|d| d.code == "CQL_STRING_ESCAPE_CONTROL")
            .collect();
        (r.outcome, found)
    };
    let path = r"write \\ for a backslash.";
    let regex_path = r"write \\\\ for a backslash.";
    let boundary = r"write \\b for a word boundary.";
    for (q, advice) in [
        (r#"p="C:\temp\new.exe""#, path),
        // A division earlier in the query is not the start of a regex literal.
        (r#"x := a / 2 | p="C:\temp\new.exe""#, path),
        (
            r#"selfJoinFilter(field=k, where=[{p="C:\temp\new.exe"}, {b=2}])"#,
            path,
        ),
        (
            r#"groupBy([k], function={p="C:\temp\new.exe" | count()})"#,
            path,
        ),
        // A regex argument reports a control escape only in a Windows path.
        (r#"regex("C:\temp\new.exe", field=p)"#, regex_path),
        (r#"replace("[A-Z]:\temp", with="x", field=p)"#, regex_path),
        (r#"regex("\\share\new", field=p)"#, regex_path),
        (r#"regex("C:\bin\tool.exe", field=p)"#, regex_path),
        // A quoted \b is a backspace, whatever follows it.
        (r#"regex("\bfoo\b", field=m)"#, boundary),
        (r#"regex("\b(foo|bar)", field=m)"#, boundary),
        (r#"regex("foo\b", field=m)"#, boundary),
    ] {
        let (outcome, found) = control(q);
        assert_eq!(outcome, Outcome::NeedsFix, "{q}");
        assert_eq!(found.len(), 1, "{q}: {found:?}");
        assert!(found[0].message.ends_with(advice), "{q}: {found:?}");
        let span = found[0].span.as_ref().unwrap();
        let token = &q[span.start..span.end];
        assert!(
            token.starts_with('"') && token.ends_with('"') && token.matches('"').count() == 2,
            "{q}: {token}"
        );
        assert!(token.contains('\\'), "{q}: {token}");
    }
    for q in [
        r#"p="a\t b""#,
        r#"p="a\n""#,
        // The decoded character matches what the regex escape matches.
        r#"regex("foo\nbar", field=m)"#,
        r#"regex("(\r\n|\nfoo)", field=m)"#,
        r#"m =~ regex("a\tb")"#,
        r#"splitString(field=m, by="\nx")"#,
        r#"replace("\r\nfoo", with="x", field=m)"#,
        r#"array:regex("tags[]", regex="a\nb")"#,
        r#"regex("Account Name:\t\t(?<acct>\S+)\n\tAccount Domain:\t", field=m)"#,
        r#"regex("\\bfoo\\b", field=m)"#,
        r"m=/foo\nbar/",
        // Without a drive or \\segment prefix a regex string is not read as a path.
        r#"regex(".*\net\.exe", field=p)"#,
        r#"a=1 // "C:\temp\new""#,
    ] {
        let (outcome, found) = control(q);
        assert_eq!(outcome, Outcome::Ready, "{q}");
        assert!(found.is_empty(), "{q}: {found:?}");
    }
}
#[test]
fn transform_negation() {
    let accepted = [
        "!lower(a, as=l)",
        "not upper(a, as=u)",
        "!parseJson(field=b)",
        "!select([a])",
        "!drop([b])",
        "!rename(a, as=c)",
    ];
    rows(
        &accepted,
        &[
            "!count()",
            "!groupBy(a)",
            "!sort(a)",
            "!head(1)",
            "!table([a])",
            r#"!createEvents(["a=1"])"#,
            "!eval(x=1)",
        ],
    );
    for q in accepted {
        assert!(
            check(q)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_NEGATION_NO_EFFECT")
        );
    }
    rows(
        &[
            "!in(a, values=[1])",
            r#"!regex("x", field=b)"#,
            r#"!cidr(ip, subnet="10.0.0.0/8")"#,
            "!a=1",
            "not not a=1",
            "select([a]) | !lower(a, as=l) | l=x",
        ],
        &["!lower(a, bogus=1)"],
    );
}
#[test]
fn tail_timestamp() {
    for q in [
        "groupBy(n) | tail(2)",
        "table([n]) | tail(2)",
        "count() | tail(1)",
        "top(a) | tail(1)",
        "drop(@timestamp) | select([n]) | tail(2)",
    ] {
        let r = check(q);
        assert_eq!(r.validation.status, Acceptance::Accepted, "{q}: {r:?}");
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_TAIL_WITHOUT_TIMESTAMP"),
            "{q}"
        );
    }
    for q in [
        "tail(2)",
        "select([n]) | tail(2)",
        "sort(n) | tail(2)",
        "head(10) | tail(2)",
        "table([@timestamp, n]) | tail(2)",
        "groupBy(n) | head(2)",
        "count() | @timestamp := 1 | tail(2)",
        "count() | parseJson() | tail(2)",
    ] {
        let r = check(q);
        assert_eq!(r.validation.status, Acceptance::Accepted, "{q}: {r:?}");
        assert!(
            !r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_TAIL_WITHOUT_TIMESTAMP"),
            "{q}"
        );
    }
}
#[test]
fn output_array_names() {
    rows(
        &[
            r#"text:editDistanceAsArray(target=b, references=["a","b"], maxDistance=2, asArray="d[]")"#,
        ],
        &[
            r#"text:editDistanceAsArray(target=b, references=["a","b"], maxDistance=2, asArray="d")"#,
        ],
    );
}

#[test]
fn the_array_suffix_must_be_outside_backticks() {
    for template in [
        r#"array:length("ARRAY")"#,
        r#"array:contains("outer.ARRAY", value=blue)"#,
        r#"array:sort("samples[]", asArray="ARRAY")"#,
    ] {
        let valid = template.replace("ARRAY", "`example-items`[]");
        assert_eq!(check(&valid).outcome, Outcome::Ready, "{valid}");
        let invalid = template.replace("ARRAY", "`example-items[]`");
        let result = check(&invalid);
        assert_eq!(result.outcome, Outcome::Invalid, "{invalid}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_TYPE")
        );
    }
}

#[test]
fn canonical_strings_and_empty_stages() {
    use cqlmatic::language::parser;
    for (query, expected) in [
        ("| x=1 | count() |", "x = \"1\" | count()"),
        (r#"p="a\tb""#, r#"p = "a\u0009b""#),
        (r#"p="a\u0041b""#, r#"p = "aAb""#),
    ] {
        assert_eq!(parser::parse(query).unwrap().render(), expected);
        assert_eq!(check(expected).outcome, Outcome::Ready);
    }
    for query in [
        "// header\n| color=blue | count() |",
        "join({ | color=blue }, field=id)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert_eq!(result.exit_code(true), 0, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_EMPTY_STAGE" && d.severity == Severity::Info)
        );
    }
    let accepted =
        check("// cqlmatic accept CQL_EMPTY_STAGE: keep the optional pipe\n| color=blue");
    assert_eq!(accepted.outcome, Outcome::Ready, "{accepted:?}");
    assert_eq!(accepted.exit_code(true), 0, "{accepted:?}");
    rows(
        &[],
        &[
            r#"count(distinct="true")"#,
            r#"bucket(span=1h, buckets="1501")"#,
        ],
    );
}

#[test]
fn syntax_boundaries_preserve_text_and_comments() {
    rows(&["a=O_’Brien", "a=O-’Brien"], &["not", "NOT"]);
    for q in [
        "x=1 | // comment",
        "join({ | #repo=other }, field=x)",
        "y := 8 / 2 |",
        "|",
    ] {
        let r = check(q);
        assert_eq!(r.validation.status, Acceptance::Accepted, "{q}: {r:?}");
        assert!(
            r.diagnostics.iter().any(|d| d.code == "CQL_EMPTY_STAGE"),
            "{q}"
        );
    }
}

#[test]
fn empty_stages_in_arms_and_at_the_end_of_subqueries_are_errors() {
    for query in [
        "case { | x=1; * }",
        "case { x=1; | y=2 }",
        "case { x=1 |; * }",
        "case { x=1 | }",
        "x match { * => | y=2 }",
        "x match { * => y=2 | }",
        "join({ x=1 | /* comment */ }, field=x)",
        "case { x=1; | y=2 } // cqlmatic accept CQL_EMPTY_STAGE: keep the blank stage",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let error = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_SYNTAX")
            .unwrap();
        let span = error.span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], "|", "{query}: {error:?}");
    }
    let query = "  | x=1 // comment\n| count() /* comment */ |";
    let result = check(query);
    let spans: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_EMPTY_STAGE")
        .map(|d| d.span.as_deref().map(|s| (s.line, &query[s.start..s.end])))
        .collect();
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert_eq!(spans, [Some((1, "|")), Some((2, "|"))]);
}

#[test]
fn a_pipe_can_end_a_subquery_or_branch_with_several_stages() {
    for (query, pipes) in [
        ("join({ x=1 | y=2 | }, field=x)", 1),
        ("join({ | x=1 | y=2 | /* end */ }, field=x)", 2),
        ("groupBy(x, function={ y=2 | count() | })", 1),
        (
            "defineTable(query={ x=1 | y=2 | }, name=\"t\", include=[x]) | match(table=\"t\", field=x)",
            1,
        ),
        (
            "correlate(A: { x=1 | y=2 | }, B: { x=1 | y <=> A.y | }, within=5m)",
            2,
        ),
        ("case { x=1 | y=2 |; * | z=3 | }", 2),
        ("x match { 1 => y=2 | z=3 |; * => * }", 1),
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        let notes = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_EMPTY_STAGE" && d.severity == Severity::Info)
            .count();
        assert_eq!(notes, pipes, "{query}: {result:?}");
    }
    // A link in the same stage as its filter is not a stage of its own.
    rows(
        &[],
        &[
            "correlate(A: { x=1 }, B: { x=1 y <=> A.y | }, within=5m)",
            "groupBy(x, function={ y=2 | count() | | })",
            "groupBy(x, function={ y=2 | | count() })",
        ],
    );
}

#[test]
fn nested_pipelines_require_at_least_one_stage() {
    for query in [
        "case {}",
        "case { ; * }",
        "case { x=1 ;; * }",
        "x match { * => }",
        "x match { x => ; * => * }",
        "join({}, field=x)",
        "correlate(A: {})",
    ] {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
    }
    assert_eq!(check("").outcome, Outcome::Ready);
    assert_eq!(check("case { x=1; *; }").outcome, Outcome::Ready);
}

#[test]
fn local_diagnostics_point_to_their_stage_or_token() {
    for (query, code, line, text) in [
        (
            "one=1\n| [min(a), min(b)]",
            "CQL_ALIAS_COLLISION",
            2,
            "[min(a), min(b)]",
        ),
        (
            "one=1\n| groupBy(user)\n| host=web01",
            "CQL_DROPPED_FIELD",
            3,
            "host=web01",
        ),
        (
            "one=1\n| sort opened for root",
            "CQL_BARE_FUNCTION_NAME",
            2,
            "sort",
        ),
        ("one=1\n| limit 10", "CQL_BARE_COMMAND_WORD", 2, "limit"),
        (
            "one=1\n| SELECT name FROM events",
            "CQL_SQL_STATEMENT",
            2,
            "SELECT name FROM events",
        ),
        ("one=1\n| x=null", "CQL_NULL_TEXT", 2, "x=null"),
        (
            "one=1\n| a=1 AND b=2 OR c=3",
            "CQL_OR_PRECEDENCE",
            2,
            "a=1 AND b=2 OR c=3",
        ),
        ("one=1\n| a=1 && b=2", "CQL_OPERATOR_TEXT", 2, "&&"),
        ("one=1\n| a=/[z-a]/", "CQL_REGEX_SYNTAX", 2, "a=/[z-a]/"),
        (
            "one=1\n| a=\"\\uFFFFZZ\\uZZZZ\"",
            "CQL_STRING_ESCAPE",
            2,
            "\\u",
        ),
    ] {
        let result = check(query);
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == code)
            .unwrap_or_else(|| panic!("{query}: {result:?}"));
        let span = diagnostic
            .span
            .as_ref()
            .unwrap_or_else(|| panic!("{query}: {diagnostic:?}"));
        assert_eq!(
            (span.line, &query[span.start..span.end]),
            (line, text),
            "{query}: {diagnostic:?}"
        );
    }
    let query = "one=1\n| a=\"p\"q\n| b=\"r\"s";
    let result = check(query);
    let positions: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_FILTER_GLUED_TEXT")
        .map(|d| d.span.as_deref().map(|s| (s.line, &query[s.start..s.end])))
        .collect();
    assert_eq!(positions, [Some((2, "q")), Some((3, "s"))]);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_ANSWER_REQUIRED" && d.span.is_none())
    );
}

#[test]
fn advisory_filters_preserve_acceptance() {
    let cases = [
        ("x=1 | count", "CQL_BARE_FUNCTION_NAME"),
        ("x=1 | head 10", "CQL_BARE_FUNCTION_NAME"),
        ("x=1 | sort a", "CQL_BARE_FUNCTION_NAME"),
        ("x=1 | table a", "CQL_BARE_FUNCTION_NAME"),
        ("x=1 | groupBy a", "CQL_BARE_FUNCTION_NAME"),
        ("x=1 | stats count by a", "CQL_BARE_FUNCTION_NAME"),
        ("x=1 | Count", "CQL_BARE_FUNCTION_NAME"),
        ("where a=1", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | search b=2", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | dedup c", "CQL_BARE_COMMAND_WORD"),
        ("fields a", "CQL_BARE_COMMAND_WORD"),
        ("rex a", "CQL_BARE_COMMAND_WORD"),
        ("spath a", "CQL_BARE_COMMAND_WORD"),
        ("lookup a", "CQL_BARE_COMMAND_WORD"),
        ("TSTATS a", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | limit 20", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | LIMIT 200", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | take 50", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | order by a desc", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | project a", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | project-away a", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | project-rename a=b", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | extend y=1", "CQL_BARE_COMMAND_WORD"),
        ("x=1 | distinct a", "CQL_BARE_COMMAND_WORD"),
        ("a=1 && b=2", "CQL_OPERATOR_TEXT"),
        ("a=1 or b=2 c=3", "CQL_OR_PRECEDENCE"),
        ("a=1 or b=2 and c=3", "CQL_OR_PRECEDENCE"),
        ("c=3 a=1 or b=2", "CQL_OR_PRECEDENCE"),
        ("a=1 and not b=2 or c=3", "CQL_OR_PRECEDENCE"),
        ("a != null", "CQL_NULL_TEXT"),
        ("a = null", "CQL_NULL_TEXT"),
        ("a=NULL", "CQL_NULL_TEXT"),
        ("case { count; * }", "CQL_BARE_FUNCTION_NAME"),
        ("a match { * => count }", "CQL_BARE_FUNCTION_NAME"),
        ("join({ count }, field=a)", "CQL_BARE_FUNCTION_NAME"),
        ("case { a=1 && b=2; * }", "CQL_OPERATOR_TEXT"),
        ("a match { * => b=null }", "CQL_NULL_TEXT"),
        ("join({ a=1 or b=2 c=3 }, field=a)", "CQL_OR_PRECEDENCE"),
        ("case { (a=1 or b=2 c=3); * }", "CQL_OR_PRECEDENCE"),
    ];
    for (query, code) in cases {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        let diagnostics: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| advisory_code(&d.code))
            .collect();
        assert_eq!(diagnostics.len(), 1, "{query}: {result:?}");
        assert_eq!(diagnostics[0].code, code, "{query}");
        assert_eq!(
            diagnostics[0].severity,
            if code == "CQL_OR_PRECEDENCE" {
                Severity::Info
            } else {
                Severity::Warning
            }
        );
        if code == "CQL_OR_PRECEDENCE" {
            assert!(diagnostics[0].message.contains("read as ("));
            assert!(diagnostics[0].message.contains("parentheses"));
        }
    }
}

fn advisory_code(code: &str) -> bool {
    matches!(
        code,
        "CQL_BARE_FUNCTION_NAME"
            | "CQL_BARE_COMMAND_WORD"
            | "CQL_OPERATOR_TEXT"
            | "CQL_OR_PRECEDENCE"
            | "CQL_NULL_TEXT"
    )
}

#[test]
fn arithmetic_with_filter_equals_suggests_assignment() {
    for (query, hint) in [
        ("total = bytesIn + bytesOut", "total := bytesIn + bytesOut"),
        (
            "source=demo elapsed = endTime - startTime | count()",
            "elapsed := endTime - startTime",
        ),
        (
            "seconds = @timestamp - startTime",
            "seconds := @timestamp - startTime",
        ),
        ("total = bytesIn + 1", "total := bytesIn + 1"),
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FILTER_GLUED_TEXT" && d.message.contains(hint)),
            "{query}: {result:?}"
        );
    }
    for query in [
        "total := bytesIn + bytesOut",
        r#"total="bytesIn + bytesOut""#,
        r#"total="bytesIn" + bytesOut"#,
        r#"total=bytesIn "+" bytesOut"#,
        r#"total=bytesIn + "bytesOut""#,
        "total=bytesIn AND + bytesOut",
        "total!=bytesIn - bytesOut",
        "total=bytesIn +",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn foreign_filter_words_keep_language_acceptance_but_require_a_fix() {
    for (query, code, hint) in [
        ("user.name IS NULL", "CQL_NULL_TEXT", "user.name!=*"),
        (
            "source=demo user.name IS NOT NULL",
            "CQL_NULL_TEXT",
            "user.name=*",
        ),
        ("user.name is empty", "CQL_NULL_TEXT", r#"user.name="""#),
        ("user.name not exists", "CQL_NULL_TEXT", "not user.name=*"),
        ("user = null", "CQL_NULL_TEXT", r#"user="null""#),
        (r#"user.name contains "adm""#, "CQL_OPERATOR_TEXT", "/adm/i"),
        (
            r#"user.name startswith "adm""#,
            "CQL_OPERATOR_TEXT",
            r"/\Aadm/i",
        ),
        (
            r#"user.name endswith "adm""#,
            "CQL_OPERATOR_TEXT",
            r"/adm\z/i",
        ),
        (
            r#"user.name equals "adm""#,
            "CQL_OPERATOR_TEXT",
            r#"user.name="adm""#,
        ),
        (
            r#"CommandLine contains "rm *""#,
            "CQL_OPERATOR_TEXT",
            r"CommandLine=/rm \*/i",
        ),
        (
            r#"CommandLine startswith "rm *""#,
            "CQL_OPERATOR_TEXT",
            r"CommandLine=/\Arm \*/i",
        ),
        (
            r#"CommandLine endswith "rm *""#,
            "CQL_OPERATOR_TEXT",
            r"CommandLine=/rm \*\z/i",
        ),
        (
            r#"CommandLine equals "rm *""#,
            "CQL_OPERATOR_TEXT",
            r"CommandLine=/\Arm \*\z/",
        ),
        (
            "CommandLine matches /enc/i",
            "CQL_OPERATOR_TEXT",
            "CommandLine=/enc/i",
        ),
        (
            "CommandLine !~ /enc/i",
            "CQL_OPERATOR_TEXT",
            "CommandLine!=/enc/i",
        ),
        (
            r#"CommandLine !~ "enc""#,
            "CQL_OPERATOR_TEXT",
            r"CommandLine!=/\Aenc\z/i",
        ),
        (
            "CommandLine ~ /enc/i",
            "CQL_OPERATOR_TEXT",
            "CommandLine=/enc/i",
        ),
        (
            "host!~/en c|x/i",
            "CQL_OPERATOR_TEXT",
            "Write host!=/en c|x/i.",
        ),
        ("host!~ /enc/", "CQL_OPERATOR_TEXT", "Write host!=/enc/."),
        ("host !~/enc/", "CQL_OPERATOR_TEXT", "Write host!=/enc/."),
        ("host~/enc/", "CQL_OPERATOR_TEXT", "Write host=/enc/."),
        ("host~ /enc/", "CQL_OPERATOR_TEXT", "Write host=/enc/."),
        (
            "CommandLine ~/enc/",
            "CQL_OPERATOR_TEXT",
            "Write CommandLine=/enc/.",
        ),
        (
            "not host~/enc/",
            "CQL_OPERATOR_TEXT",
            "Write not host=/enc/.",
        ),
        (
            r#"host!~"enc""#,
            "CQL_OPERATOR_TEXT",
            r"Write host!=/\Aenc\z/i.",
        ),
        (
            r#"host ~ "enc""#,
            "CQL_OPERATOR_TEXT",
            r#"For the whole value, write host="enc". For a regex, write host=/enc/."#,
        ),
        (
            r#"host ~ "en*""#,
            "CQL_OPERATOR_TEXT",
            r#"For the whole value, write host="en*". For a regex, write host=/en*/."#,
        ),
        (
            r#"host !~ "en.*""#,
            "CQL_OPERATOR_TEXT",
            r#"For the whole value, write host!="en.*". For a regex, write host!=/en.*/."#,
        ),
        (
            r#"host !~ "enc.exe""#,
            "CQL_OPERATOR_TEXT",
            r"For the whole value, write host!=/\Aenc\.exe\z/i. For a regex, write host!=/enc.exe/.",
        ),
        // Quoted, this pattern would look for its signs.
        (
            r#"host ~ "^en[a-z]+$""#,
            "CQL_OPERATOR_TEXT",
            "event text. For a regex, write host=/^en[a-z]+$/.",
        ),
        // A negated regex can find neither each match nor a named group.
        (
            "host!~/enc/gi",
            "CQL_OPERATOR_TEXT",
            "Write host!= before the regex.",
        ),
        (
            "host!~ /(?<part>enc)/",
            "CQL_OPERATOR_TEXT",
            "Write host!= before the regex.",
        ),
        (
            r#"host !=~ "enc""#,
            "CQL_OPERATOR_TEXT",
            r#"For the whole value, write host!="enc". For a regex, write host!=/enc/."#,
        ),
        (
            "status between 400 and 499",
            "CQL_OPERATOR_TEXT",
            "(status>=400 status<=499)",
        ),
        (
            r#"CommandLine like "%cmd%""#,
            "CQL_OPERATOR_TEXT",
            r#"write CommandLine like "cmd"."#,
        ),
        (
            r#"CommandLine like "%cmd%""#,
            "CQL_OPERATOR_TEXT",
            r#"write CommandLine="*%cmd%*"."#,
        ),
        (
            r#"user.name like "%adm%""#,
            "CQL_OPERATOR_TEXT",
            r#"write user.name like "adm"."#,
        ),
        (
            r#"user.name like "%backup%""#,
            "CQL_OPERATOR_TEXT",
            r#"write user.name like "backup"."#,
        ),
        (
            r#"CommandLine like "cmd%""#,
            "CQL_OPERATOR_TEXT",
            r#"write CommandLine="cmd*"."#,
        ),
        (
            r#"CommandLine like "%cmd""#,
            "CQL_OPERATOR_TEXT",
            r#"write CommandLine="*cmd"."#,
        ),
        (
            r#"CommandLine like "%cmd%exe%""#,
            "CQL_OPERATOR_TEXT",
            r#"write CommandLine="*cmd*exe*"."#,
        ),
        ("a=1 && b=2", "CQL_OPERATOR_TEXT", "use and"),
        (
            r#"fillnull value="unknown" user.name"#,
            "CQL_BARE_COMMAND_WORD",
            r#"default(field=user.name, value="unknown")"#,
        ),
        // The same phrases beside "or" and after "not".
        (
            r#"user.name is null or user.name="""#,
            "CQL_NULL_TEXT",
            "Write user.name!=*.",
        ),
        (
            r#"user.name="" or user.name is null"#,
            "CQL_NULL_TEXT",
            "Write user.name!=*.",
        ),
        (
            "a=1 or user.name is not empty or b=2",
            "CQL_NULL_TEXT",
            r#"Write (user.name=* user.name!="")."#,
        ),
        (
            "b=2 (user.name not exists or a=1)",
            "CQL_NULL_TEXT",
            "write not user.name=*.",
        ),
        (
            "not user.name is null",
            "CQL_NULL_TEXT",
            "Write user.name=*.",
        ),
        (
            "a=1 or not user.name is not null",
            "CQL_NULL_TEXT",
            "Write user.name!=*.",
        ),
        (
            r#"user.name contains "x" or user.name contains "adm""#,
            "CQL_OPERATOR_TEXT",
            "Write user.name=/x/i.",
        ),
        (
            r#"user.name contains "x" or user.name contains "adm""#,
            "CQL_OPERATOR_TEXT",
            "Write user.name=/adm/i.",
        ),
        (
            "user.name contains adm OR denied",
            "CQL_OPERATOR_TEXT",
            "Write user.name=/adm/i.",
        ),
        (
            r#"not user.name contains "adm""#,
            "CQL_OPERATOR_TEXT",
            "Write user.name!=/adm/i.",
        ),
        (
            "a=1 or status between 400 and 499",
            "CQL_OPERATOR_TEXT",
            "Write (status>=400 status<=499).",
        ),
        (
            "status between 400 and 499 or status=500",
            "CQL_OPERATOR_TEXT",
            "Write (status>=400 status<=499).",
        ),
        (
            r#"user.name contains "adm" or user.name=root"#,
            "CQL_OPERATOR_TEXT",
            "Write user.name=/adm/i.",
        ),
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == code && d.message.contains(hint)),
            "{query}: {result:?}"
        );
        // Another message would suggest something else for a word of the phrase.
        let mut codes = result.diagnostics.iter().map(|d| d.code.as_str());
        assert!(codes.all(|code| code != "CQL_OR_FREE_TEXT"), "{query}");
    }
    // These messages also say how to keep a search for the words.
    for query in [
        "user.name is null",
        "user.name not exists",
        r#"message contains "adm""#,
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("in double quotes")),
            "{query}: {result:?}"
        );
    }
    for query in [
        r#""error contains details""#,
        r#""is null""#,
        r#""user.name" "is" "null""#,
        "(a=1 or user.name) is null",
        "user.name or is null",
        "user.name is or null",
        r#"user.name is "null""#,
        r#"user.name "contains" "adm""#,
        "user.name contains",
        "user.name contains other=adm",
        "user.name contains and adm",
        "user.name and contains adm",
        "Filters events where\nevent_type equals\nauth.",
        r#"user="null""#,
        r#"message="&&""#,
        r#"user.name=*"#,
        r#"user.name like "adm""#,
        r#"cpu like "90%""#,
        r#""fillnull" value="unknown" user.name"#,
        r#"default(field=user.name, value="unknown")"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn bare_command_word_warnings_suggest_cql_alternatives() {
    let cases = [
        ("x=1 | limit 20", "head(20)"),
        ("x=1 | take 10", "head(10)"),
        ("x=1 | order by a desc", "sort(a, order=desc, limit=max)"),
        ("x=1 | project a", "Write select([a])."),
        ("x=1 | project-away a", "Write drop([a])."),
        ("x=1 | project-rename a=b", "Write rename(field=b, as=a)."),
        ("x=1 | extend y=1", "Write y := 1."),
        ("x=1 | distinct a", "groupBy([a], function=[], limit=max)"),
    ];
    for (query, expected_hint) in cases {
        let result = check(query);
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_BARE_COMMAND_WORD")
            .unwrap_or_else(|| panic!("missing CQL_BARE_COMMAND_WORD for {query}: {result:?}"));
        assert_eq!(warning.severity, Severity::Warning, "{query}");
        assert!(
            warning.message.contains(expected_hint),
            "{query}: expected {expected_hint:?} in {:?}",
            warning.message
        );
    }
}

#[test]
fn explicit_filter_intent_needs_no_advisory() {
    for query in [
        "x=1 | \"count\"",
        "x=1 | \"limit\"",
        "x=1 | \"take\"",
        "x=1 | limit=20",
        "x=1 | rate limit",
        "x=1 | count()",
        "x=1 | head(20)",
        "x=1 | error count",
        "count=5",
        "x=1 | head=3",
        "x=1 | timeout",
        "x=1 | failed login",
        "a=1 \"&&\" b=2",
        "a=1 and b=2",
        "a=1 b=2",
        "(a=1 or b=2) c=3",
        "a=1 or b=2",
        "a=1 or (b=2 c=3)",
        "a=\"null\"",
        "a=*",
        "not a=*",
        "a=nullable",
        "x=1 | \"where\" a=1",
        "a=?{p=\"null\"}",
        "a=1 /* && null count */",
        "a=/null/",
        "case { \"count\"; * }",
        "a match { * => \"count\" }",
        "join({ \"count\" }, field=a)",
        "a=1 and not (b=2 or c=3)",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert!(
            !result.diagnostics.iter().any(|d| advisory_code(&d.code)),
            "{query}: {result:?}"
        );
    }
    for query in [
        "x=1 | count() | count",
        "count() | case { count; * }",
        "count() | a match { * => count }",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Rejected,
            "{query}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FREE_TEXT_AFTER_AGGREGATE")
        );
        assert!(
            !result.diagnostics.iter().any(|d| advisory_code(&d.code)),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn parameter_default_depth_is_bounded() {
    let q = format!("a={}1{}", "?{p=".repeat(2048), "}".repeat(2048));
    let r = check(&q);
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.message.contains("nesting or node budget")),
        "{r:?}"
    );
    rows(&["a=?{p=?{q=1}}"], &[]);
}

#[test]
fn quote_boundaries_follow_expression_context() {
    rows(
        &[
            "x := a / 2 | message=\"/`literal`\"",
            "x := a / 2 | y := b / 4 | m=\"it's\"",
            "a=/x/ | b=\"“quoted”\"",
            "// don't\n a=1",
        ],
        &[],
    );
    for q in ["x := a / 2 | m='1'", "a=/it's/ | b='1'", "x := \"a\" + 'b'"] {
        assert!(
            check(q).diagnostics.iter().any(|d| d.code == "CQL_QUOTE"),
            "{q}"
        );
    }
}

#[test]
fn limits_that_no_number_meets_require_a_fix() {
    let both = "For numbers outside these limits, write (hour<6 or hour>20). For numbers between them, write hour>6 hour<20.";
    let either =
        "One of them may name the wrong field. To match either, write (status=200 or status>=400).";
    for (query, message) in [
        ("hour<6 hour>20", both),
        ("hour<6 | user=* | hour>20", both),
        (
            "(hour<6 hour>20) or user=x",
            "This alternative never matches.",
        ),
        ("case { hour<6 hour>20 | low := 1; * }", both),
        ("status=200 status>=400", either),
        ("port>5 port<=5", "Keep only the intended condition."),
        (
            "port>5 port>9 port<8",
            "port>9 and port<8 cannot both match.",
        ),
        ("port!=* port>5", "both present and absent"),
    ] {
        let result = check(query);
        let found = |d: &&Diagnostic| d.code == "CQL_FILTER_CONTRADICTION";
        let found: Vec<_> = result.diagnostics.iter().filter(found).collect();
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query} {result:?}");
        assert_eq!(found.len(), 1, "{query} {found:?}");
        assert!(found[0].message.contains(message), "{query} {found:?}");
    }
    for query in [
        "port>=80 port<=80",
        "x>5 x<6",
        "x=5 x>=5.0",
        "x>1e3 x<2000",
        // A text sets no limit.
        "x=infinity x<5",
        // These two round to the same number.
        "x>1700000000000000000 x<=1700000000000000100",
        "(hour<6 or hour>20) hour!=3",
        // An event without the field passes both.
        "not port<=90 not port>=80",
        "case { port<80 | low := 1; port>90 | high := 1; * }",
        "x>90 | x := x/10 | x<80",
        "port>90 | groupBy(host, function=count(as=port), limit=max) | port<80",
    ] {
        let result = check(&format!("{query} | count()"));
        assert_eq!(result.outcome, Outcome::Ready, "{query} {result:?}");
    }
}

#[test]
fn conflicting_filter_constants_require_a_fix() {
    for (query, code, hint) in [
        (
            r#"FileName=cmd.exe AND FileName=powershell.exe"#,
            "CQL_FILTER_CONTRADICTION",
            r#"(FileName="cmd.exe" or FileName="powershell.exe")"#,
        ),
        (
            "#event_simpleName=ProcessRollup2 | #event_simpleName=DnsRequest | count()",
            "CQL_FILTER_CONTRADICTION",
            "cannot both match",
        ),
        (
            "user.name!=* user.name!=\"\" user.name=*",
            "CQL_FILTER_CONTRADICTION",
            "absent",
        ),
        (
            "not user.name=* | user.name=*",
            "CQL_FILTER_CONTRADICTION",
            "absent",
        ),
        (
            "user.name=* | user.name!=*",
            "CQL_FILTER_CONTRADICTION",
            "absent",
        ),
        (
            "a=x | b:=1 | a=y",
            "CQL_FILTER_CONTRADICTION",
            "cannot both match",
        ),
        (
            "a=x | test(b>1) | a=y",
            "CQL_FILTER_CONTRADICTION",
            "cannot both match",
        ),
        (
            "a=x | !in(b, values=[y]) | a=z",
            "CQL_FILTER_CONTRADICTION",
            "cannot both match",
        ),
        (
            "case { a=x a=y; * }",
            "CQL_FILTER_CONTRADICTION",
            "cannot both match",
        ),
        (
            "a=cmd a=CMD",
            "CQL_FILTER_CONTRADICTION",
            "cannot both match",
        ),
        (
            "a=0 (b=x a=1)",
            "CQL_FILTER_CONTRADICTION",
            "cannot both match",
        ),
        (
            "a!=x OR a!=y",
            "CQL_FILTER_NO_EFFECT",
            r#"(a!="x" and a!="y")"#,
        ),
        (
            "not a=x or (not a=y or b!=z)",
            "CQL_FILTER_NO_EFFECT",
            "always matches",
        ),
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == code && d.message.contains(hint)),
            "{query}: {result:?}"
        );
    }
    for query in [
        "a=x* a=*y",
        "a=/x/ a=y",
        "a=x OR a=y",
        "a!=x a!=y",
        "a=x (b=y OR a=z)",
        "a!=* OR a=*",
        "a=1 a=1.0",
        "a!=1 OR a!=1.0",
        "a=x | a:=\"y\" | a=y",
        "a=x | x=/(?<a>y)/ | a=y",
        "a=x | !rename(b, as=a) | a=y",
        "a=x | count(as=a) | a=1",
        "a=x A=y",
        "a[0]=x a[0]=y",
        "user.name=* user.name!=\"\"",
    ] {
        let result = check(query);
        assert!(
            !result.diagnostics.iter().any(|d| matches!(
                d.code.as_str(),
                "CQL_FILTER_CONTRADICTION" | "CQL_FILTER_NO_EFFECT"
            )),
            "{query}: {result:?}"
        );
    }
    for query in [
        "user.name!=* user.name!=\"\"",
        "user.name!=* | user.name!=\"\"",
    ] {
        let result = check(query);
        let message = &result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_EMPTY_STRING_NEGATION")
            .unwrap()
            .message;
        assert!(
            message.contains("Replace") && !message.contains("add"),
            "{query}: {message}"
        );
    }
}

#[test]
fn empty_string_negation_warns_without_presence_check() {
    for query in [
        "a != \"\"",
        "not a = \"\"",
        "!a = \"\"",
        "b = 1 | a != \"\"",
        "a = \"x\" or a != \"\"",
        "case { a != \"\" | c := 1; * }",
        "x := b | x != \"\"",
        "wildcard(\"bad*\", field=[message, backup]) | message != \"\"",
        "wildcard(\"*\", field=message, includeEverythingOnAsterisk=true) | message != \"\"",
        "cidr(ip, subnet=\"10.0.0.0/8\", negate=true) | ip != \"\"",
        "eval(z=a, a=1) | z != \"\"",
        "head(5) | appendAggregation(count()) | user != \"\"",
        "status match { * => status != \"\" }",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_EMPTY_STRING_NEGATION" && d.severity == Severity::Warning),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for quiet in [
        "a = * a != \"\"",
        "a != \"\" a = *",
        "a = \"*\" | a != \"\"",
        "a = * | b = 1 | a != \"\"",
        "a = \"foo*\" | a != \"\"",
        "test(a != \"\")",
        "a != \"SYSTEM\"",
        "default(field=a, value=\"\") | a != \"\"",
        "a := \"seed\" | a != \"\"",
        "in(a, values=[\"x\", \"\"]) | a != \"\"",
        "not (a != \"\")",
        "groupBy([a], function=count()) | a != \"\"",
        "eval(z=1, a=z) | a != \"\"",
        "a=* | eval(a=missing) | a != \"\"",
        "count(as=n) | n != \"\"",
        "n := count() | n != \"\"",
        "status match { ok => status != \"\"; * => false }",
    ] {
        let result = check(quiet);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{quiet}: {result:?}"
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_EMPTY_STRING_NEGATION"),
            "{quiet}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn or_with_bare_text_warns_before_aggregate() {
    for query in [
        "a = \"1\" or /foo/",
        "a = \"1\" or \"2\"",
        "a = 1 or 2",
        "\"2\" or a = \"1\"",
        "a = \"1\" or \"2\" or \"3\"",
        "a = 1 or (\"2\" or \"3\")",
        "case { a = \"1\" or \"2\" | c := 1; * }",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_OR_FREE_TEXT" && d.severity == Severity::Warning),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for quiet in [
        "a = \"1\" or a = \"2\"",
        "\"1\" or \"2\"",
        "a = \"1\" or *",
        "in(a, values=[\"1\", \"2\"])",
    ] {
        let result = check(quiet);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{quiet}: {result:?}"
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_OR_FREE_TEXT"),
            "{quiet}: {:?}",
            result.diagnostics
        );
    }
    // A bare null beside a comparison most likely stands for a field that is absent.
    for (query, code, hint) in [
        ("user=root or null", "CQL_OR_FREE_TEXT", "write user!=*."),
        (
            "x=1 | user is NULL or user=root",
            "CQL_NULL_TEXT",
            "Write user!=*.",
        ),
    ] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d.code == code
                && d.severity == Severity::Warning
                && d.message.contains(hint)),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    let post = check("count() | a = \"1\" or \"2\"");
    assert_eq!(post.validation.status, Acceptance::Rejected);
    assert!(
        post.diagnostics
            .iter()
            .any(|d| d.code == "CQL_FREE_TEXT_AFTER_AGGREGATE")
    );
    assert!(
        !post
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_OR_FREE_TEXT")
    );
}

#[test]
fn regex_windows_path_single_backslash_warns() {
    for query in [
        r#"p=/C:\Windows\System32/"#,
        r#"p=/^C:\Windows\System32/i"#,
        r#"p=/\bC:\Windows/"#,
        r#"p=/[A-Z]:\Windows\System32/"#,
        r#"p=/C:\scripts\run\.bat/"#,
        r#"p=/C:\\Windows\System32/"#,
        r#"p=/\\System32\net\.exe/"#,
        r#"p=/C:\temp\new\.exe/"#,
        r#"regex(field=p, regex="C:\\Windows\\System32")"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_REGEX_PATH_ESCAPE" && d.severity == Severity::Warning),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for quiet in [
        r#"p=/C:\\Windows\\System32/"#,
        r#"p=/C:\\Windows\\System32\\net\.exe/"#,
        r#"regex(field=p, regex="C:\\\\Windows\\\\System32")"#,
        r#"p=/\w+/"#,
        r#"p=/\bWindows\b/"#,
        r#"p=/\d+\.\d+/"#,
        r#"p=/http:\sfoo/"#,
        r#"p=/^Q:\sWho$/"#,
        r#"p=/error:\s+timeout/"#,
        r#"p=/[A-Za-z]:\\Windows/"#,
    ] {
        let result = check(quiet);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{quiet}: {result:?}"
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_REGEX_PATH_ESCAPE"),
            "{quiet}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn a_regex_that_is_escaped_twice_names_the_single_form() {
    let path_warnings = |query: &str| {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        let found: Vec<_> = result
            .diagnostics
            .into_iter()
            .filter(|d| d.code == "CQL_REGEX_PATH_ESCAPE")
            .map(|d| d.message)
            .collect();
        assert_eq!(
            result.outcome == Outcome::NeedsFix,
            !found.is_empty(),
            "{query}: {found:?}"
        );
        found
    };
    let warning = |form: &str| {
        format!(
            "This regex escapes some characters twice, so it asks for a backslash that the text does not have. {form}"
        )
    };
    // These patterns are right. Copied from JSON, each backslash stands there twice.
    for right in [
        r"^HKLM\\",
        r"^CORP\\admin$",
        r"C:\\Temp",
        r"^[A-Z]:\\$",
        r"\\tool\\other\.exe$",
        r"^(tool|other)\.exe$",
        r"(^|\\)tool\.exe$",
        r"^(.*\\)?(tool|other)\.exe$",
        r".*(\\tool\.exe|\\other(\.exe)?)$",
        r"^\\Device\\Volume\d+\\Windows",
        r"^\\\\server\\share\\tool\.exe$",
        r"C:\\Program Files \(x86\)\\",
        r"C:\\\$Recycle\.Bin\\",
        r"\$Recycle\.Bin\\",
        r"Users\\\w+\\Desktop",
        r"Users\\[^\\]+\\AppData",
        r"Users\\[\w.-]+\\Data\\.*\.(ps1|bat)$",
        r"\bData\\(Local|Roaming)\\",
        r"^LOCAL\sSERVICE\\\d{4}$",
        r"[\\\/]etc[\\\/]tool\.sh$",
        r"(^|\s)-enc\s+[A-Za-z0-9+\/]{20}",
        r"tool(\.exe)?\s+\/c\s+other",
        r"(?i)C:\\Temp\\tool\.exe$",
        r"(?i:C:\\Temp)\\tool\.exe$",
    ] {
        assert!(
            path_warnings(&format!("path=/{right}/i")).is_empty(),
            "{right}"
        );
        // A slash inside the literal keeps its own escape.
        let twice = right.replace('\\', r"\\").replace(r"\\/", r"\/");
        assert_eq!(
            path_warnings(&format!("path=/{twice}/i")),
            [warning(&format!("Write /{right}/i."))],
            "{twice}"
        );
    }
    // Only some of the backslashes stand there twice.
    for (written, single) in [
        (r"/\\\\tool\.exe$/i", r"/\\tool\.exe$/i"),
        (r"/\\tool\\.exe$/i", r"/\\tool\.exe$/i"),
        (r"/\\(tool|other)\\.exe$/", r"/\\(tool|other)\.exe$/"),
        (
            r"/^(.*\\\\)?(tool|other)\.exe$/i",
            r"/^(.*\\)?(tool|other)\.exe$/i",
        ),
        (
            r"/\\(Temp|Data\\\\Local\\\\Temp)\\/",
            r"/\\(Temp|Data\\Local\\Temp)\\/",
        ),
        (r"/bin\\bash\\.exe$/", r"/bin\\bash\.exe$/"),
        (r"/^C:\\bin\\bash\\.exe$/i", r"/^C:\\bin\\bash\.exe$/i"),
        // A network path keeps the two backslashes at its start.
        (
            r"/^\\\\server\\share\\tool\\.exe$/i",
            r"/^\\\\server\\share\\tool\.exe$/i",
        ),
        (
            r"/^C:\\\\Program Files \\(x86\\)\\\\.*\.exe$/",
            r"/^C:\\Program Files \(x86\)\\.*\.exe$/",
        ),
        (r"/\\tool\\.exe\\s+run/", r"/\\tool\.exe\s+run/"),
        (r"/\\[a-z]+\\[^\\]+\\.exe$/", r"/\\[a-z]+\\[^\\]+\.exe$/"),
        (r"/\\tool(\\.exe)?$/", r"/\\tool(\.exe)?$/"),
        // The account ID starts with a letter that is also an escape, and the brace starts no repeat.
        (
            r"/\\USER\\S-1-5-21-\\d+\\Software/",
            r"/\\USER\\S-1-5-21-\d+\\Software/",
        ),
        (
            r"/\\USER\\S-\\d-\\d+-\\d+\\Software/",
            r"/\\USER\\S-\d-\d+-\d+\\Software/",
        ),
        (
            r"/CLSID\\\\\\{[0-9A-F-]{36}\\}$/",
            r"/CLSID\\\{[0-9A-F-]{36}\}$/",
        ),
        (
            r"/(^|\\)System32\\(cmd|other)\\.exe$/",
            r"/(^|\\)System32\\(cmd|other)\.exe$/",
        ),
        // None of these paths is on a network.
        (r"/^(C|D):\\\\Temp\\tool/", r"/^(C|D):\\Temp\\tool/"),
        (
            r"/HKLM:\\\\Software\\Microsoft/",
            r"/HKLM:\\Software\\Microsoft/",
        ),
        (
            r"/^\\\\Device\\HarddiskVolume\d+\\Windows/",
            r"/^\\Device\\HarddiskVolume\d+\\Windows/",
        ),
        (
            r"/(^|\\\\)System32\\\\(cmd|other)\\.exe$/",
            r"/(^|\\)System32\\(cmd|other)\.exe$/",
        ),
        // The class holds a quote, a colon and an equals sign, but no JSON key stands before it.
        (
            r#"/run["':=]+C:\\\\Windows\\\\Temp/"#,
            r#"/run["':=]+C:\\Windows\\Temp/"#,
        ),
        // `(?:` opens a group. It is not the colon of a JSON key.
        (
            r#"/run\s"?\\(?:Temp|Data)\\tool\\.exe/"#,
            r#"/run\s"?\\(?:Temp|Data)\\tool\.exe/"#,
        ),
        // Some are escaped more than twice.
        (r"/C:\\\\\\\\Windows/", r"/C:\\Windows/"),
        // Generation writes a text between these anchors. This is a pattern.
        (r"/\A.*\\\\cmd\\.exe\z/", r"/\A.*\\cmd\.exe\z/"),
    ] {
        for (before, after) in [
            ("path=", " | count()"),
            ("path!=", ""),
            ("kind=a | case { path=", " | seen := 1; * }"),
        ] {
            let found = path_warnings(&format!("{before}{written}{after}"));
            assert_eq!(found, [warning(&format!("Write {single}."))], "{written}");
            assert!(path_warnings(&format!("{before}{single}{after}")).is_empty());
        }
    }
    // These do not tell which backslashes stand for a separator.
    for unclear in [
        r"path=/move\\(\\d+,\s*\\d+\\)/",
        r"path=/tool\\(1\\)\\.exe$/",
        r"path=/tool(\\[1\\])?\\.exe$/",
        r"path=/\\x64\\d+\\.log$/",
        // `\\b` and `\\n` can be a folder or an escape, and `Windows\\s` a space.
        r"path=/\\bash\\.exe$/",
        r"path=/\\n\\d+\\.txt$/",
        r"path=/C:\\\\Windows\\system32/",
        r"path=/\\bSystem32\\cmd\\.exe/",
        // A third backslash can be missing here.
        r"path=/^C:\\Users\\w+\\Downloads/",
        r"path=/^CORP\\w+$/",
        r"path=/^D:\\w+\\tool/",
        r"path=/\\Users\\[^\\]+\\w+\.exe$/",
        r"path=/\s\.\\w+\.exe/",
        r"path=/\\PRINTERS\\d{5}\.SPL$/",
        r"path=/\\[A-Z]\\d+\\.exe$/",
        r"path=/\\temp\\.*\\d+\\.log$/",
        r"path=/\\USER\\S-\\d-\\d+-(\\d+-){1,14}\\d+\\Software/",
        // Behind the folder, two backslashes can be the start of a network path.
        r"path=/\\\\[^\\]+\\\\ADMIN\$/",
        r"path=/C:\\Users\\[^\\]+\\\\AppData\\Local/",
        r"path=/\\Users\\(?<user>[^\\]+)\\\\Downloads\\/",
        // The start can be meant for a network path.
        r"path=/\s\\\\10\.1\.2\.3\\\\C\$/",
        r"path=/^\\\\server\\\\share/",
        r#"path=/"\\\\server\\\\share\\\\report\.xlsx"/"#,
        // `\\~`, `\\"` and `\\$` can stand for a separator and the next character.
        r"path=/\\.\\~\\$\\w+\\.docx$/",
        r#"path=/C:\\\\(Temp|Data)\\"/"#,
        r"path=/C:\\\\(Temp|Data)\\$/",
        // Four backslashes are too many for a separator and the escape behind it.
        r"path=/\\tool\\\\.exe$/",
        r"path=/\\\\Temp\\\\d+\\.log/",
        // Without the spare backslash, the slash would end the regex.
        r"path=/tool\\.exe\\\/run/",
    ] {
        assert_eq!(
            path_warnings(unclear),
            [warning(
                r"Write \\ where the text has a backslash, and one backslash in escapes such as \. and \s."
            )],
            "{unclear}"
        );
    }
    for quiet in [
        // The text itself has the backslashes.
        r"path=/\AC:\\\\Temp\\\\\*\z/",
        // A network path starts with two backslashes.
        r"path=/\\\\[^\\]+\\(ADMIN\$|C\$)/",
        r"path=/^\\\\server\\share\\tool\.exe/",
        r"path=/copy\s+\\\\.*\\share/",
        r"path=/copy\s+.{0,8}\\\\/",
        r"path=/file:\\\\server/",
        r"path=/copy\s+\S+\s+\\\\server\\share/",
        r"path=/C:\\Temp\\.*\\\\server\\share/",
        r"path=/\\\\srv\.sh\\share/",
        r"path=/(?i)\\\\[^\\]+\\ADMIN\$/",
        r"path=/(?i:\\\\server\\share)/",
        r#"path=/["'\s]\\\\[^\\]+\\[A-Z]\$/"#,
        r#"path=/\s["']?\\\\[^\\]+\\tool\.exe/"#,
        r#"path=/(^|[\s"'=])\\\\[^\\\s]+\\share/"#,
        r#"path=/(?<=[\s"])\\\\server\\share/"#,
        r"path=/(?<![\w\\])\\\\server\\share/",
        // The second backslash is optional, or one of two alternatives.
        r"path=/Windows\\\\?System32/",
        r"path=/Windows\\{1,2}System32/",
        r"path=/Windows\\+System32/",
        r"path=/(\\|\\\\)tool\.exe/",
        r"path=/(^|[\\\\\/])tool(\.exe)?$/",
        // The match can start behind an optional group.
        r"path=/(.*\\\\)?tool\.exe$/",
        r"path=/.*(\\\\)?tool\.exe$/",
        r"path=/\Q\\server\\share\E/",
        // Folders can start with a dot or with a letter of an escape.
        r"path=/\\Temp\\.net\\tool/",
        r"path=/\\bin\\data\\sub\\win/",
        r"path=/\\(w|c)script\.exe$/",
        r"path=/\\.exe$/",
        // The text of a JSON event has two backslashes, also in a value that the query cuts out of it.
        r"@rawstring=/Windows\\\\System32/",
        r"/Windows\\\\System32/",
        r#"regex("\"path\":\"(?<path>[^\"]+)") | path=/C:\\\\Windows/"#,
        r"path := @rawstring | path=/C:\\\\Windows/ | count()",
        // So has a field with JSON text, for which the regex names a key.
        r#"requestBody=/"path":"C:\\\\Windows\\\\System32/i"#,
        r#"requestBody=/"path"\s*:\s*"C:\\\\Windows/"#,
        r#"requestBody=/"path"\s?:\s?"C:\\\\Windows/"#,
        r#"requestBody=/["']path["']\s*:\s*["']C:\\\\Windows/"#,
        r#"requestBody=/"path"[: ]+"C:\\\\Windows/"#,
        r#"requestBody=/"path"\s{0,2}:\s{0,2}"C:\\\\Windows/"#,
        r#"requestBody=/"path"(\s*):(\s*)"C:\\\\Windows/"#,
        r#"requestBody=/"path"\W+C:\\\\Windows/"#,
        r#"requestBody=/"path"[^"]+"C:\\\\Windows/"#,
        r#"requestBody=/"path".*C:\\\\Windows/"#,
    ] {
        assert!(path_warnings(quiet).is_empty(), "{quiet}");
    }
}

#[test]
fn unquoted_open_paren_in_filter_value_warns() {
    for query in [
        "a=x(y)",
        r#"p=C:\Program(x86)\app.exe"#,
        "a=foo(bar) | count()",
        "a=?{v=x}(y)",
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FILTER_PAREN_SPLIT" && d.severity == Severity::Warning),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    // A word behind the parameter starts a function call, which a filter cannot hold.
    let call = check("a=?{v=x}suffix(y)");
    assert_eq!(call.validation.status, Acceptance::Rejected, "{call:?}");
    for quiet in [
        "a=\"x(y)\"",
        r#"color like "blue"(kind=example)"#,
        r#"p="C:\Program(x86)\app.exe""#,
        "a=/x\\(y\\)/",
        "a=1 (b=2 or c=3)",
        "(a=1)",
        "a=1 | count()",
    ] {
        let result = check(quiet);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{quiet}: {result:?}"
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_FILTER_PAREN_SPLIT"),
            "{quiet}: {:?}",
            result.diagnostics
        );
    }
}
