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

#[test]
fn refuses_invisible_characters_in_bare_query_text() {
    let non_ascii_spaces = "\u{a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}";
    let zero_width_and_direction_marks = "\u{ad}\u{61c}\u{180e}\u{200b}\u{200c}\u{200d}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2060}\u{2066}\u{2067}\u{2068}\u{2069}\u{feff}";
    let controls = "\0\u{1}\u{8}\u{b}\u{1f}\u{7f}\u{85}\u{9b}";
    for c in non_ascii_spaces
        .chars()
        .chain(zero_width_and_direction_marks.chars())
        .chain(controls.chars())
    {
        let query = format!("kind=é\n| a=x{c} | count()");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Invalid, "{c:?}: {result:?}");
        let diagnostic = &result.diagnostics[0];
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], c.to_string());
        assert_eq!((span.line, span.column), (2, 6));
        assert!(diagnostic.message.contains(&format!("U+{:04X}", c as u32)));
        assert!(diagnostic.message.contains("space or remove it"));
    }
    for query in ["groupBy([user],\u{a0}limit=max)", "\u{200b}count()"] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query:?}: {result:?}");
        let diagnostic = &result.diagnostics[0];
        assert!(diagnostic.message.contains("space or remove it"));
    }
}

#[test]
fn preserves_query_trivia_and_printable_text() {
    for c in [' ', '\t', '\n', '\r', '\x0c'] {
        let query = format!("a=1 |{c}count()");
        assert_eq!(check(&query).outcome, Outcome::Ready, "{query:?}");
    }
    for query in [
        "p=\"José\" // 中文\n| count()",
        "p=\"✈\u{fe0f}📍\u{fffd}\"",
        // Characters above U+FFFF are part of the language, also the invisible ones in the flag of England.
        "p=\"🏴\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}\"",
        "p=\"\u{f0000}\u{10fffd}\"",
        r#"p="John\u00A0Smith""#,
        r#"p="John\xA0Smith""#,
        r#"#repo="example\u00A0repo""#,
        r#""User\u00A0Name"=person"#,
        r#"p="\uD83D\uDE00""#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query:?}");
    }
    for query in [r"p=/a\u00A0b/", r"p=/a\xA0b/"] {
        assert!(cqlmatic::language::parser::parse(query).is_ok(), "{query}");
    }
}

#[test]
fn refuses_invisible_characters_even_inside_literals_and_comments() {
    for query in [
        "p=\"John\u{a0}Smith\"",
        "#repo=\"example\u{a0}repo\"",
        "\"User\u{a0}Name\"=person",
        "p=/a[/\u{a0}]b/",
        "| /hello\u{a0}world/",
        "n := size / 2 | p=\"a\u{a0}b\"",
        "p=José // \"note\u{a0}\"",
        "p=José /* /note\u{a0}/ */ | count()",
        "p=José // note\u{a0}\n| count()",
        "p=José | p=a\u{a0}",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query:?}: {result:?}");
        let diagnostic = &result.diagnostics[0];
        assert_eq!(diagnostic.code, "CQL_SYNTAX");
        assert!(diagnostic.message.contains("U+00A0 (no-break space)"));
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!(span.start, query.find('\u{a0}').unwrap());
        assert_eq!(&query[span.start..span.end], "\u{a0}");
        assert!(diagnostic.message.contains(r"\u00A0"), "{query:?}");
    }
}

#[test]
fn refuses_joiners_and_private_use_characters() {
    for (value, needle, name) in [
        ("👩\u{200d}💻", '\u{200d}', "zero-width joiner"),
        ("\u{e000}", '\u{e000}', "private-use character"),
        ("\u{f8ff}", '\u{f8ff}', "private-use character"),
    ] {
        let query = format!("p=\"{value}\"");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query:?}: {result:?}");
        let diagnostic = &result.diagnostics[0];
        assert_eq!(diagnostic.code, "CQL_SYNTAX");
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], needle.to_string());
        assert!(diagnostic.message.contains(name));
    }
}

#[test]
fn reports_the_first_unreadable_character_before_other_syntax_errors() {
    let query = "( | count() /* \u{a0} */ p=\"a\u{200b}b\"";
    let result = check(query);
    assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    let diagnostic = &result.diagnostics[0];
    let span = diagnostic.span.as_ref().unwrap();
    assert_eq!(&query[span.start..span.end], "\u{a0}");
}

#[test]
fn english_no_break_space_separates_words() {
    let generate = |text: &str| {
        app::generate(
            GenerateRequest {
                schema_version: 1,
                id: None,
                input: GenerateInput::English {
                    text: text.into(),
                    source: Scope::default(),
                },
                context: Context::default(),
            },
            None,
        )
    };
    let plain = generate(r#"count events where FileName equals "cmd.exe""#);
    let pasted =
        generate("count\u{a0}events\u{a0}where\u{a0}FileName\u{a0}equals\u{a0}\"cmd.exe\"");
    assert_eq!(pasted.outcome, Outcome::Ready, "{pasted:?}");
    assert_eq!(pasted.query, plain.query);
    assert!(!pasted.query.unwrap().contains('\u{a0}'));
}

#[test]
fn square_brackets_in_text_filters_need_quotes() {
    for (query, form) in [
        ("port=[80 TO 90]", "(port>=80 port<=90)"),
        ("port=[80,443]", "in(port, values=[80, 443])"),
        (r#"user=["admin"]"#, r#"in(user, values=["admin"])"#),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let message = &result.diagnostics[0].message;
        assert!(message.contains(form), "{query}: {message}");
    }
    for query in ["CommandLine=*[Convert]::FromBase64String*", "p=x[0]"] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let diagnostic = &result.diagnostics[0];
        assert!(diagnostic.message.contains("double quotes"));
        assert!(diagnostic.message.contains("in(port, values=[80, 443])"));
        assert!(diagnostic.message.contains("range"));
        assert_eq!(
            diagnostic.span.as_ref().unwrap().start,
            query.find(['[', ']']).unwrap()
        );
    }
    for (query, advice) in [("x[y", "opening bracket"), ("x]", "has nothing to close")] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let diagnostic = &result.diagnostics[0];
        assert!(
            diagnostic.message.contains(advice),
            "{query}: {diagnostic:?}"
        );
        let at = query.find(['[', ']']).unwrap();
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!(span.start..span.end, at..at + 1);
    }
    for query in [
        r#"CommandLine="*[Convert]::FromBase64String*""#,
        r#"items[0]="x""#,
        r#"array:length("items[]")"#,
        "in(port, values=[80, 443])",
        "port>=80 port<=90",
        "p=/[a-z]/",
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn like_requires_a_text_pattern() {
    for (query, advice) in [
        ("FileName like /cmd/i", "field=/pattern/"),
        ("FileName like ?{value=/cmd/i}", "double quotes"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let diagnostic = &result.diagnostics[0];
        assert!(diagnostic.message.contains(advice));
        assert_eq!(
            diagnostic.span.as_ref().unwrap().start,
            query.find('/').unwrap()
        );
    }
    for query in [
        r#"FileName like "*cmd*""#,
        "FileName like cmd",
        r#"FileName like ?{value="cmd"}"#,
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn bracket_after_a_regex_is_a_syntax_error() {
    for query in [
        r#"CommandLine=/^[a-z]+-encoded/[^]+/i"#,
        r#"x=/a/[b\/c]\/i"#,
        r#"x=/a/[b\\/c]\\\\/i"#,
        r#"x=/a/[b\]/i"#,
        "x=/a/[b]/z",
        "x=/a/[b]/z/i",
        "x=/a/[b]/i (id=*)",
        "x=/a/z[b]/i",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
    }
    let query = "x=/a/[b]/i\n// cqlmatic accept CQL_REGEX_TAIL: intended as written";
    let result = check(query);
    assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
    assert!(result.diagnostics[0].message.contains(r"\/"));
}

#[test]
fn function_calls_require_adjacent_parentheses() {
    for query in [
        "error (status=500 or status=503)",
        "error\t(status=500 or status=503)",
        "error\n(status=500 or status=503)",
        "error /* note */ (status=500 or status=503)",
        "error/*note*/(status=500 or status=503)",
        "error // note\n(status=500 or status=503)",
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query:?}");
    }
    for gap in [" ", "\n", "\t", " /* note */ ", " // note\n"] {
        let query = format!("count{gap}(a)");
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query:?}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_BARE_FUNCTION_NAME")
        );
    }
    for query in [
        "x := lower (a)",
        "x := lower\n(a)",
        "x := lower/*note*/(a)",
        "groupBy(user, function=count /* note */ (as=n))",
        "x =~ regex (\"a\")",
        "[n:=count ()]",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query:?}: {result:?}");
        assert_eq!(
            result.diagnostics[0].span.as_ref().unwrap().start,
            query.rfind('(').unwrap()
        );
    }
    for query in [
        "x := lower(a)",
        "groupBy(user, function=count(as=n))",
        "x =~ regex(\"a\")",
        "[n:=count()]",
    ] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn quoted_hex_escapes_decode_to_the_platform_text() {
    use cqlmatic::language::{
        ast::{Filter, Pattern, Step},
        parser::parse,
    };

    for (query, expected, outcome) in [
        (r#"p="a\x41b\x64\u0041\tz""#, "aAbdA\tz", Outcome::NeedsFix),
        (r#"p="\uD83D\uDE00""#, "😀", Outcome::Ready),
        (r#"p="a\U00000041b""#, r"a\U00000041b", Outcome::Ready),
        (
            r#"p="C:\Users\Public\app.exe""#,
            r"C:\Users\Public\app.exe",
            Outcome::Ready,
        ),
    ] {
        let parsed = parse(query).unwrap();
        let [
            Step::Filter(Filter::Compare {
                value: Pattern::Text(text),
                ..
            }),
        ] = parsed.steps.as_slice()
        else {
            panic!("{query}: {parsed:?}");
        };
        assert_eq!(text, expected, "{query}");
        assert_eq!(check(query).outcome, outcome, "{query}");
    }
    for (query, escape) in [
        (r#"p="C:\Windows\xcopy.exe""#, r"\x"),
        (r#"p="é\x4""#, r"\x"),
        (r#"p="\x８8""#, r"\x"),
        (r#"p="\u{1234}""#, r"\u"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        let diagnostic = &result.diagnostics[0];
        assert_eq!(diagnostic.code, "CQL_STRING_ESCAPE");
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], escape);
        assert!(diagnostic.message.contains(r"\\ for a literal backslash"));
    }
}

#[test]
fn a_hex_escape_that_looks_like_a_path_segment_warns() {
    for query in [
        r#"path="*\x64\*""#,
        r#"path="C:\x86\app.exe""#,
        r#"path="C:\\Windows\x64""#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let diagnostic = &result.diagnostics[0];
        assert_eq!(diagnostic.code, "CQL_STRING_ESCAPE_CONTROL");
        assert!(diagnostic.message.contains(if query.contains("64") {
            "U+0064"
        } else {
            "U+0086"
        }));
    }
    for query in [r#"path="C:\\x64\\app.exe""#, r#"message="a\x64b""#] {
        assert_eq!(check(query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn line_breaks_and_tabs_are_valid_output_text() {
    for query in [
        r#"format("%s\nSender: %s", field=[a,b], as=c)"#,
        r#"msg := format("User: %s\tHost: %s", field=[user, host])"#,
        r#"replace(regex=";", with="\nnext: ", field=msg)"#,
        r#"replace(";", replacement="\tstop", field=msg)"#,
        r#"concat(["a", "b\tc"], as=c)"#,
        r#"c := "Line 1\nLine 2""#,
        r#"default(field=msg, value="\nmissing")"#,
        r#"eval(c="\nnext")"#,
        r#"CommandLine=/C:\\Program\sFiles/i"#,
        r#"regex("C:\\\\Program\\sFiles")"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
    for query in [
        r#"concat(["a", "\tb"], as=c)"#,
        r#"path="C:\temp""#,
        r#"c := "C:\temp""#,
        r#"eval(c="C:\\Users\new.exe")"#,
        r#"format("C:\temp %s", field=[a], as=c)"#,
        r#"replace(regex=";", with="C:\temp", field=msg)"#,
        r#"CommandLine=/C:\Windows\System32/"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    }
}

#[test]
fn slash_in_a_regex_class_is_not_a_bare_bracket() {
    let query = r#"p=/dev[\\/]shm/ | count()"#;
    let result = check(query);
    assert_ne!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
}

#[test]
fn compared_text_warns_about_control_escapes_without_a_drive_letter() {
    for query in [
        r#"ImageFileName="*\Windows\temp\nc.exe""#,
        r#"ImageFileName="\Device\HarddiskVolume2\Windows\System32\net.exe""#,
        r#"FilePath="\temp\new.exe""#,
        r#"ImageFileName="*\bin\tool.exe""#,
        r#"FileName="\\server\share\temp\file.txt""#,
        r#"path="*\temp\*""#,
        r#"in(ImageFileName, values=["*\Temp\run.exe", "*\tmp\n.exe"])"#,
        r#"path match { "*\temp\new.exe" => flag:=1; * => flag:=0 }"#,
        r#"array:contains(array="paths[]", value="*\temp\new.exe")"#,
        r#"wildcard("*\temp\new.exe", field=path)"#,
        r#"text:contains(string=path, substring="\temp\new.exe")"#,
        r#"test(path == "\temp\new.exe")"#,
        r#"test(("\temp\new.exe") == path)"#,
        r#"note := "ok\nmessage" | p like "a\t2""#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "CQL_STRING_ESCAPE_CONTROL"),
            "{query}: {result:?}",
        );
    }
    for query in [
        r#"path="\\temp\\new.exe""#,
        r#"payload="first\n second""#,
        r#"eval(note="a\tb")"#,
        r#"in(path, values=["*\\bin\\tool.exe"])"#,
        r#"regex("foo\nbar", field=payload)"#,
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.code != "CQL_STRING_ESCAPE_CONTROL"),
            "{query}: {result:?}",
        );
    }
}

#[test]
fn lowercase_regex_path_segments_need_literal_separators() {
    for query in [
        r#"ImageFileName=/\\Windows\\System32\svchost\.exe/"#,
        r#"ImageFileName=/C:\\Windows\system32\\cmd\.exe/i"#,
        r#"/\\Device\\HarddiskVolume\d+\\Windows\\System32\sc\.exe/i"#,
        r#"regex("C:\\\\Windows\\system32\\\\cmd\\.exe", field=ImageFileName)"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "CQL_REGEX_PATH_ESCAPE"),
            "{query}: {result:?}",
        );
    }
    for query in [
        r#"ImageFileName=/C:\\Program\sFiles\\example\.exe/i"#,
        r#"ImageFileName=/\\User\sData\\example\.exe/i"#,
        r#"regex("C:\\\\Program\\sFiles", field=ImageFileName)"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn generated_quoted_values_escape_unreadable_characters() {
    use cqlmatic::language::{ast::quote, parser::parse};

    let text = "John\u{a0}Smith\u{200b}\u{e000}\u{feff}\x08😀";
    let quoted = r#""John\u00A0Smith\u200B\uE000\uFEFF\u0008😀""#;
    assert_eq!(quote(text), quoted);
    assert_eq!(
        parse(&format!("UserName={quoted}")).unwrap().render(),
        format!("UserName = {quoted}")
    );
    assert_eq!(quote("quote \" and slash \\"), r#""quote \" and slash \\""#);
    let generated = app::generate(
        GenerateRequest {
            schema_version: 1,
            id: None,
            input: GenerateInput::English {
                text: "count events where UserName equals \"John\u{a0}Smith\"".into(),
                source: Scope::default(),
            },
            context: Context::default(),
        },
        None,
    );
    assert_eq!(generated.outcome, Outcome::Ready, "{generated:?}");
    let query = generated.query.unwrap();
    assert!(query.contains(r#""John\u00A0Smith""#), "{query}");
    assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
}

#[test]
fn quoted_line_endings_are_read_as_text_and_keep_later_positions() {
    use cqlmatic::language::{
        ast::{Step, Value},
        parser::parse,
    };

    for newline in ["\n", "\r\n"] {
        let text = format!("first line{newline}second line %s");
        let query = format!(r#"format("{text}", field=[name], as=message)"#);
        let parsed = parse(&query).unwrap();
        let [Step::Call(call)] = parsed.steps.as_slice() else {
            panic!("{parsed:?}");
        };
        assert_eq!(call.args[0].value, Value::String(text.clone()));
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");

        let result = check(&format!(r#"message="{text}""#));
        assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
        assert_eq!(result.diagnostics[0].code, "CQL_STRING_ESCAPE_CONTROL");

        let query = format!(r#"note := "{text}" | field="é\x""#);
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::Invalid, "{result:?}");
        let diagnostic = &result.diagnostics[0];
        assert_eq!(diagnostic.code, "CQL_STRING_ESCAPE");
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!((span.line, span.column), (2, 27));
        assert_eq!(&query[span.start..span.end], r"\x");

        let escaped = format!("note := \"first line\\{newline}second line\"");
        assert_eq!(check(&escaped).outcome, Outcome::Invalid, "{escaped:?}");
    }
}
