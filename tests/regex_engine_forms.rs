use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Outcome, Severity},
    language::validate::regex_analysis,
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
fn supported_groups_escapes_and_quantifiers_are_ready() {
    for pattern in [
        "colou(?=r)",
        "colou(?!r)",
        "(?<=re)paint",
        "(?<!re)paint",
        r"(.)\1",
        "(?>red|green)",
        "m++",
        "m{2,4}+",
        r"\Qold.[name](?P<text>)\E",
        r"\Qabc\/123\E",
        r"\h\H\v\V\R\a\e\cA\Z",
        r"\x{41}",
        r"\x{e9}\x{E9}\x{0041}\x{9}",
        r"[\x{42}-\x{44}]",
        r"\p{L}[\p{L}\P{P}]\p{Cc}",
        "(?P<shade>blue)",
        "[a&b]",
    ] {
        let result = check(&format!("sample=/{pattern}/"));
        assert_eq!(result.outcome, Outcome::Ready, "{pattern}: {result:?}");
    }
}

#[test]
fn typed_regex_uses_the_same_syntax_as_check() {
    let result = app::generate(
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "input": {
                "mode": "plan",
                "plan": {
                    "source": {"repo": "sample_repo"},
                    "steps": [{
                        "op": "filter",
                        "predicate": {
                            "op": "regex",
                            "field": "sample",
                            "pattern": "paint(?=ed)"
                        }
                    }]
                }
            }
        }))
        .unwrap(),
        None,
    );
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    let query = result.query.unwrap();
    assert!(query.contains(r#"regex("paint(?=ed)""#), "{query}");
    assert_eq!(check(&query).outcome, Outcome::Ready);
}

#[test]
fn literal_braces_are_distinct_from_repetition() {
    for pattern in [
        "x(;|{)y",
        "x{y",
        "}",
        "{2}",
        "(?i){abc}",
        "m{2}{word}",
        "m{1,1500}",
        "^x{0}$",
        r"x\{,2}",
    ] {
        let result = check(&format!("sample=/{pattern}/"));
        assert_eq!(result.outcome, Outcome::Ready, "{pattern}: {result:?}");
    }
    for pattern in ["x{", "x{3", "x{2}{3}", "x{2}++", "(?i){2}", r"a+\Q\E{2}"] {
        let result = check(&format!("sample=/{pattern}/"));
        assert_eq!(result.outcome, Outcome::Invalid, "{pattern}: {result:?}");
    }
}

#[test]
fn misleading_repetition_bounds_run_and_warn() {
    for (query, correction) in [
        (r"sample=/x{4,2}/", "{2,4}"),
        (r#"regex("x{4,2}", field=sample)"#, "{2,4}"),
        (r"sample=/x{,2}/", "{0,2}"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
        assert!(result.diagnostics.iter().any(|d| {
            d.code == "CQL_REGEX_REPETITION_BOUNDS" && d.message.contains(correction)
        }));
    }
    let info = regex_analysis("(?<shade>prefixx{4,2})").unwrap();
    assert!(info.captures.contains("shade"));
    assert!(info.guaranteed.is_empty());
}

#[test]
fn recognized_syntax_errors_are_distinct_from_unknown_forms() {
    for pattern in [
        r"\p{Lu}",
        r"[\p{Upper}]",
        r"[\R]",
        r"\x{}",
        r"\x{110000}",
        r"\x{1F600}",
        r"\x{000041}",
        r"\x{0000041}",
        r"\x{D800}",
        r"\1",
        r"red-\Kblue",
        r"(a)\2",
        r"(\1)",
        "(?(1)a|b)",
        "[a-z&&[^b]]",
        "(?<=a",
        "(?=a)+",
        "(?<=ab|c)d",
        "(?<=😀|a)b",
        r"\Q\E+",
        "a+++",
    ] {
        let result = check(&format!("sample=/{pattern}/"));
        assert_eq!(result.outcome, Outcome::Invalid, "{pattern}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_REGEX_SYNTAX")
        );
    }
    let result = check(r"sample=/\j/");
    assert_eq!(result.outcome, Outcome::Unsupported);
}

#[test]
fn assertions_and_backreferences_preserve_capture_paths() {
    for (pattern, guaranteed) in [
        (r"x(?=(?P<shade>y))", true),
        (r"(?<shade>(?<=x)y)", true),
        (r"x(?!(?<shade>y))", false),
        (r"(?<!(?<shade>x))y", false),
        (r"x(?=(?<shade>y)|z)", false),
        (r"x(?:(?=(?<shade>y)))?", false),
        (r"(?<shade>r)\1", true),
        (r"(?<shade>\Qab\E*)", true),
    ] {
        let info = regex_analysis(pattern).unwrap();
        assert!(info.captures.contains("shade"), "{pattern}");
        assert_eq!(info.guaranteed.contains("shade"), guaranteed, "{pattern}");
    }
    let result = check(
        r#"createEvents(["shade=rust"]) | regex("(?=(?P<tint>rust))", strict=true) | table([tint])"#,
    );
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
}

#[test]
fn negative_assertions_keep_group_numbers_without_exporting_fields() {
    for query in [
        r"select([sample]) | sample=/^(?!(?<excluded>red))blue/ | table([excluded])",
        r#"select([sample]) | regex("(?<!(?<excluded>r))blue", field=sample, strict=true) | table([excluded])"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| { d.code == "CQL_DROPPED_FIELD" && d.message.contains("excluded") })
        );
    }
    let result = check(r"sample=/^(?!(?<shade>red))(?<shade>b)(l)\3$/ | table([shade])");
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(
        result
            .grounding
            .basis
            .values()
            .any(|basis| basis.starts_with("query-produced"))
    );
}

#[test]
fn captures_after_lookbehind_can_be_missing_or_shifted() {
    for query in [
        r"sample=/(?<=red-)(?<shade>blue)/ | table([shade])",
        r#"regex("(?<!red-)(?<shade>blue)(?<tail>green)", field=sample, strict=true) | table([shade, tail])"#,
        r#"regex("[]()r](?<shade>blue)", field=sample, strict=true) | table([shade])"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
        assert!(result.diagnostics.iter().any(|d| {
            d.code == "CQL_REGEX_CAPTURE_COMPATIBILITY" && d.message.contains("1.268")
        }));
        assert!(
            result
                .grounding
                .basis
                .values()
                .all(|basis| !basis.contains("query-produced"))
        );
    }
    for query in [
        r"sample=/(?<shade>(?<=red-)blue)/",
        r"sample=/(?<shade>blue)(?<=blue)/",
        r"sample=/(?<=red-)blue/",
        r#"regex("(?<shade>[]r])", field=sample, strict=true)"#,
        r#"regex("(?<shade>blue)(?<tail>(?<=blue)green)", field=sample, strict=true)"#,
        r"sample=/[\]()r](?<shade>blue)/",
        r#"replace(field=sample, regex="(?<=red-)(blue)", with="<$1>")"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    }
    let info = regex_analysis("(?<shade>blue)(?<=blue)(?<tail>green)").unwrap();
    assert!(info.captures.contains("tail"));
    assert!(info.guaranteed.contains("shade"));
    assert!(!info.guaranteed.contains("tail"));
    let arm = check(r"sample match { /(?<=a)(?<shade>b)/ => *; * => * }");
    assert_eq!(arm.outcome, Outcome::Invalid, "{arm:?}");
    assert!(
        arm.diagnostics
            .iter()
            .any(|d| d.code == "CQL_MATCH_ARM_CAPTURE")
    );
}

#[test]
fn misleading_regex_forms_explain_the_match_and_block() {
    for (query, correction) in [
        (r"sample=/code[[:digit:]]/", r"\d"),
        (r"sample=/[^[:digit:]]+/", r"\D"),
        (r"sample=/^[[:alpha:][:digit:]_]/", r"[A-Za-z\d_]"),
        (r#"regex("[^[:digit:]]+", field=sample)"#, r#" "\\D""#),
        (
            r#"regex("(?:<shade>red)", field=sample) | table([shade])"#,
            "(?<shade>",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| { d.severity == Severity::Warning && d.message.contains(correction) })
        );
    }
    for query in [
        r"sample=/[(?:<shade>red)]/",
        r"sample=/\Q[[:digit:]]\E/",
        r#"regex("(?:<shade>red)", field=sample) | count()"#,
        r#"shade := "blue" | regex("(?:<shade>red)", field=sample) | table([shade])"#,
        r#"replace(field=sample, regex="(?:<shade>red)", with="") | table([shade])"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
        if query.contains("(?:<shade>red)") && !query.contains("[(?:") {
            assert!(
                result.diagnostics.iter().any(|d| {
                    d.code == "CQL_REGEX_CAPTURE_TEXT" && d.severity == Severity::Info
                })
            );
        }
    }
}

#[test]
fn proven_inputs_keep_capture_text_informational() {
    let result = check(r"user=* | sample=/(?:<user>|<account>)/ | table([user])");
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    let note = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_REGEX_CAPTURE_TEXT")
        .unwrap();
    assert_eq!(note.severity, Severity::Info);
    assert!(!note.message.contains("(?<user>|"));
}

#[test]
fn lookbehind_rewrites_require_an_adjacent_positive_assertion() {
    for (pattern, suggest) in [
        ("(?<=red-)(?<shade>blue)", true),
        ("(?<!red-)(?<shade>blue)", false),
        ("(?<=red-)x(?<shade>blue)", false),
    ] {
        let result = check(&format!("sample=/{pattern}/"));
        let warning = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_REGEX_CAPTURE_COMPATIBILITY")
            .unwrap();
        assert_eq!(
            warning.message.contains("Put the lookbehind inside"),
            suggest,
            "{warning:?}"
        );
    }
}

#[test]
fn unicode_case_and_preserved_quoted_escapes_allow_checking() {
    for query in [
        "sample=/Ｍixed/i",
        "sample=/(?i:[Ａ-Ｚ])/",
        r#"regex("Ａ", field=sample, flags="i")"#,
        r#"replace(field=sample, regex="\sMiB", with="")"#,
        r#"replace(field=sample, regex="\\sMiB", with="")"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.severity == Severity::Info)
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_REGEX_QUOTED_ESCAPE"),
            query == r#"replace(field=sample, regex="\sMiB", with="")"#,
            "{result:?}"
        );
    }
}
