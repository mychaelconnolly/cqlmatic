use cqlmatic::{
    app,
    contracts::{CheckRequest, Context},
};
fn check(query: &str) -> cqlmatic::contracts::Analysis {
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
fn unquoted_dollar_and_question_rules_preserve_literals_and_defaults() {
    for query in [
        "a=$x",
        "a=x$y",
        "a=x$",
        "a=$",
        "x=1 | foo$bar",
        "x=1 | $x",
        "a=x?",
        "a=?",
        "a=x*?",
    ] {
        let result = check(query);
        assert!(
            result.diagnostics.iter().any(|d| d.code == "CQL_SYNTAX"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "a=x?y",
        "a=1?2",
        "a=x_?y",
        "a=*?*",
        "x=1 | foo?bar",
        "u=http://h/p?q",
    ] {
        let result = check(query);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_PARAMETER"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        r#"a="$x""#,
        "a=/x$/",
        "a=/x?y/",
        r#"a="x?y""#,
        "a=?{p=1}",
        "a=x?{y=1}",
        r#"a=x?{y="1"}z"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            cqlmatic::contracts::Acceptance::Accepted,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    assert!(
        check("x=1 | $foo()")
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_SYNTAX")
    );
}

#[test]
fn attached_text_and_stars_are_separate_filters() {
    use cqlmatic::contracts::Outcome;

    for query in [
        r#"tree="birch"*"#,
        r#"tree!="birch"*"#,
        r#"tree=?{label="birch"}*"#,
        r#"tree=?{"tree label"="birch"}*"#,
        r#"tree=?{label="birch"}wood"#,
        r#"tree=?{label="birch"}雪"#,
        r#""birch"*"#,
        r#"*"birch""#,
        r#"tree=*"birch""#,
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
                .any(|d| d.code == "CQL_FILTER_GLUED_TEXT"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        r#"tree="birch" *"#,
        r#"tree="birch*""#,
        r#"tree=?{label="birch*"}"#,
        r#"in(tree, values=[?{label="birch*"}])"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        r#"in(tree, values=["birch"*])"#,
        r#"in(tree, values=[?{label="birch"}*])"#,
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
                .any(|d| d.code == "CQL_SYNTAX" && d.message.contains("wildcard")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}
