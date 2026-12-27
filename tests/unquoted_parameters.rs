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
