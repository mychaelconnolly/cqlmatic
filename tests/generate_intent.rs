use cqlmatic::{app, contracts::*};

fn generate(text: &str) -> Analysis {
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
}

#[test]
fn english_names_keep_internal_dots_and_drop_sentence_punctuation_and_quotes() {
    for (text, expected) in [
        ("count events by user.name.  ", r#"groupBy(["user.name"],"#),
        (
            "count events event “ProcessRollup2”.",
            r#"#event_simpleName = "ProcessRollup2""#,
        ),
        (
            "count events from 'synthetic repo'",
            r#"#repo = "synthetic repo""#,
        ),
        (
            "count events from ‘synthetic_repo’",
            r#"#repo = "synthetic_repo""#,
        ),
        (
            "count events by \"user.name.\".",
            r#"groupBy(["user.name."],"#,
        ),
    ] {
        let result = generate(text);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{text}: {:?}",
            result.diagnostics
        );
        assert!(result.query.unwrap().starts_with(expected), "{text}");
    }
    for text in [
        "count events from ‘synthetic_repo",
        "count events where name equals 'alice'",
    ] {
        assert!(generate(text).query.is_none(), "{text}");
    }
}

#[test]
fn english_equality_preserves_the_original_numeric_spelling() {
    for digits in ["118234567890123456789", "1e3", "-0.0100"] {
        let result = generate(&format!("count events where account equals {digits}"));
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        assert_eq!(
            result.query.unwrap(),
            format!(r#"account = "{digits}" | count(as="_count")"#)
        );
    }
}

#[test]
fn latest_events_are_selected_before_projection() {
    for (text, limit) in [
        ("show latest events select a, b", 200),
        ("list latest events limit 5 select a, b", 5),
        ("find latest events select a, b limit 5", 5),
    ] {
        let result = generate(text);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{text}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            result.query.unwrap(),
            format!(r#"tail({limit}) | select(["a", "b"])"#)
        );
    }
}

#[test]
fn english_text_and_names_escape_characters_that_a_query_cannot_hold() {
    for (c, escape) in [
        ('\u{a0}', r"\u00A0"),
        ('\u{200b}', r"\u200B"),
        ('\u{feff}', r"\uFEFF"),
        ('\t', r"\u0009"),
        ('🏴', "🏴"),
    ] {
        // JSON text inside the request cannot hold a raw tab.
        let text = serde_json::to_string(&format!("John{c}Smith")).unwrap();
        for (request, expected) in [
            (format!("user equals {text}"), r#"user = "John{e}Smith""#),
            (
                format!("user contains {text}"),
                r#"regex("John{e}Smith", field="user", flags="")"#,
            ),
            (
                format!("user matches regex {text}"),
                r#"regex("John{e}Smith", field="user", flags="")"#,
            ),
            (format!("{text} exists"), r#""John{e}Smith" = "*""#),
        ] {
            let result = generate(&format!("count events where {request}"));
            assert_eq!(result.outcome, Outcome::Ready, "{request}: {result:?}");
            let expected = expected.replace("{e}", escape);
            assert!(result.query.unwrap().starts_with(&expected), "{expected}");
        }
    }
}
