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
        ("count events by user.name?", r#"groupBy(["user.name"],"#),
        ("count events by 'user?'!", r#"groupBy(["user?"],"#),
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
    assert!(
        generate("count events from ‘synthetic_repo")
            .query
            .is_none()
    );
    for value in ["alice", "'alice'", "“alice”"] {
        let result = generate(&format!("count events where name equals {value}"));
        assert!(result.query.is_none(), "{value}");
        assert!(
            result.diagnostics[0]
                .message
                .contains("straight double quotes"),
            "{value}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn conditions_on_the_count_follow_the_count() {
    let grouped = r#"groupBy(["user"], function=[count(as="_count")], limit=max)"#;
    let sorted = r#"sort(["_count"], order="desc", type="number", limit=3)"#;
    for (text, expected) in [
        (
            "count events by user where _count > 5",
            format!(r#"{grouped} | _count > "5""#),
        ),
        (
            "top 3 user where _count > 5",
            format!(r#"{grouped} | _count > "5" | {sorted}"#),
        ),
        (
            r#"count events where (host equals "a" and _count > 5) and app exists by user limit 3"#,
            format!(r#"host = "a" | app = "*" | {grouped} | _count > "5" | {sorted}"#),
        ),
        (
            "count events by user where _count < 2 or _count > 9",
            format!(r#"{grouped} | (_count < "2" OR _count > "9")"#),
        ),
        (
            "count events where _count > 5",
            r#"count(as="_count") | _count > "5""#.into(),
        ),
        (
            "count distinct user exactly where _count > 5",
            r#"user = "*" | groupBy(["user"], limit=max) | count(as="_count") | _count > "5""#
                .into(),
        ),
        (
            r#"count events by user where "count" > 5"#,
            format!(r#"count > "5" | {grouped}"#),
        ),
        (
            "show events where _count > 5 and count > 5",
            r#"_count > "5" | count > "5" | head(200)"#.into(),
        ),
    ] {
        let result = generate(text);
        assert_eq!(
            result.query.as_deref(),
            Some(expected.as_str()),
            "{text}: {:?}",
            result.diagnostics
        );
    }
    for text in [
        r#"count events by user where _count > 5 or host equals "a""#,
        "count events by user where count > 5",
        r#"top 3 user where host exists and (Count > 5)"#,
    ] {
        let result = generate(text);
        assert!(result.query.is_none(), "{text}: {:?}", result.query);
        assert!(
            result.diagnostics[0].message.contains("_count"),
            "{text}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn alternatives_can_search_for_text() {
    for (condition, expected) in [
        (
            r#"command contains "a/b" or command contains "c.d""#,
            r"(command = /a\/b/ OR command = /c\.d/)",
        ),
        (
            r#"user equals "x" or (command matches regex "^a" case-insensitive and host exists)"#,
            r#"(user = "x" OR (command = /^a/i AND host = "*"))"#,
        ),
        (
            r#"command contains "a""#,
            r#"regex("a", field="command", flags="")"#,
        ),
    ] {
        let result = generate(&format!("count events where {condition}"));
        let expected = format!(r#"{expected} | count(as="_count")"#);
        assert_eq!(
            result.query.as_deref(),
            Some(expected.as_str()),
            "{condition}: {:?}",
            result.diagnostics
        );
    }
    let empty = generate(r#"count events where command contains "" or host exists"#);
    assert!(empty.query.is_none(), "{:?}", empty.query);
    assert!(
        empty.diagnostics[0].message.contains("is empty"),
        "{:?}",
        empty.diagnostics
    );
}

#[test]
fn a_control_character_is_found_with_the_escape_that_the_message_shows() {
    let raw = generate(r#"count events where command contains "\u001B""#);
    assert!(raw.query.is_none(), "{:?}", raw.query);
    let message = &raw.diagnostics[0].message;
    let shown = message.split('"').nth(1).unwrap();
    let request = format!(r#"count events where command matches regex "{shown}""#);
    let result = generate(&request);
    assert_eq!(result.outcome, Outcome::Ready, "{request}: {result:?}");
    assert_eq!(
        result.query.as_deref(),
        Some(r#"regex("\\u001B", field="command", flags="") | count(as="_count")"#)
    );
}

#[test]
fn english_equality_preserves_the_original_numeric_spelling() {
    for digits in ["118234567890123456789", "1e3", "-0.0100"] {
        for (condition, expected) in [
            (
                format!("equals {digits}"),
                format!(r#"account = "{digits}""#),
            ),
            (
                format!("is not {digits} excluding missing"),
                format!(r#"account = "*" | !(account = "{digits}")"#),
            ),
            (
                format!("differs from {digits} including missing"),
                format!(r#"(account != "*" OR !(account = "{digits}"))"#),
            ),
        ] {
            let result = generate(&format!("count events where account {condition}"));
            assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
            assert_eq!(
                result.query.unwrap(),
                format!(r#"{expected} | count(as="_count")"#)
            );
        }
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
