use cqlmatic::{app, contracts::*, environment::Pack};

fn check(query: &str, pack: Option<&Pack>) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context::default(),
        },
        pack,
    )
}

#[test]
fn adjacent_single_quotes_suggest_double_quoted_comparisons() {
    for (query, replacement) in [
        ("BadgeName:'sprig'", r#"BadgeName="sprig""#),
        (
            "eventClass:'garden'+BadgeName:'sprig'",
            r#"eventClass="garden" BadgeName="sprig""#,
        ),
    ] {
        let result = check(query, None);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| { d.code == "CQL_QUOTE" && d.message.contains(replacement) }),
            "{query}: {result:?}"
        );
        assert_eq!(check(replacement, None).outcome, Outcome::Ready);
    }
}

#[test]
fn plain_colon_terms_get_one_informational_note() {
    for (query, replacement) in [
        ("user:sprig", r#"user="sprig""#),
        ("rank:302", "rank=302"),
        ("(not user:sprig)", r#"not user="sprig""#),
    ] {
        let result = check(query, None);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        let notes: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_COLON_TEXT")
            .collect();
        assert_eq!(notes.len(), 1, "{query}: {result:?}");
        assert_eq!(notes[0].severity, Severity::Info);
        assert!(
            notes[0].message.contains(replacement),
            "{query}: {result:?}"
        );
    }
    for query in [
        "https://example.test/garden",
        "10:20",
        r"C:\garden\sprig",
        "fd00:1::a",
        r#""user:sprig""#,
        "session: opened",
    ] {
        let result = check(query, None);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_COLON_TEXT"),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn an_exact_field_in_the_selected_source_makes_the_note_blocking() {
    let pack: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    for query in [
        "#repo=example user:sprig | count()",
        "#repo=example | case { user:sprig; * }",
    ] {
        let result = check(query, Some(&pack));
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let notes: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_OPERATOR_TEXT" || d.code == "CQL_COLON_TEXT")
            .collect();
        assert_eq!(notes.len(), 1, "{query}: {result:?}");
        assert_eq!(notes[0].code, "CQL_OPERATOR_TEXT");
        assert_eq!(notes[0].severity, Severity::Warning);
        assert!(notes[0].message.contains(r#"user="sprig""#));
        assert!(result.grounding.missing.is_empty(), "{query}: {result:?}");
    }
    for query in [
        "#repo=other user:sprig | count()",
        "#repo=example User:sprig | count()",
        "#repo=example badge:sprig | count()",
    ] {
        let result = check(query, Some(&pack));
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_OPERATOR_TEXT"),
            "{query}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_COLON_TEXT"),
            "{query}: {result:?}"
        );
    }
}
