use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Outcome, Severity},
};
use proptest::prelude::*;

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

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(128) })]

    #[test]
    fn one_changed_bracket_is_invalid(
        shape in 0usize..8,
        value in 1u16..1000,
        index in any::<usize>(),
        added in proptest::option::of(prop::sample::select(vec!['(', ')', '[', ']', '{', '}'])),
    ) {
        // Fragments marked false hold literals or comments. The mutation stays outside them.
        let number = value.to_string();
        let parts: &[(&str, bool)] = match shape {
            0 => &[("(reef=", true), (&number, true), (" or dock=west)", true)],
            1 => &[("groupBy(reef, function=[count(), sum(depth)])", true)],
            2 => &[("table([reef, dock])", true)],
            3 => &[("case { reef=west | depth := 2; *; }", true)],
            4 => &[("join({reef=west | select(dock)}, field=dock, max=10)", true)],
            5 => &[("height := (depth + 1)", true)],
            6 => &[("reef=", true), (r#""west)}[""#, false), (" | count()", true)],
            _ => &[
                ("reef=", true), (r"/[)]\[/", false), (" ", true),
                ("/* }([ */", false), (" | count()", true), (" // ]{", false),
            ],
        };
        let mut query = String::new();
        let mut insertions = Vec::new();
        let mut removals = Vec::new();
        for (part, code) in parts {
            if *code {
                for (offset, ch) in part.char_indices() {
                    insertions.push(query.len() + offset);
                    if "()[]{}".contains(ch) {
                        removals.push(query.len() + offset);
                    }
                }
            }
            query.push_str(part);
        }
        if parts.last().is_some_and(|(_, code)| *code) {
            insertions.push(query.len());
        }
        let original = check(&query);
        prop_assert_eq!(original.outcome, Outcome::Ready, "{}: {:?}", query, original.diagnostics);
        if let Some(bracket) = added {
            query.insert(insertions[index % insertions.len()], bracket);
        } else {
            query.remove(removals[index % removals.len()]);
        }
        let result = check(&query);
        prop_assert_eq!(result.outcome, Outcome::Invalid, "{}: {:?}", query, result.diagnostics);
        prop_assert!(result.diagnostics.iter().any(|d| d.severity == Severity::Error
            && d.code == "CQL_SYNTAX" && d.message.contains("bracket")), "{}: {:?}", query, result.diagnostics);
    }
}
