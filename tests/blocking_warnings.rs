use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
};
use serde_json::json;

fn check_with(query: &str, pack: Option<&Pack>, require_observed: bool) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed,
                ..Context::default()
            },
        },
        pack,
    )
}

fn check(query: &str) -> Analysis {
    check_with(query, None, false)
}

/// A map with one source, `#type=synthetic`, that lists `user`.
fn pack() -> Pack {
    let source_id = cqlmatic::discovery::source_id(&Scope {
        type_: Some("synthetic".into()),
        ..Scope::default()
    });
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic-view".into(),
        },
        "2026-01-01T00:00:00Z".into(),
        PackData {
            sources: vec![
                json!({"id": source_id, "kind": "source", "name": "synthetic",
                "inventory_status": "observed-only", "selectors": {"type": "synthetic"},
                "evidence": {"observed": true}, "provenance_ids": ["prov:synthetic"]}),
            ],
            fields: vec![
                json!({"id": "env:field:synthetic:user", "source_id": source_id,
                "path": "user", "data_type": "string", "is_tag": false,
                "evidence_kind": "observed", "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic"]}),
            ],
            provenance: vec![json!({"id": "prov:synthetic", "source_type": "ngsiem-api",
                "canonical_source": "Synthetic measurement",
                "retrieved_at": "2026-01-01T00:00:00Z", "redaction_status": "none",
                "coverage_status": "complete"})],
            ..PackData::default()
        },
    )
    .unwrap()
}

/// One query with each blocking warning, and the same query fixed. The last two need the map.
const CASES: &[(&str, &str, &str)] = &[
    (
        "CQL_DROPPED_FIELD",
        "kind=a | select([user]) | host=*",
        "kind=a | select([user, host]) | host=*",
    ),
    (
        "CQL_UNEXPORTED_FIELD",
        "correlate(first: { kind=a }, second: { kind=b | select([@timestamp]) | user <=> first.user }, within=5m)",
        "correlate(first: { kind=a }, second: { kind=b | select([@timestamp, user]) | user <=> first.user }, within=5m)",
    ),
    (
        "CQL_SORT_HEAD",
        "kind=a | sort(score) | head(3)",
        "kind=a | sort(score, limit=3)",
    ),
    (
        "CQL_DEFAULT_ROW_LIMIT",
        "kind=a | sort(score) | count()",
        "kind=a | sort(score, limit=max) | count()",
    ),
    (
        "CQL_TAIL_WITHOUT_TIMESTAMP",
        "kind=a | select([user]) | tail(5)",
        "kind=a | select([user, @timestamp]) | tail(5)",
    ),
    (
        "CQL_JOIN_MAX",
        "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts]) | test(conn_ts >= dns_ts)",
        "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts], max=10) | test(conn_ts >= dns_ts)",
    ),
    (
        "CQL_MATCH_NROWS",
        r#"defineTable(name="events_b", query={kind=b | seen_at := @timestamp}, include=[key, seen_at]) | kind=a | match(table="events_b", field=key, column=key, include=[seen_at], strict=true) | test(seen_at >= @timestamp)"#,
        r#"defineTable(name="events_b", query={kind=b | seen_at := @timestamp}, include=[key, seen_at]) | kind=a | match(table="events_b", field=key, column=key, include=[seen_at], strict=true, nrows=10) | test(seen_at >= @timestamp)"#,
    ),
    (
        "CQL_CORRELATION_SEQUENCE_BY",
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, sequenceBy=user, within=5m)",
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, within=5m)",
    ),
    (
        "CQL_TIME_BUCKET_SERIES_LIMIT",
        "kind=conn | timeChart(series=src, span=1h, function=count())",
        "kind=conn | timeChart(series=src, span=1h, limit=500, function=count())",
    ),
    (
        "CQL_ALIAS_COLLISION",
        "stats([count(as=n), sum(points, as=n)])",
        "stats([count(as=n), sum(points, as=total)])",
    ),
    (
        "CQL_REGEX_PATH_ESCAPE",
        r"ImageFileName=/C:\Windows\system32/",
        r"ImageFileName=/C:\\Windows\\system32/",
    ),
    (
        "CQL_STRING_ESCAPE_CONTROL",
        r#"path="C:\temp""#,
        r#"path="C:\\temp""#,
    ),
    ("CQL_UNARY_PLUS", "x := +score", "x := score"),
    ("CQL_NEGATION_NO_EFFECT", "!lower(user)", "lower(user)"),
    (
        "CQL_SOURCE_DISCARDS_INPUT",
        r#"kind=a | createEvents(["x=1"])"#,
        r#"createEvents(["x=1"])"#,
    ),
    (
        "CQL_SYNTHETIC_FIELD_BEFORE_PARSE",
        r#"createEvents(["user=a"]) | user=a"#,
        r#"createEvents(["user=a"]) | kvParse() | user=a"#,
    ),
    (
        "CQL_SQL_STATEMENT",
        "SELECT user FROM demo",
        "select([user])",
    ),
    (
        "CQL_FIELD_EXISTS_TEXT",
        "#repo=alpha_repo #event_simpleName=Logon UserName exists",
        "#repo=alpha_repo #event_simpleName=Logon UserName=*",
    ),
    (
        "CQL_FIELD_COMPARE_LITERAL",
        r#"createEvents(["a=1 b=1","a=1 b=2","c=3"]) | kvParse() | a = b"#,
        r#"createEvents(["a=1 b=1","a=1 b=2","c=3"]) | kvParse() | test(a == b)"#,
    ),
    (
        "CQL_FILTER_GLUED_TEXT",
        r#"UserName="admin"i"#,
        r#"UserName="admin" i"#,
    ),
    (
        "CQL_BARE_FUNCTION_NAME",
        "kind=a | count",
        "kind=a | count()",
    ),
    (
        "CQL_BARE_COMMAND_WORD",
        "kind=a | limit 20",
        "kind=a | head(20)",
    ),
    ("CQL_EMPTY_STAGE", "| x=1 |", "x=1"),
    (
        "CQL_UNMAPPED_FIELD",
        "#type=synthetic | made_up=*",
        "#type=synthetic | user=*",
    ),
    (
        "CQL_UNMAPPED_SOURCE",
        "#type=unmapped | count()",
        "#type=synthetic | count()",
    ),
];

fn checked(code: &str, query: &str) -> Analysis {
    let mapped = code.starts_with("CQL_UNMAPPED_").then(pack);
    check_with(query, mapped.as_ref(), false)
}

fn warning_codes(result: &Analysis) -> Vec<&str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .map(|d| d.code.as_str())
        .collect()
}

#[test]
fn every_blocking_code_needs_a_fix_until_fixed_or_accepted() {
    let covered: Vec<_> = CASES.iter().map(|(code, _, _)| *code).collect();
    let expected: Vec<_> = app::BLOCKING_DEFECT_CODES
        .iter()
        .copied()
        .filter(|code| *code != "CQL_INVALID_ACCEPT")
        .collect();
    assert_eq!(covered, expected);
    for (code, bad, fixed) in CASES {
        let result = checked(code, bad);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{bad}: {result:?}");
        assert!(warning_codes(&result).contains(code), "{bad}: {result:?}");
        let last = result.diagnostics.last().unwrap();
        assert_eq!(
            (last.code.as_str(), &last.severity),
            ("CQL_ANSWER_REQUIRED", &Severity::Error),
            "{bad}"
        );
        assert_eq!(result.exit_code(false), 1, "{bad}");

        let result = checked(code, fixed);
        assert_eq!(result.outcome, Outcome::Ready, "{fixed}: {result:?}");
        assert_eq!(result.exit_code(true), 0, "{fixed}: {result:?}");

        let reason = "intended exactly as written here";
        let accepted = format!("{bad}\n// cqlmatic accept {code}: {reason}");
        let result = checked(code, &accepted);
        assert_eq!(result.outcome, Outcome::Ready, "{accepted}: {result:?}");
        assert!(warning_codes(&result).is_empty(), "{accepted}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == *code
                && d.severity == Severity::Info
                && d.message
                    .starts_with(&format!("Accepted in the query ({reason}): "))),
            "{accepted}: {result:?}"
        );
        assert_eq!(result.exit_code(true), 0, "{accepted}");
    }
}

#[test]
fn plus_in_an_expression_distinguishes_field_names_from_numeric_signs() {
    for (query, field) in [
        ("score := 3 | x := +score", "+score"),
        ("x := a ++b", "+b"),
        ("x := a * +b", "+b"),
        ("x := a *\n +#type", "+#type"),
        ("test(a == +b)", "+b"),
        ("x := +5m", "+5m"),
        ("x := lower(+b)", "+b"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let warnings: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_UNARY_PLUS")
            .collect();
        assert_eq!(warnings.len(), 1, "{query}: {result:?}");
        let span = warnings[0].span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], field);
        assert!(warnings[0].message.contains(field), "{result:?}");
    }
    for query in [
        "x := +(score)",
        "x := + score",
        r#"x := +"score""#,
        "x := +now()",
        "x := +a[0]",
        "x := a + + 1",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(result.diagnostics.iter().any(|d| d.code == "CQL_SYNTAX"));
    }
    for query in [
        "x := +1.25",
        "x := +.5",
        "x := +1.25e-4",
        "x := a+b",
        "x := a +b",
        "x := a + b",
        "x := a + 1",
        "x := a ++1",
        r#"score = "+score" | x := a+b // +score"#,
        "in(a, values=[+b, +1])",
        "default(field=a, value=+b)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNARY_PLUS")
        );
    }
}

#[test]
fn generation_withholds_a_query_that_needs_a_fix() {
    let generate = |type_: &str| {
        app::generate(
            serde_json::from_value(json!({"schema_version": 1, "input": {"mode": "plan",
                "plan": {"source": {"type": type_}, "steps": [{"op": "count", "as": "_count"}]}}}))
            .unwrap(),
            Some(&pack()),
        )
    };
    let result = generate("unmapped");
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert_eq!(result.query, None);
    assert_eq!(result.exit_code(false), 1);
    let result = generate("synthetic");
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(result.query.is_some());
    assert_eq!(result.exit_code(false), 0);
}

const SORT_HEAD: &str = "kind=a | sort(score) | head(3)";

/// The check of the sort-and-head query with `comment` on its own line.
fn commented(comment: &str) -> Analysis {
    check(&format!("{SORT_HEAD}\n{comment}"))
}

fn invalid_accepts(result: &Analysis) -> Vec<&str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_INVALID_ACCEPT")
        .inspect(|d| assert_eq!(d.severity, Severity::Warning))
        .map(|d| d.message.as_str())
        .collect()
}

fn unused_accepts(result: &Analysis) -> Vec<&str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_UNUSED_ACCEPT")
        .inspect(|d| assert_eq!(d.severity, Severity::Warning))
        .map(|d| d.message.as_str())
        .collect()
}

#[test]
fn an_accept_needs_a_blocking_code_and_a_real_reason_and_separates_invalid_from_redundant() {
    // Exactly eight non-space characters is enough; a different case still names the directive.
    for comment in [
        "// cqlmatic accept CQL_SORT_HEAD: abcd efgh",
        "//   CQLmatic ACCEPT  CQL_SORT_HEAD :any three will do",
    ] {
        let result = commented(comment);
        assert_eq!(result.outcome, Outcome::Ready, "{comment}: {result:?}");
        assert!(invalid_accepts(&result).is_empty());
        assert!(unused_accepts(&result).is_empty());
        assert_eq!(result.exit_code(false), 0, "{comment}");
        assert_eq!(result.exit_code(true), 0, "{comment}");
    }
    for (comment, problem) in [
        (
            "// cqlmatic accept CQL_SORT_HEAD any three will do",
            "Write it as // cqlmatic accept CODE: why the query is right (at least 8 non-space characters).",
        ),
        (
            "// cqlmatic accept: any three will do",
            "Write it as // cqlmatic accept CODE: why the query is right (at least 8 non-space characters).",
        ),
        (
            "// cqlmatic accept cql_sort_head: any three will do",
            "Write it as // cqlmatic accept CODE: why the query is right (at least 8 non-space characters).",
        ),
        (
            "// cqlmatic accept CQL_SORT_HEAD: reason",
            "The reason for accepting CQL_SORT_HEAD is too short",
        ),
        (
            "// cqlmatic accept CQL_SORT_HEAD: ok fine",
            "The reason for accepting CQL_SORT_HEAD is too short",
        ),
        (
            "// cqlmatic accept CQL_SORT_HEAD:   a b c d e f g  ",
            "The reason for accepting CQL_SORT_HEAD is too short",
        ),
        (
            "// cqlmatic accept CQL_SORT_HEAD:",
            "The reason for accepting CQL_SORT_HEAD is too short",
        ),
        (
            "// cqlmatic accept CQL_ARRAY_OUTPUT_REUSE: any three will do",
            "CQL_ARRAY_OUTPUT_REUSE is not a blocking warning code",
        ),
        (
            "// cqlmatic accept CQL_MADE_UP: any three will do",
            "CQL_MADE_UP is not a blocking warning code",
        ),
        (
            "// cqlmatic accept CQL_INVALID_ACCEPT: any three will do",
            "CQL_INVALID_ACCEPT is not a blocking warning code",
        ),
        (
            "// cqlmatic accept CQL_UNUSED_ACCEPT: any three will do",
            "CQL_UNUSED_ACCEPT is not a blocking warning code",
        ),
    ] {
        let result = commented(comment);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{comment}: {result:?}");
        assert!(
            warning_codes(&result).contains(&"CQL_SORT_HEAD"),
            "{comment}"
        );
        let messages = invalid_accepts(&result);
        assert_eq!(messages.len(), 1, "{comment}: {result:?}");
        assert!(
            messages[0].starts_with(problem),
            "{comment}: {}",
            messages[0]
        );
        assert!(messages[0].ends_with("Remove or fix this cqlmatic accept comment."));
        assert!(unused_accepts(&result).is_empty(), "{comment}: {result:?}");
        let span = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_INVALID_ACCEPT")
            .and_then(|d| d.span.as_deref())
            .unwrap();
        assert_eq!((span.line, span.column), (2, 1), "{comment}");
        assert_eq!(result.exit_code(false), 1);
    }

    // The first accept answers the warning; a second for the same code blocks as invalid.
    let result = commented(
        "// cqlmatic accept CQL_SORT_HEAD: any three will do\n// cqlmatic accept CQL_SORT_HEAD: said twice by mistake",
    );
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert_eq!(warning_codes(&result), ["CQL_INVALID_ACCEPT"]);
    assert!(
        invalid_accepts(&result)[0]
            .starts_with("This repeats an earlier accept for CQL_SORT_HEAD.")
    );
    assert!(unused_accepts(&result).is_empty());

    // Duplicate accepts on a clean query also remain blocking.
    let duplicate_clean = check(
        "kind=a | count()\n// cqlmatic accept CQL_SORT_HEAD: already reviewed\n// cqlmatic accept CQL_SORT_HEAD: repeated a second time",
    );
    assert_eq!(
        duplicate_clean.outcome,
        Outcome::NeedsFix,
        "{duplicate_clean:?}"
    );
    assert!(
        warning_codes(&duplicate_clean).contains(&"CQL_INVALID_ACCEPT"),
        "{duplicate_clean:?}"
    );
    assert!(
        invalid_accepts(&duplicate_clean)[0]
            .starts_with("This repeats an earlier accept for CQL_SORT_HEAD.")
    );
    assert_eq!(duplicate_clean.exit_code(false), 1);

    // A short reason (including literal 6-char `reason` or 7 non-space chars) still blocks even
    // when the underlying query itself is clean.
    for short in [
        "// cqlmatic accept CQL_UNMAPPED_FIELD: reason",
        "// cqlmatic accept CQL_UNMAPPED_FIELD: abcdefg",
        "// cqlmatic accept CQL_UNMAPPED_FIELD:   a b c d e f g   ",
    ] {
        let result = check(&format!("kind=a | count()\n{short}"));
        assert_eq!(result.outcome, Outcome::NeedsFix, "{short}: {result:?}");
        assert_eq!(warning_codes(&result), ["CQL_INVALID_ACCEPT"], "{short}");
        assert!(
            invalid_accepts(&result)[0]
                .starts_with("The reason for accepting CQL_UNMAPPED_FIELD is too short"),
            "{short}: {result:?}"
        );
        assert!(unused_accepts(&result).is_empty(), "{short}");
        assert_eq!(result.exit_code(false), 1, "{short}");
    }

    // A valid accept with no matching warning is a non-blocking advisory: the query stays ready,
    // normal exit is 0, --fail-on-warning exits 1, and the message explains the redundancy.
    for redundant in [
        "kind=a | count() // cqlmatic accept CQL_SORT_HEAD: already reviewed",
        "kind=a | count()\n// cqlmatic accept CQL_UNMAPPED_FIELD: abcd efgh",
        "kind=a | sort(score)\n// cqlmatic accept CQL_DEFAULT_ROW_LIMIT: already reviewed",
    ] {
        let result = check(redundant);
        assert_eq!(result.outcome, Outcome::Ready, "{redundant}: {result:?}");
        assert_eq!(warning_codes(&result), ["CQL_UNUSED_ACCEPT"], "{redundant}");
        assert!(invalid_accepts(&result).is_empty(), "{redundant}");
        let messages = unused_accepts(&result);
        assert_eq!(messages.len(), 1, "{redundant}: {result:?}");
        assert!(
            messages[0].contains("warning applies to this query, so there is nothing to accept.")
                && messages[0].contains("redundant"),
            "{redundant}: {}",
            messages[0]
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_ANSWER_REQUIRED"),
            "{redundant}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !app::is_unanswered_blocking(d)),
            "{redundant}: {result:?}"
        );
        assert_eq!(result.exit_code(false), 0, "{redundant}");
        assert_eq!(result.exit_code(true), 1, "{redundant}");
    }

    // A still-needed accept paired with a redundant valid accept keeps the query ready while
    // warning on the redundant directive.
    let mixed_ready = commented(
        "// cqlmatic accept CQL_SORT_HEAD: any three will do\n// cqlmatic accept CQL_DEFAULT_ROW_LIMIT: already reviewed",
    );
    assert_eq!(mixed_ready.outcome, Outcome::Ready, "{mixed_ready:?}");
    assert_eq!(warning_codes(&mixed_ready), ["CQL_UNUSED_ACCEPT"]);
    assert!(
        mixed_ready
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_SORT_HEAD" && app::is_accepted_blocking(d))
    );
    assert_eq!(mixed_ready.exit_code(false), 0);
    assert_eq!(mixed_ready.exit_code(true), 1);

    // A redundant valid accept does not hide another unaccepted blocking defect.
    let mixed_blocked = commented("// cqlmatic accept CQL_DEFAULT_ROW_LIMIT: already reviewed");
    assert_eq!(
        mixed_blocked.outcome,
        Outcome::NeedsFix,
        "{mixed_blocked:?}"
    );
    assert_eq!(
        warning_codes(&mixed_blocked),
        ["CQL_SORT_HEAD", "CQL_UNUSED_ACCEPT"]
    );
    assert_eq!(
        mixed_blocked
            .diagnostics
            .iter()
            .filter(|d| app::is_unanswered_blocking(d))
            .map(|d| d.code.as_str())
            .collect::<Vec<_>>(),
        ["CQL_SORT_HEAD"]
    );
    assert_eq!(mixed_blocked.exit_code(false), 1);

    // Other comments, including ones that mention CQLmatic, are not directives.
    for comment in [
        "// cqlmatic checked this query",
        "// accept CQL_SORT_HEAD: any three will do",
        "// cqlmatic accepted CQL_SORT_HEAD: any three will do",
    ] {
        let result = check(&format!("kind=a | count()\n{comment}"));
        assert_eq!(result.outcome, Outcome::Ready, "{comment}: {result:?}");
    }
}

#[test]
fn resolved_field_evidence_turns_repeated_valid_accept_into_non_blocking_advisory() {
    let source_id = cqlmatic::discovery::source_id(&Scope {
        type_: Some("synthetic".into()),
        ..Scope::default()
    });
    let with_extra = Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic-view".into(),
        },
        "2026-01-01T00:00:00Z".into(),
        PackData {
            sources: vec![
                json!({"id": source_id, "kind": "source", "name": "synthetic",
                "inventory_status": "observed-only", "selectors": {"type": "synthetic"},
                "evidence": {"observed": true}, "provenance_ids": ["prov:synthetic"]}),
            ],
            fields: vec![
                json!({"id": "env:field:synthetic:user", "source_id": source_id,
                    "path": "user", "data_type": "string", "is_tag": false,
                    "evidence_kind": "observed", "coverage": {"observed": true},
                    "provenance_ids": ["prov:synthetic"]}),
                json!({"id": "env:field:synthetic:extra", "source_id": source_id,
                    "path": "extra", "data_type": "string", "is_tag": false,
                    "evidence_kind": "observed", "coverage": {"observed": true},
                    "provenance_ids": ["prov:synthetic"]}),
            ],
            provenance: vec![json!({"id": "prov:synthetic", "source_type": "ngsiem-api",
                "canonical_source": "Synthetic measurement",
                "retrieved_at": "2026-01-01T00:00:00Z", "redaction_status": "none",
                "coverage_status": "complete"})],
            ..PackData::default()
        },
    )
    .unwrap();
    let base_pack = pack();
    let query = "#type=synthetic | extra=* | count()\n// cqlmatic accept CQL_UNMAPPED_FIELD: already reviewed";

    // Before `extra` is mapped, the directive is needed and accepts CQL_UNMAPPED_FIELD cleanly.
    let before = check_with(query, Some(&base_pack), false);
    assert_eq!(before.outcome, Outcome::Ready, "{before:?}");
    assert!(warning_codes(&before).is_empty(), "{before:?}");
    assert!(
        before
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNMAPPED_FIELD" && app::is_accepted_blocking(d)),
        "{before:?}"
    );
    assert_eq!(before.exit_code(false), 0);
    assert_eq!(before.exit_code(true), 0);

    // Once `extra` is observed in the map, re-checking the exact same query stays ready with a
    // non-blocking CQL_UNUSED_ACCEPT advisory instead of blocking.
    let after = check_with(query, Some(&with_extra), false);
    assert_eq!(after.outcome, Outcome::Ready, "{after:?}");
    assert_eq!(warning_codes(&after), ["CQL_UNUSED_ACCEPT"], "{after:?}");
    assert!(
        unused_accepts(&after)[0].starts_with("No blocking CQL_UNMAPPED_FIELD warning applies"),
        "{after:?}"
    );
    assert_eq!(after.exit_code(false), 0);
    assert_eq!(after.exit_code(true), 1);

    // While another field remains unmapped, the same directive stays needed rather than redundant.
    let partial = check_with(
        "#type=synthetic | extra=* still_missing=* | count()\n// cqlmatic accept CQL_UNMAPPED_FIELD: already reviewed",
        Some(&with_extra),
        false,
    );
    assert_eq!(partial.outcome, Outcome::Ready, "{partial:?}");
    assert!(warning_codes(&partial).is_empty(), "{partial:?}");
    assert!(
        partial
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNMAPPED_FIELD" && app::is_accepted_blocking(d)),
        "{partial:?}"
    );
    assert_eq!(partial.exit_code(true), 0);
}

#[test]
fn only_a_line_comment_can_accept_a_warning() {
    let directive = "// cqlmatic accept CQL_SORT_HEAD: hidden inside a literal";
    for query in [
        format!(r#"kind=a | note := "{directive}" | sort(score) | head(3)"#),
        format!("kind=a | note := \"x\n{directive}\" | sort(score) | head(3)"),
        format!(r#"kind=a | regex("{directive}", field=message) | sort(score) | head(3)"#),
        format!("kind=a | sort(score) | head(3) /* {directive} */"),
        format!("kind=a | sort(score) | head(3) /*\n{directive}\n*/"),
        "kind=a foo//cqlmatic accept CQL_SORT_HEAD: intended exactly as written | sort(score) | head(3)".into(),
        r#"kind=a x="a"foo//cqlmatic accept CQL_SORT_HEAD: intended glued literal | sort(score) | head(3)"#.into(),
    ] {
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            warning_codes(&result).contains(&"CQL_SORT_HEAD"),
            "{query}: {result:?}"
        );
    }
    // A line comment inside a subquery is still a comment of the query.
    let nested =
        format!("kind=a | join({{kind=b {directive}\n}}, field=k) | sort(score) | head(3)");
    let result = check(&nested);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
}

#[test]
fn an_accept_cannot_answer_missing_context_or_a_rejected_query() {
    let accept = "// cqlmatic accept CQL_UNMAPPED_SOURCE: a new source not mapped yet";
    // Strict grounding still needs the missing field evidence.
    let strict = check_with(
        &format!("#type=unmapped | made_up=* | count()\n{accept}"),
        Some(&pack()),
        true,
    );
    assert_eq!(strict.outcome, Outcome::NeedsContext, "{strict:?}");
    assert!(!strict.grounding.missing.is_empty());
    assert!(
        strict
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNMAPPED_SOURCE" && d.severity == Severity::Info)
    );
    assert_eq!(strict.exit_code(false), 1);

    let accept = "// cqlmatic accept CQL_SORT_HEAD: any three will do";
    let invalid = check(&format!(
        "kind=a | head(limit=0) | sort(score) | head(3)\n{accept}"
    ));
    assert_eq!(invalid.outcome, Outcome::Invalid, "{invalid:?}");
    let unsupported = check(&format!("kind=a | count() = 5\n{accept}"));
    assert_eq!(unsupported.outcome, Outcome::Unsupported, "{unsupported:?}");
    for result in [&invalid, &unsupported] {
        assert_eq!(result.exit_code(false), 1);
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_ANSWER_REQUIRED")
        );
    }
}

#[test]
fn caveat_warnings_keep_a_query_ready() {
    for (query, code) in [
        (
            r#"array:eval("v[]",function={v:=v*v})"#,
            "CQL_ARRAY_OUTPUT_REUSE",
        ),
        (
            r#"correlate(A:{true},B:{@timestamp <=> A.@timestamp},sequence=true,within=1m,aggregation=[N:{count()} after:"B" before:"A"])"#,
            "CQL_TIME_WINDOW_RUNTIME",
        ),
        (
            "kind=a | percentile(k, percentiles=[50])",
            "CQL_APPROXIMATE_PERCENTILE",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            warning_codes(&result).contains(&code),
            "{query}: {result:?}"
        );
        assert_eq!(result.exit_code(false), 0);
        assert_eq!(result.exit_code(true), 1);
    }
}
