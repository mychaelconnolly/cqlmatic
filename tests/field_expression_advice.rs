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

fn expect(query: &str, outcome: Outcome, code: &str) -> String {
    let result = check(query);
    assert_eq!(result.outcome, outcome, "{query}: {:?}", result.diagnostics);
    let messages: Vec<_> = result
        .diagnostics
        .into_iter()
        .filter(|d| d.code == code && d.severity == Severity::Warning)
        .map(|d| d.message)
        .collect();
    assert_eq!(messages.len(), 1, "{query}: {messages:?}");
    messages.into_iter().next().unwrap()
}

fn quiet(query: &str, code: &str) {
    let result = check(query);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{query}: {:?}",
        result.diagnostics
    );
    assert!(
        !result.diagnostics.iter().any(|d| d.code == code),
        "{query}: {:?}",
        result.diagnostics
    );
}

#[test]
fn truth_operands_in_comparisons_need_explicit_grouping() {
    for (query, hint, fixed) in [
        ("test(!a == 5)", "a != 5", "test(a != 5)"),
        ("test(!a != b)", "a == b", "test(a == b)"),
        ("test(a == !b)", "a != b", "test(a != b)"),
        ("test(!a < 5)", "!(a < 5)", "test(!(a < 5))"),
        (
            r#"test(!s == "abc")"#,
            r#"s != "abc""#,
            r#"test(s != "abc")"#,
        ),
        (
            "test(!length(s) == 3)",
            "length(s) != 3",
            "test(length(s) != 3)",
        ),
        (
            "x := !coalesce([a, 0]) == 7",
            "coalesce([a, 0]) != 7",
            "x := coalesce([a, 0]) != 7",
        ),
        (
            "test(a < b < c)",
            "test(a < b) | test(b < c)",
            "test(a < b) | test(b < c)",
        ),
        (
            "x := if(a < b < c, then=1, else=0)",
            "if(a < b, then=(b < c), else=false)",
            "x := if(if(a < b, then=(b < c), else=false), then=1, else=0)",
        ),
        (
            "test(a == b == c)",
            "compare the Boolean result with a flag field",
            "test((a == b) == c)",
        ),
        (
            "test((a == b) == 3)",
            "compares the result",
            "test(a == b == true)",
        ),
        (
            "test(true == a < c)",
            "compares the result",
            "test(true == (a < c))",
        ),
        (
            "test(!a + 1 == 2)",
            "Arithmetic takes numbers",
            "test(if(!a, then=1, else=0) + 1 == 2)",
        ),
        (
            "case { test(!a == b) | x := 1; * }",
            "a != b",
            "case { test(a != b) | x := 1; * }",
        ),
        ("eval(x = !a == 5)", "a != 5", "eval(x = a != 5)"),
        (
            "x := coalesce([!a == 5, false])",
            "a != 5",
            "x := coalesce([a != 5, false])",
        ),
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_TRUTH_OPERAND");
        assert!(message.contains(hint), "{query}: {message}");
        quiet(fixed, "CQL_TRUTH_OPERAND");
    }
    for query in [
        "!a=b",
        "test(!t)",
        "test(!a)",
        "test(!t == true)",
        "test(!a == false)",
        r#"test(!t == "true")"#,
        r#"test(!t == "false")"#,
        "test((!t) == f)",
        "test(t == (!f))",
        "test(!a == !b)",
        "test(-a == b)",
        "test(a == b == true)",
        "test((a < c) == t)",
        "test(a < c != false)",
        "test(!a == getField(b))",
    ] {
        quiet(query, "CQL_TRUTH_OPERAND");
    }
    let message = expect(
        "test(!a == math:abs(b))",
        Outcome::NeedsFix,
        "CQL_TRUTH_OPERAND",
    );
    assert!(message.contains("a != math:abs(b)"), "{message}");
    quiet("test(a != math:abs(b))", "CQL_TRUTH_OPERAND");
}

#[test]
fn expression_order_compares_numbers_only() {
    for (query, hint, fixed) in [
        (
            r#"test(d >= "2025-01-01")"#,
            "1735689600000",
            r#"parseTimestamp("yyyy-MM-dd", field=d, as=dateMillis, timezone="UTC") | test(dateMillis >= 1735689600000)"#,
        ),
        (
            r#"x := "2025-01-01T10:00:00Z" < d"#,
            "1735725600000",
            "x := 1735725600000 < d",
        ),
        (
            r#"test(v >= "1.2.3")"#,
            "splitString()",
            r#"test(v == "1.2.3")"#,
        ),
        (
            r#"test(ip > "10.0.0.0")"#,
            "type=string",
            "sort(ip, type=string)",
        ),
        (r#"test(a > " 5")"#, "write 5", "test(a > 5)"),
        (r#"test(a > "1,000")"#, "write 1000", "test(a > 1000)"),
        (r#"test(a > "1_000")"#, "write 1000", "test(a > 1000)"),
        (r#"test(a > "5%")"#, "0.05", "test(a > 0.05)"),
        (r#"test(a > "5MB")"#, "5000000", "test(a > 5000000)"),
        (r#"test(a > "5s")"#, "5000", "test(a > 5000)"),
        (
            r#"test(lower(s) < "b")"#,
            "Use == or !=",
            r#"test(lower(s) == "b")"#,
        ),
        (
            r#"x := if(!(d > "2025-01-01"), then=1, else=2)"#,
            "1735689600000",
            "x := if(!(d > 1735689600000), then=1, else=2)",
        ),
        (
            r#"eval(x = d > "")"#,
            "take numbers",
            r#"eval(x = d != "")"#,
        ),
        (
            r#"x := coalesce([d > "abc", false])"#,
            "take numbers",
            r#"x := coalesce([d != "abc", false])"#,
        ),
        (
            r#"case { test(d > "abc") | x := 1; * }"#,
            "take numbers",
            r#"case { test(d != "abc") | x := 1; * }"#,
        ),
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_TEXT_ORDER");
        assert!(message.contains(hint), "{query}: {message}");
        quiet(fixed, "CQL_TEXT_ORDER");
    }
    for number in [
        "5", "5.0", "5.", ".5", "05", "+5", "-5", "1e3", "1E3", "1e-3", "1e+3", "Infinity", "1e400",
    ] {
        quiet(&format!(r#"test(a > "{number}")"#), "CQL_TEXT_ORDER");
    }
    for query in [
        r#"test(a == "abc")"#,
        r#"test(a != "abc")"#,
        "test(s < u)",
        r#"a > " 5""#,
    ] {
        quiet(query, "CQL_TEXT_ORDER");
    }
}

#[test]
fn copy_event_reports_doubled_counts_in_a_search() {
    let result = check(r#"copyEvent("example-parser")"#);
    assert_eq!(result.outcome, Outcome::Unsupported);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNSUPPORTED_FUNCTION"
                && d.message.contains("returns every event twice")
                && d.message.contains("counts double")
                && d.message.contains("meant for a parser")),
        "{result:?}"
    );
}

#[test]
fn nonnumeric_arithmetic_is_blocking_and_text_join_uses_its_own_fields() {
    let message = expect(
        r#"full := user + "@" + domain | groupBy(full, limit=max)"#,
        Outcome::NeedsFix,
        "CQL_TEXT_ARITHMETIC",
    );
    assert!(
        message.contains(r#"format("%s@%s", field=[user, domain])"#),
        "{message}"
    );
    let message = expect(
        r#"full := "20%" + label"#,
        Outcome::NeedsFix,
        "CQL_TEXT_ARITHMETIC",
    );
    assert!(
        message.contains(r#"format("20%%%s", field=[label])"#),
        "{message}"
    );
    for query in [r#"x := count_value * "na""#, r#"x := "na" / count_value"#] {
        expect(query, Outcome::NeedsFix, "CQL_TEXT_ARITHMETIC");
    }
    for query in [
        r#"x := count_value + "1.5""#,
        "x := count_value + 1",
        r#"x := format("%s@%s", field=[user, domain])"#,
    ] {
        quiet(query, "CQL_TEXT_ARITHMETIC");
    }
}

#[test]
fn a_quoted_field_in_a_constant_test_is_blocking() {
    for query in [
        r#"test("event.action" == "deny")"#,
        r#"test("event.action" != "deny")"#,
        r#"test("bytes" > 1000)"#,
        r#"test("bytes" == "bytes")"#,
    ] {
        expect(query, Outcome::NeedsFix, "CQL_CONSTANT_TEST");
    }
    for query in [
        r#"test(event.action == "deny")"#,
        r#"test("event.action" == observed_label)"#,
        r#"test(event.action == "event.action")"#,
    ] {
        quiet(query, "CQL_CONSTANT_TEST");
    }
}

#[test]
fn fixed_comparisons_warn_in_nested_expressions() {
    for (query, fixed) in [
        (
            r#"x := if("status" == "ok", then=1, else=0)"#,
            r#"x := if(status == "ok", then=1, else=0)"#,
        ),
        (
            "case { test(1 < 2) | x := 1; * }",
            "case { test(rank < 2) | x := 1; * }",
        ),
        (r#"x := !("status" == "ok")"#, r#"x := !(status == "ok")"#),
        (
            "x := coalesce([true == false, flag])",
            "x := coalesce([flag == false, fallback])",
        ),
        (
            r#"eval(x = "region" == "east")"#,
            r#"eval(x = region == "east")"#,
        ),
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_CONSTANT_TEST");
        assert!(
            message.contains("same result for every event"),
            "{query}: {message}"
        );
        quiet(fixed, "CQL_CONSTANT_TEST");
    }
    for query in ["test(true)", "x := 1", "x := if(true, then=1, else=0)"] {
        quiet(query, "CQL_CONSTANT_TEST");
    }
}

#[test]
fn quoted_text_arguments_warn_when_fixed_or_when_the_subject_is_a_known_field() {
    for (query, field, fixed) in [
        (
            r#"text:contains(string="message", substring="alert")"#,
            "message",
            r#"text:contains(string=message, substring="alert")"#,
        ),
        (
            r#"text:startsWith(string="message", substring="a")"#,
            "message",
            r#"text:startsWith(string=message, substring="a")"#,
        ),
        (
            r#"text:endsWith(string="message", substring="z")"#,
            "message",
            r#"text:endsWith(string=message, substring="z")"#,
        ),
        (
            r#"x := text:length("message")"#,
            "message",
            "x := text:length(message)",
        ),
        (
            r#"x := text:trim("message")"#,
            "message",
            "x := text:trim(message)",
        ),
        (
            r#"x := text:substring("message", begin=0, end=3)"#,
            "message",
            "x := text:substring(message, begin=0, end=3)",
        ),
        (
            r#"x := text:positionOf("message", character="a")"#,
            "message",
            r#"x := text:positionOf(message, character="a")"#,
        ),
        (
            r#"x := text:editDistance("message", reference="alert", maxDistance=9)"#,
            "message",
            r#"x := text:editDistance(message, reference="alert", maxDistance=9)"#,
        ),
        (
            r#"text:editDistanceAsArray("message", references=["alert", "ok"], maxDistance=9)"#,
            "message",
            r#"text:editDistanceAsArray(message, references=["alert", "ok"], maxDistance=9)"#,
        ),
        (
            r#"message := "data" | text:contains("message", substring=needle)"#,
            "message",
            r#"message := "data" | text:contains(message, substring=needle)"#,
        ),
        (
            r#"x := length(message) | text:contains("message", substring=needle)"#,
            "message",
            r#"x := length(message) | text:contains(message, substring=needle)"#,
        ),
        (
            r#"x := length(message) | y := text:substring("message", begin=start)"#,
            "message",
            "x := length(message) | y := text:substring(message, begin=start)",
        ),
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_CONSTANT_TEST");
        assert!(
            message.contains(&format!("write {field} without quotes")),
            "{query}: {message}"
        );
        quiet(fixed, "CQL_CONSTANT_TEST");
    }
    let message = expect(
        r#"x := text:length("error-message")"#,
        Outcome::NeedsFix,
        "CQL_CONSTANT_TEST",
    );
    assert!(
        message.contains(r#"getField("error-message")"#),
        "{message}"
    );
    quiet(
        r#"x := text:length(getField("error-message"))"#,
        "CQL_CONSTANT_TEST",
    );
    for query in [
        r#"text:contains(string="one,two", substring=label)"#,
        r#"text:contains(string=lower("message"), substring="alert")"#,
        r#"text:positionOf(message, character="delimiter")"#,
        r#"length("message") | lower("message") | upper("message") | round("n")"#,
        r#"concat(["a","b"]) | format("%s", field=["a"]) | regex("ok", field="message")"#,
    ] {
        quiet(query, "CQL_CONSTANT_TEST");
    }
}

#[test]
fn coalesce_reports_literals_that_preempt_field_reads() {
    for (query, hint, fixed) in [
        (
            r#"x := coalesce(["primary", backup])"#,
            "write primary without quotes",
            "x := coalesce([primary, backup])",
        ),
        (
            r#"x := coalesce([missing, "fallback", backup])"#,
            "if no earlier item supplies one",
            r#"x := coalesce([missing, backup, "fallback"])"#,
        ),
        (
            r#"x := coalesce("primary", "backup")"#,
            "later items are never used",
            "x := coalesce(primary, backup)",
        ),
        (
            r#"x := coalesce("primary")"#,
            "for every event",
            "x := coalesce(primary)",
        ),
        (
            r#"x := coalesce(["", primary], ignoreEmpty=false)"#,
            "later items are never used",
            r#"x := coalesce([primary, ""], ignoreEmpty=false)"#,
        ),
        (
            "x := coalesce([0, primary])",
            "reads 0 as a fixed value",
            "x := coalesce([primary, 0])",
        ),
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_COALESCE_TEXT");
        assert!(message.contains(hint), "{query}: {message}");
        quiet(fixed, "CQL_COALESCE_TEXT");
    }
    quiet(r#"x := coalesce(["", primary])"#, "CQL_COALESCE_TEXT");
}

#[test]
fn dynamic_field_diagnostic_explains_name_indirection() {
    let message = expect("x := getField(key)", Outcome::Ready, "CQL_DYNAMIC_FIELD");
    assert_eq!(
        message,
        "getField(key) reads the field whose name is stored in key. To read key itself, write key."
    );
    quiet("x := key", "CQL_DYNAMIC_FIELD");
    quiet(r#"x := getField("key")"#, "CQL_DYNAMIC_FIELD");
}

#[test]
fn concat_separator_advice_preserves_quoted_field_names() {
    for query in [
        r#"concat([user, "/", domain])"#,
        r#"concat([user, "@", domain])"#,
    ] {
        expect(query, Outcome::NeedsFix, "CQL_CONCAT_SEPARATOR");
    }
    for query in [r#"concat(["user", "domain"])"#, r#"concat([user, domain])"#] {
        quiet(query, "CQL_CONCAT_SEPARATOR");
    }
}

#[test]
fn a_path_splits_at_one_backslash() {
    let form = r#"by="\\\\"."#;
    for query in [
        r#"splitString(field=ImageFileName, by="\\\\\\\\", index=-1, as=name)"#,
        r#"name := splitString(ImageFileName, by="\\\\\\\\", index=-1)"#,
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_SPLIT_SEPARATOR");
        assert!(message.contains(form), "{message}");
    }
    // The raw text of a JSON event has two, and so can a value that the query took from it.
    for query in [
        r#"splitString(field=ImageFileName, by="\\\\", index=-1, as=name)"#,
        r#"splitString(by="\\\\\\\\", index=-1, as=name)"#,
        r#"splitString(field=@rawstring, by="\\\\\\\\", index=-1, as=name)"#,
        r#"regex("path=(?<path>.*)") | splitString(field=path, by="\\\\\\\\", index=-1, as=name)"#,
    ] {
        quiet(query, "CQL_SPLIT_SEPARATOR");
    }
    let result = check(r#"splitString(field=ImageFileName, by="\\", index=-1, as=name)"#);
    let found = |d: &&Diagnostic| d.code == "CQL_REGEX_SYNTAX" && d.severity == Severity::Error;
    let error = result.diagnostics.iter().find(found).unwrap();
    assert!(error.message.contains(r#"in the quotes: "\\\\"."#));
}

#[test]
fn split_separator_metacharacters_need_escaping() {
    for token in ['.', '|', '^', '$'] {
        let query = format!(r#"splitString(field=ip, by="{token}", as=octet)"#);
        let message = expect(&query, Outcome::NeedsFix, "CQL_SPLIT_SEPARATOR");
        let escaped = format!(r#""\\{token}""#);
        assert!(message.contains(&escaped), "{message}");
        quiet(
            &query.replace(&format!(r#""{token}""#), &escaped),
            "CQL_SPLIT_SEPARATOR",
        );
    }
    for query in [
        r#"octet := splitString(field=ip, by=".", index=0)"#,
        r#"splitString(ip, by="|", index=1)"#,
    ] {
        expect(query, Outcome::NeedsFix, "CQL_SPLIT_SEPARATOR");
    }
    for query in [r#"splitString(ip, by="[.]")"#, r#"splitString(ip, by=",")"#] {
        quiet(query, "CQL_SPLIT_SEPARATOR");
    }
    expect(
        r#"replace(".", with="*", field=host)"#,
        Outcome::Ready,
        "CQL_REPLACE_PATTERN",
    );
    quiet(
        r#"replace("\\.", with="*", field=host)"#,
        "CQL_REPLACE_PATTERN",
    );
}

#[test]
fn timestamp_comparisons_identify_seconds_without_blocking_short_offsets() {
    for query in [
        "@timestamp > 1735084800",
        "@timestamp <= 1735084800",
        "test(@timestamp > 1735084800)",
        "test(1735084800 <= @timestamp)",
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_TIMESTAMP_SECONDS");
        assert!(message.contains("1735084800000"), "{message}");
    }
    for query in [
        "@timestamp >= 1735084800000",
        "@timestamp > 999999999",
        "@timestamp > 1735084800000000000",
        "test(@timestamp > 18446744073709551615)",
        "test(@timestamp > 1735084800000)",
        "test(bytes > 1735084800)",
    ] {
        quiet(query, "CQL_TIMESTAMP_SECONDS");
    }
    let message = expect(
        "test(@timestamp > now() - 3600)",
        Outcome::Ready,
        "CQL_SHORT_TIME_OFFSET",
    );
    assert!(message.contains("3600000"), "{message}");
    quiet(
        "test(@timestamp > now() - 3600000)",
        "CQL_SHORT_TIME_OFFSET",
    );
}

#[test]
fn discarded_lower_output_is_reported_only_when_the_input_is_read_later() {
    for query in [
        "lower(UserName) | groupBy(UserName, limit=max)",
        r#"lower(UserName) | UserName="bob" | count()"#,
        "lower(UserName) | table([UserName], limit=max)",
        "lower(UserName) | select(UserName)",
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_UNUSED_LOWER");
        assert!(message.contains("UserName := lower(UserName)"), "{message}");
    }
    for query in [
        "lower(UserName) | groupBy(_lower, limit=max)",
        "lower(UserName, as=user) | groupBy(user, limit=max)",
        "lower(UserName) | groupBy(UserName, function=count(_lower), limit=max)",
        "lower(UserName) | groupBy(UserName, function={_lower=* | count()}, limit=max)",
        "lower(UserName) | UserName=* | select([UserName, _lower])",
        r#"lower(UserName) | UserName=* | select(["_lowe?", UserName])"#,
        "lower(UserName) | UserName=*",
        "lower(UserName) | groupBy(host, limit=max)",
        "lower(UserName) | UserName=* | test(getField(name) == \"bob\") | count()",
    ] {
        quiet(query, "CQL_UNUSED_LOWER");
    }
}

#[test]
fn numeric_weekday_output_can_be_mistaken_for_a_name() {
    for (query, day) in [
        (r#"time:dayOfWeek(as=day) | day = "Monday""#, 1),
        (r#"day := time:dayOfWeek(@timestamp) | day != "Sunday""#, 7),
        (
            r#"day := time:dayOfWeek(@timestamp) | kind=* | in(day, values=["friday"])"#,
            5,
        ),
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_WEEKDAY_NAME");
        assert!(message.contains(&format!("Use {day} here")), "{message}");
    }
    for query in [
        "time:dayOfWeek(as=day) | day = 1",
        r#"time:dayOfWeekName(as=day) | day = "Monday""#,
        r#"time:dayOfWeek(as=day) | previous_day = "Monday""#,
    ] {
        quiet(query, "CQL_WEEKDAY_NAME");
    }
}

#[test]
fn a_quoted_test_field_with_punctuation_uses_get_field() {
    for (query, field) in [
        (r#"test("user-name" == "bob")"#, "user-name"),
        (r#"test("user name" != "bob")"#, "user name"),
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_CONSTANT_TEST");
        assert!(message.contains("fixed texts"), "{message}");
        assert!(
            message.contains(&format!(r#"getField("{field}")"#)),
            "{message}"
        );
        assert!(!message.contains("write bob"), "{message}");
    }
    quiet(
        r#"test(getField("user-name") == "bob")"#,
        "CQL_CONSTANT_TEST",
    );
}

#[test]
fn arithmetic_diagnostics_locate_the_expression() {
    for (query, expression, column) in [
        (
            "example=* |\n  full := name + \"@\" + domain",
            "name + \"@\" + domain",
            11,
        ),
        (
            "example=* |\n  eval(full=bytes * \"na\")",
            "bytes * \"na\"",
            13,
        ),
    ] {
        let result = check(query);
        let span = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_TEXT_ARITHMETIC")
            .and_then(|d| d.span.as_ref())
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics));
        assert_eq!((span.line, span.column), (2, column), "{query}: {span:?}");
        assert_eq!(
            query[span.start..span.end].trim_end(),
            expression,
            "{query}: {span:?}"
        );
    }
}

#[test]
fn lowercase_advice_allows_reads_that_the_checker_cannot_resolve() {
    for query in [
        r#"lower(h) | h="bob" | mystery(_lower, as=r) | select([r])"#,
        r#"lower(h) | h="bob" | r := mystery(_lower) | select([r])"#,
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Unsupported,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNUSED_LOWER"),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn free_text_may_read_the_lowercase_output() {
    for query in [
        r#"lower(h) | h="bob" | /text/ | select([aid])"#,
        r#"lower(h) | h="bob" | "text" | select([aid])"#,
    ] {
        quiet(query, "CQL_UNUSED_LOWER");
    }
}

#[test]
fn a_parameter_may_name_the_lowercase_output() {
    let result =
        check(r#"lower(h) | h="bob" | wildcard(field=?target, pattern="a*") | select([aid])"#);
    assert_eq!(
        result.outcome,
        Outcome::Unsupported,
        "{:?}",
        result.diagnostics
    );
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNUSED_LOWER"),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn lowercase_advice_requires_a_use_that_depends_on_case() {
    for query in [
        "lower(h) | h=* | select([aid])",
        r#"lower(h) | h=* | regex("foo") | select([aid])"#,
        "lower(h) | select([h,aid]) | drop(h)",
        "lower(h) | table([h,aid], limit=max) | drop(h)",
        "lower(h) | h > 5 | select([aid])",
        "lower(h) | count(h)",
        "lower(h) | sort(h, limit=max) | select([aid])",
        r#"lower(h) | h := "new" | h="new" | select([aid])"#,
    ] {
        quiet(query, "CQL_UNUSED_LOWER");
    }
    for query in [
        "lower(h) | h=/abc/ | select([aid])",
        r#"lower(h) | regex("abc", field=h) | select([aid])"#,
        r#"lower(h) | test(h == "abc") | select([aid])"#,
        r#"lower(h) | h="abc" | select([aid])"#,
        r#"lower(h) | h="abc" | drop(_lower)"#,
        "lower(h) | sort(h, type=string, limit=max) | select([aid])",
        "lower(h) | table([h,aid], sortby=h, type=string, limit=max) | drop(h)",
        r#"lower(h) | match(file="hosts.csv", field=h, include=[label]) | select([label])"#,
        "lower(h) | join({host=*}, field=h, key=host, include=[label]) | select([label])",
    ] {
        expect(query, Outcome::NeedsFix, "CQL_UNUSED_LOWER");
    }
}

#[test]
fn a_date_compared_with_the_timestamp_becomes_epoch_milliseconds() {
    for query in [
        r#"test(@timestamp > "2026-01-01T10:00:00Z")"#,
        r#"test("2026-01-01T10:00" <= @timestamp)"#,
        r#"x := if(@timestamp >= "2026-01-01 10:00:00", then=1, else=2)"#,
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_TIMESTAMP_SECONDS");
        assert!(
            message.starts_with("@timestamp holds epoch milliseconds, not a date. For ")
                && message.ends_with(", write 1767261600000."),
            "{message}"
        );
    }
    let message = expect(
        "test(@timestamp > 2026-01-01)",
        Outcome::NeedsFix,
        "CQL_TIMESTAMP_SECONDS",
    );
    assert!(message.ends_with("For 2026-01-01 in UTC, write 1767225600000."));
    let message = expect(
        "test(@timestamp > 2026-1-1)",
        Outcome::NeedsFix,
        "CQL_FIELD_LITERAL",
    );
    assert!(message.contains("epoch milliseconds"));
    for query in [
        r#"@timestamp := formatTime("%F", field=@timestamp) | test(@timestamp > "2026-01-01")"#,
        r#"test(created > "2026-01-01T10:00:00Z")"#,
    ] {
        expect(query, Outcome::NeedsFix, "CQL_TEXT_ORDER");
        assert!(
            !check(query)
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TIMESTAMP_SECONDS")
        );
    }
    for (query, advice) in [
        (
            r#"@timestamp >= "2026-01-01T10:00:00Z""#,
            "For 2026-01-01T10:00:00Z, write 1767261600000 if the field holds epoch milliseconds.",
        ),
        (
            "@timestamp > 2026-01-01T10:00",
            "For 2026-01-01T10:00 in UTC, write 1767261600000 if the field holds epoch milliseconds.",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_NUMERIC_FILTER" && d.message.ends_with(advice)),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn a_timestamp_date_comparison_has_one_conversion_warning() {
    for query in [
        r#"test(@timestamp > "2032-04-18")"#,
        "test(@timestamp > 2032-04-18)",
        "test(2032-04-18 <= @timestamp)",
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_TIMESTAMP_SECONDS");
        assert!(message.contains("epoch milliseconds"), "{message}");
        let result = check(query);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| matches!(d.code.as_str(), "CQL_TEXT_ORDER" | "CQL_FIELD_LITERAL")),
            "{query}: {result:?}"
        );
    }
    let message = expect(
        "x := if(@timestamp > 2032-04-18, then=2032-04-19, else=0)",
        Outcome::NeedsFix,
        "CQL_FIELD_LITERAL",
    );
    assert!(message.contains("2032-04-19"), "{message}");
}

#[test]
fn timestamp_seconds_advice_stops_after_the_timestamp_is_written() {
    for query in [
        "@timestamp := @timestamp / 1000 | @timestamp > 1700000000",
        "eval(\"@timestamp\"=ContextTimeStamp) | test(@timestamp > 1700000000)",
        "rename(field=ContextTimeStamp, as=@timestamp) | @timestamp > 1700000000",
        "stats(max(ContextTimeStamp, as=@timestamp)) | @timestamp > 1700000000",
        "case { level=high | @timestamp := 1700000001; * } | @timestamp > 1700000000",
    ] {
        quiet(query, "CQL_TIMESTAMP_SECONDS");
    }
    for query in [
        "seconds := @timestamp / 1000 | @timestamp > 1700000000",
        "select([@timestamp, host]) | test(@timestamp > 1700000000)",
    ] {
        expect(query, Outcome::NeedsFix, "CQL_TIMESTAMP_SECONDS");
    }
}

#[test]
fn calls_without_a_calculation_value_point_to_a_separate_step() {
    for (query, code, name, output) in [
        (
            r#"out := array:append("items[]", values=[1]) + 1"#,
            "CQL_UNSUPPORTED_SCALAR_FUNCTION",
            "array:append()",
            "items[]",
        ),
        (
            r#"test(parseJson(field=payload) > 1)"#,
            "CQL_UNSUPPORTED_SCALAR_FUNCTION",
            "parseJson()",
            "output field",
        ),
        (
            r#"out := parseCsv(field=payload, columns=["label", "size"]) + 1"#,
            "CQL_UNSUPPORTED_SCALAR_FUNCTION",
            "parseCsv()",
            "label",
        ),
        (
            r#"out := parseTimestamp("yyyy-MM-dd", field=day, as=stamp) + 1"#,
            "CQL_UNSUPPORTED_SCALAR_FUNCTION",
            "parseTimestamp()",
            "stamp",
        ),
        (
            r#"out := asn(field=address, as=network) + 1"#,
            "CQL_UNSUPPORTED_SCALAR_FUNCTION",
            "asn()",
            "network.asn",
        ),
        (
            r#"test(regex("(?<initial>[A-Z])", field=label) > 1)"#,
            "CQL_UNSUPPORTED_SCALAR_EFFECT",
            "regex()",
            "initial",
        ),
        (
            r#"out := splitString(field=label, by=",", as=parts) + 1"#,
            "CQL_UNSUPPORTED_SCALAR_EFFECT",
            "splitString()",
            "parts",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
        let message = &result
            .diagnostics
            .iter()
            .find(|d| d.code == code)
            .unwrap()
            .message;
        for text in [name, output, "gives no value", "its own earlier step"] {
            assert!(message.contains(text), "{query}: {message}");
        }
    }
}

#[test]
fn eval_as_an_assignment_value_explains_what_it_writes() {
    let result = check("out := eval(result=size+1)");
    assert_eq!(result.outcome, Outcome::Unsupported);
    let message = &result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_UNSUPPORTED_SCALAR_FUNCTION")
        .unwrap()
        .message;
    assert!(message.contains("writes result"), "{message}");
    assert!(message.contains("out := (size + 1)"), "{message}");
    assert_eq!(check("out := size+1").outcome, Outcome::Ready);
}

#[test]
fn bare_parse_xml_condition_reports_a_constant_test() {
    for query in [
        "test(parseXml())",
        "out := if(parseXml(field=payload), then=1, else=2)",
    ] {
        let message = expect(query, Outcome::NeedsFix, "CQL_CONSTANT_TEST");
        assert!(message.contains("every event"), "{message}");
    }
    assert_eq!(check("test(parseXml() > 1)").outcome, Outcome::Unsupported);
}
