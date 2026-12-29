use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Diagnostic, Outcome, Severity},
};
use std::time::{Duration, Instant};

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

fn refused(result: &Analysis) -> bool {
    matches!(result.outcome, Outcome::Invalid | Outcome::Unsupported)
}

fn first_error(query: &str) -> Diagnostic {
    let result = check(query);
    assert!(refused(&result), "{query} is accepted");
    result
        .diagnostics
        .into_iter()
        .find(|diagnostic| diagnostic.severity == Severity::Error)
        .expect("a refused query has an error")
}

/// The part of the query that the error marks, in bytes.
fn marked(query: &str, error: &Diagnostic) -> std::ops::Range<usize> {
    let span = error.span.as_ref().expect(query);
    span.start..span.end
}

type Row = (&'static str, &'static str, &'static str);

/// Queries, a part of the message, and a CQL form in it that can take the place of the marked part.
const REPLACED: &[Row] = &[
    // Calculated values.
    (
        "length(CommandLine) > 100",
        "with a fixed value",
        "test(length(CommandLine) > 100)",
    ),
    (
        "lower(user) == \"bob\"",
        "a calculated value",
        "test(lower(user) == \"bob\")",
    ),
    (
        "lower(user) = \"bob\"",
        "a calculated value",
        "test(lower(user) == \"bob\")",
    ),
    ("(a + b) > 5", "a calculated value", "test((a + b) > 5)"),
    (
        "bytes / 1024 > 10",
        "a calculated value",
        "test(bytes / 1024 > 10)",
    ),
    (
        "(bytes / 1024) > 10",
        "a calculated value",
        "test((bytes / 1024) > 10)",
    ),
    (
        "now() - @timestamp > 1h",
        "a calculated value",
        "test(now() - @timestamp > 3600000)",
    ),
    (
        "not length(user) > 5",
        "a calculated value",
        "!test(length(user) > 5)",
    ),
    (
        "abs(x) > 5",
        "a calculated value",
        "test(length(CommandLine) > 100)",
    ),
    ("count() > 5", "the result of count()", "count() | _count>5"),
    (
        "sum(bytes) >= 5",
        "the result of sum()",
        "sum(bytes) | _sum>=5",
    ),
    (
        "groupBy(user) | count() > 5",
        "has the result in a field",
        "_count>5",
    ),
    // Signs.
    ("x == 5", "A filter has no == sign", "x=5"),
    ("user == \"bob\"", "A filter has no == sign", "user=\"bob\""),
    ("user == /^bob/i", "A filter has no == sign", "user=/^bob/i"),
    (
        "host!~/^\\d+$/",
        "A filter has no !~ sign",
        "host!=/^\\d+$/",
    ),
    (
        "x=1 host!~/^\\[?[a-f:]+$/i",
        "A filter has no !~ sign",
        "host!=/^\\[?[a-f:]+$/i",
    ),
    ("host~/^(a|b)$/", "A filter has no ~ sign", "host=/^(a|b)$/"),
    ("!host~/^a$/", "A filter has no ~ sign", "host!=/^a$/"),
    (
        "user <> \"bob\"",
        "A filter has no <> sign",
        "user!=\"bob\"",
    ),
    ("x => 5", "A filter has no => sign", "x>=5"),
    ("x =< 5", "A filter has no =< sign", "x<=5"),
    (
        "user = !\"bob\"",
        "A filter has no = ! sign",
        "user!=\"bob\"",
    ),
    (
        "user! = \"bob\"",
        "A filter has no ! = sign",
        "user!=\"bob\"",
    ),
    (
        "-user=\"bob\"",
        "A minus sign excludes nothing",
        "not user=\"bob\"",
    ),
    ("a == b", "For the text b", "a=b"),
    ("a == b", "For another field", "test(a == b)"),
    ("user-agent=\"x\"", "with - in it", "\"user-agent\"=\"x\""),
    // Lists.
    (
        "user in (\"a\", \"b\")",
        "no in operator",
        "in(user, values=[\"a\", \"b\"])",
    ),
    (
        "user not in (\"a\", \"b\")",
        "no in operator",
        "!in(user, values=[\"a\", \"b\"])",
    ),
    (
        "user !in (\"a\", \"b\")",
        "no in operator",
        "!in(user, values=[\"a\", \"b\"])",
    ),
    (
        "user IN [HIGH, 'LOW']",
        "no in operator",
        "in(user, values=[\"HIGH\", \"LOW\"])",
    ),
    ("port in [1..5]", "For a range", "(port>=1 port<=5)"),
    (
        "port not in [1 TO 5]",
        "For a range",
        "not (port>=1 port<=5)",
    ),
    (
        "src_ip in 10.0.0.0/8",
        "a network",
        "cidr(src_ip, subnet=\"10.0.0.0/8\")",
    ),
    (
        "src_ip in (\"10.0.0.0/8\", \"192.168.0.0/16\")",
        "a network",
        "cidr(src_ip, subnet=[\"10.0.0.0/8\", \"192.168.0.0/16\"])",
    ),
    ("\"x\" in user", "text inside a field", "user=\"*x*\""),
    (
        "user = (\"a\" or \"b\")",
        "with one value",
        "in(user, values=[\"a\", \"b\"])",
    ),
    (
        "user=(bob|alice)",
        "with one value",
        "in(user, values=[\"bob\", \"alice\"])",
    ),
    (
        "user != [bob, alice]",
        "with one value",
        "!in(user, values=[\"bob\", \"alice\"])",
    ),
    (
        "port=80,443",
        "with one value",
        "in(port, values=[80, 443])",
    ),
    (
        "user=\"bob\",\"alice\"",
        "with one value",
        "in(user, values=[\"bob\", \"alice\"])",
    ),
    (
        "user=in([\"a\", \"b\"])",
        "with one value",
        "in(user, values=[\"a\", \"b\"])",
    ),
    // Times.
    (
        "@timestamp > now() - 1h",
        "cannot calculate a time",
        "test(@timestamp > now() - 3600000)",
    ),
    (
        "other < now() - 3600000",
        "cannot calculate a time",
        "test(other < now() - 3600000)",
    ),
    // Ranges.
    ("5 < a < 10", "A comparison has one sign", "(a>5 a<10)"),
    (
        "port>80<=90",
        "A comparison has one sign",
        "(port>80 port<=90)",
    ),
    // Results, groups and order.
    ("count() as n", "names its result with as=", "count(as=n)"),
    (
        "sum(bytes) as total",
        "names its result with as=",
        "sum(bytes, as=total)",
    ),
    (
        "groupBy(user) as x",
        "names its result with as=",
        "groupBy(user, function=count(as=x))",
    ),
    (
        "groupBy(user, function=count() as n)",
        "names its result with as=",
        "count(as=n)",
    ),
    (
        "count(user as n)",
        "names its result with as=",
        "count(user, as=n)",
    ),
    ("x = count()", "names its result with as=", "count(as=x)"),
    (
        "sum(bytes) by user",
        "groups with groupBy()",
        "groupBy([user], function=sum(bytes))",
    ),
    (
        "count() as n by a, b",
        "groups with groupBy()",
        "groupBy([a, b], function=count(as=n))",
    ),
    (
        "rename(a as b)",
        "an argument of its own",
        "rename(field=a, as=b)",
    ),
    (
        "sort(_count desc)",
        "The order is an argument",
        "sort(_count, order=desc)",
    ),
    (
        "sort(a DESC, limit=5)",
        "The order is an argument",
        "sort(a, order=desc, limit=5)",
    ),
    (
        "count(distinct user)",
        "distinct is an argument",
        "count(user, distinct=true)",
    ),
    // Assignments and calculations.
    (
        "x := case { a > 5 => \"x\"; * => \"y\" }",
        "case is a step",
        "case { a > 5 | x := \"x\"; * | x := \"y\" }",
    ),
    ("x += 1", "no += sign", "x := x + 1"),
    ("x := a ** 2", "no ** operator", "math:pow(a, exponent=2)"),
    ("x := a ^ 2", "no ^ operator", "math:pow(a, exponent=2)"),
    (
        "x := a . b",
        "A dot does not join text",
        "format(\"%s%s\", field=[a, b])",
    ),
    ("x = now()", "To calculate x", "x := now()"),
    ("x = a / 2", "To compare the two", "test(x == a / 2)"),
    ("eval x := 5", "needs no eval", "x := 5"),
    ("eval(x := 5)", "needs no eval", "x := 5"),
    ("eval x = a / 2", "needs no eval", "x := a / 2"),
    // Commands with a list of fields.
    (
        "table user, host",
        "Pass the fields as a list",
        "table([user, host], limit=max)",
    ),
    (
        "fields user, host",
        "Pass the fields as a list",
        "select([user, host])",
    ),
    (
        "project user, host",
        "Pass the fields as a list",
        "select([user, host])",
    ),
    (
        "SELECT user, host",
        "A step is a function call",
        "select([user, host])",
    ),
    (
        "sort a, b desc",
        "Use sort() to order rows",
        "sort([a, b], order=desc, limit=10000)",
    ),
    // Regexes as arguments.
    (
        "x := if(FileName=/tor$/i, then=1, else=0)",
        "= gives an argument its name",
        "regex(\"tor$\", field=FileName, flags=\"i\")",
    ),
    (
        "regex(/tor$/i, field=a)",
        "in double quotes",
        "regex(\"tor$\", flags=\"i\", field=a)",
    ),
    ("test(a=/x/)", "write a filter", "a=/x/"),
];

/// Calls and comparisons that parse, with the same columns.
const CHECKED: &[Row] = &[
    // Comparisons by size.
    ("a > b", "To compare two fields", "test(a > b)"),
    ("a > 5*1024", "with a calculated value", "test(a > 5*1024)"),
    ("5 < a", "The field stands first", "a>5"),
    ("a > 1h", "with a time span", "test(a > 3600000)"),
    (
        "@timestamp > ago(1h)",
        "cannot calculate a time",
        "test(@timestamp > now() - 3600000)",
    ),
    (
        "@timestamp > -1h",
        "cannot calculate a time",
        "test(@timestamp > now() - 3600000)",
    ),
    // Arguments without their names.
    (
        "in(a, [\"x\", \"y\"])",
        "only field can stand",
        "in(a, values=[\"x\", \"y\"])",
    ),
    (
        "in(a, \"x\", \"y\")",
        "only field can stand",
        "in(a, values=[\"x\", \"y\"])",
    ),
    (
        "array:contains(\"a[]\", \"x\")",
        "only array can stand",
        "array:contains(\"a[]\", value=\"x\")",
    ),
    (
        "if(a > 5, \"x\", \"y\")",
        "only condition can stand",
        "if(a > 5, then=\"x\", else=\"y\")",
    ),
    ("rename(a, b)", "only field can stand", "rename(a, as=b)"),
    (
        "groupBy(a, b, count())",
        "only field can stand",
        "groupBy([a, b], function=count())",
    ),
    (
        "timeChart(1h, count())",
        "only series can stand",
        "timeChart(span=1h, function=count())",
    ),
    (
        "bucket(1h, count())",
        "only span can stand",
        "bucket(1h, function=count())",
    ),
    (
        "cidr(ip, \"10.0.0.0/8\")",
        "only field can stand",
        "cidr(ip, subnet=\"10.0.0.0/8\")",
    ),
    (
        "math:mod(x, 3)",
        "only field can stand",
        "math:mod(x, divisor=3)",
    ),
    // Names that a function does not have.
    (
        "rename(a=b)",
        "Unknown 'rename' argument",
        "rename(field=a, as=b)",
    ),
    ("test(a=5)", "== instead of =", "test(a == 5)"),
    (
        "if(a=5, then=1, else=0)",
        "== instead of =",
        "if(a == 5, then=1, else=0)",
    ),
    // The order of sort().
    (
        "sort(-_count, limit=5)",
        "the names of fields",
        "sort(_count, order=desc, limit=5)",
    ),
    (
        "sort(desc(_count))",
        "the names of fields",
        "sort(_count, order=desc)",
    ),
    // Functions of other languages.
    (
        "isnull(a)",
        "'isnull' is not in this release's reference",
        "not a=*",
    ),
    (
        "isNotNull(a)",
        "'isNotNull' is not in this release's reference",
        "a=*",
    ),
    (
        "isempty(a)",
        "'isempty' is not in this release's reference",
        "(not a=* or a=\"\")",
    ),
    (
        "isnotempty(a)",
        "'isnotempty' is not in this release's reference",
        "(a=* a!=\"\")",
    ),
    (
        "cidrmatch(\"10.0.0.0/8\", ip)",
        "'cidrmatch' is not in this release's reference",
        "cidr(ip, subnet=\"10.0.0.0/8\")",
    ),
    (
        "ipv4_is_private(ip)",
        "'ipv4_is_private' is not in this release's reference",
        "cidr(ip, subnet=[\"10.0.0.0/8\", \"172.16.0.0/12\", \"192.168.0.0/16\"])",
    ),
    (
        "limit(10)",
        "'limit' is not in this release's reference",
        "head(10)",
    ),
    (
        "take(10)",
        "'take' is not in this release's reference",
        "head(10)",
    ),
    (
        "bin(1h)",
        "'bin' is not in this release's reference",
        "bucket(span=1h, function=count())",
    ),
    (
        "tolower(a)",
        "'tolower' is not in this release's reference",
        "lower(a)",
    ),
    (
        "lcase(a)",
        "'lcase' is not in this release's reference",
        "lower(a)",
    ),
    (
        "toupper(a)",
        "'toupper' is not in this release's reference",
        "upper(a)",
    ),
    (
        "strlen(a)",
        "'strlen' is not in this release's reference",
        "length(a)",
    ),
    (
        "len(a)",
        "'len' is not in this release's reference",
        "length(a)",
    ),
    (
        "dcount(user)",
        "count() takes a distinct option",
        "count(user, distinct=true)",
    ),
    (
        "iff(a > 5, 1, 2)",
        "'iff' is not in this release's reference",
        "if(a > 5, then=1, else=2)",
    ),
    (
        "where(a > 5)",
        "'where' is not in this release's reference",
        "a > 5",
    ),
    (
        "user.contains(\"x\")",
        "'user.contains' is not in this release's reference",
        "user=\"*x*\"",
    ),
    (
        "user.startswith(\"x\")",
        "'user.startswith' is not in this release's reference",
        "user=\"x*\"",
    ),
];

/// Functions of other languages whose counterpart takes the arguments in another way.
const EXAMPLES: &[Row] = &[
    (
        "ago(1h)",
        "'ago' is not in this release's reference",
        "test(@timestamp > now() - 3600000)",
    ),
    (
        "substr(a, b, 5)",
        "'substr' is not in this release's reference",
        "text:substring(a, begin=2, end=5)",
    ),
    (
        "strftime(a, \"x\")",
        "'strftime' is not in this release's reference",
        "formatTime(\"%H:%M\", field=@timestamp, as=time)",
    ),
    (
        "strptime(a, \"x\")",
        "'strptime' is not in this release's reference",
        "parseTimestamp(\"yyyy-MM-dd\", field=a, timezone=\"UTC\")",
    ),
    (
        "strcat(a, b)",
        "'strcat' is not in this release's reference",
        "format(\"%s%s\", field=[a, b])",
    ),
    (
        "case(a > 5, 1, 2)",
        "'case' is not in this release's reference",
        "case { a>5 | x := \"x\"; * | x := \"y\" }",
    ),
    (
        "mvexpand(a)",
        "'mvexpand' is not in this release's reference",
        "split(a)",
    ),
    (
        "rex(\"x\")",
        "'rex' is not in this release's reference",
        "regex(\"id=(?<id>[0-9]+)\", field=a)",
    ),
    (
        "extract(\"x\", 1, a)",
        "'extract' is not in this release's reference",
        "regex(\"id=(?<id>[0-9]+)\", field=a)",
    ),
    (
        "countif(a > 5)",
        "To count matching events",
        "a>5 | count()",
    ),
    (
        "sumif(b, a > 5)",
        "To aggregate matching events",
        "a>5 | sum(b)",
    ),
    (
        "setTimeInterval(1d)",
        "needs its name",
        "setTimeInterval(start=1d)",
    ),
    (
        "path=/usr/bin/bash /x",
        "Regex literal flags",
        "path=\"/usr/bin/bash\"",
    ),
    (
        "@timestamp > ago(1h)",
        "begin the query with",
        "setTimeInterval(start=1h)",
    ),
];

/// Queries, a part of the message, and a CQL form in it that shows how to write the marked part.
const SHOWN: &[Row] = &[
    (
        "a=1 length(user) > 5",
        "as a step of its own",
        "test(length(user) > 5)",
    ),
    (
        "a=1 or length(b) > 5",
        "a branch of case",
        "case { a=1; test(length(b) > 5) }",
    ),
    ("a=1 x := 5", "as a step of its own", "x := 5"),
    (
        "select([a as b])",
        "gives no new names",
        "rename(field=a, as=b)",
    ),
    (
        "@timestamp >= now() - 24h",
        "begin the query with",
        "setTimeInterval(start=1d)",
    ),
    (
        "user=bob, host=x",
        "A comma does not stand",
        "user=bob host=x",
    ),
    (
        "user=bob; host=x",
        "A semicolon does not stand",
        "user=bob | host=x",
    ),
    (
        "x := 5, y := 6",
        "A comma does not stand",
        "x := 5 | y := 6",
    ),
    (
        "let x = 5; a=b",
        "A semicolon does not stand",
        "x := 5 | a=b",
    ),
    (
        "user=\"a\" || host=\"b\"",
        "two pipes",
        "user=\"a\" or host=\"b\"",
    ),
    (
        "x := a || b",
        "two pipes",
        "if(a > 1, then=true, else=b > 2)",
    ),
    (
        "x has_any (\"a\", \"b\")",
        "no has_any operator",
        r"(x=/\ba\b/i or x=/\bb\b/i)",
    ),
    (
        "x has_all (\"a\", \"b\")",
        "no has_all operator",
        r"(x=/\ba\b/i x=/\bb\b/i)",
    ),
    (
        "x in~ (\"a\", \"b\")",
        "no in~ operator",
        "in(x, values=[\"a\", \"b\"], ignoreCase=true)",
    ),
    ("path=/usr/bin/bash", "is a regex", "path=\"/usr/bin/bash\""),
    ("path=/usr(bin", "needs a second /", "path=/bash$/"),
    (
        "in(a, values=[\"x\"]) b=1",
        "Write a pipe between",
        "in(a, values=[\"x\"]) | b=1",
    ),
    (
        "join({a=1}, field=k, include=z) b=2",
        "Write a pipe between",
        "join({a=1}, field=k, include=z) | b=2",
    ),
    (
        "count(as=n)\nn > 5",
        "Check two separate queries",
        "count(as=n) | n > 5",
    ),
    (
        "x := a > 5 ? \"x\" : \"y\"",
        "no ? operator",
        "if(a > 5, then=\"x\", else=\"y\")",
    ),
    (
        "x := if(a > 5) then 1 else 2",
        "takes both results",
        "if(a > 5, then=1, else=2)",
    ),
    (
        "x := a > 1 and b > 2",
        "has no and",
        "if(a > 1, then=b > 2, else=false)",
    ),
    (
        "x := if(a > 1 || b > 2, then=1, else=0)",
        "has no or",
        "if(a > 1, then=true, else=b > 2)",
    ),
    ("x := a or 0", "For a default value", "coalesce([a, b])"),
    (
        "test(a > 1 and b > 2)",
        "a step for each",
        "test(a > 1) | test(b > 2)",
    ),
    (
        "test(a > 1 or b > 2)",
        "a branch for each",
        "case { test(a > 1); test(b > 2) }",
    ),
    (
        "tags[*]=\"x\"",
        "one element of an array",
        "array:contains(\"tags[]\", value=\"x\")",
    ),
    (
        "items[].name=\"x\"",
        "one element of an array",
        "objectArray:exists(\"items[]\", condition={items.name=\"x\"})",
    ),
    ("aid=<aid>", "<aid> is a placeholder", "aid=\"value\""),
];

fn assert_advice(rows: &[Row]) {
    for (query, fact, form) in rows {
        let message = first_error(query).message;
        assert!(message.contains(fact), "{query}: {message}");
        assert!(message.contains(&format!(" {form}")), "{query}: {message}");
        let result = check(form);
        assert!(
            !refused(&result),
            "{query}: {form}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn a_refused_query_says_which_accepted_form_to_write() {
    assert_advice(REPLACED);
    assert_advice(SHOWN);
    for (query, ..) in REPLACED.iter().chain(SHOWN) {
        assert_eq!(check(query).outcome, Outcome::Invalid, "{query}");
        let code = first_error(query).code;
        assert!(
            matches!(code.as_str(), "CQL_SYNTAX" | "CQL_RESERVED_WORD"),
            "{query}: {code}"
        );
    }
}

#[test]
fn a_refused_call_or_comparison_says_which_accepted_form_to_write() {
    assert_advice(CHECKED);
    assert_advice(EXAMPLES);
}

#[test]
fn one_message_covers_all_the_unnamed_arguments_of_a_call() {
    let result = check("in(a, \"x\", \"y\", \"z\")");
    let counted = result.diagnostics.iter();
    let counted = counted.filter(|diagnostic| diagnostic.code == "CQL_ARGUMENT_COUNT");
    assert_eq!(counted.count(), 1, "{:?}", result.diagnostics);
    let message = first_error("groupBy(a, limit=5, b)").message;
    assert_eq!(
        message,
        "In groupBy(), only field can stand without a name. Write groupBy([a, b], limit=5)."
    );
    // default() gets its two arguments in either order, so the message cannot tell which is which.
    let message = first_error("default(a, b)").message;
    assert_eq!(
        message,
        "In default(), only value can stand without a name. Its other arguments are field, replaceEmpty."
    );
    let message = first_error("lower(a, 1, 2, 3)").message;
    assert_eq!(
        message,
        "In lower(), only field can stand without a name. Its other arguments are as, locale."
    );
}

#[test]
fn a_filter_is_no_advice_where_a_value_is_needed() {
    for name in ["isnull", "cidrmatch", "limit", "unheard_of"] {
        let message = first_error(&format!("x := if({name}(a), then=1, else=0)")).message;
        assert!(
            message.starts_with(&format!(
                "Function '{name}' is not in this release's reference"
            )),
            "{message}"
        );
        assert!(!message.contains(" In CQL, write "), "{message}");
    }
    assert!(
        first_error("x := tolower(a)")
            .message
            .ends_with(" In CQL, write lower(a).")
    );
}

#[test]
fn a_form_fits_in_place_of_the_marked_part_of_a_longer_query() {
    for (query, _, form) in REPLACED.iter().chain(CHECKED) {
        for (before, after) in [
            ("", ""),
            ("#repo=a | ", ""),
            (
                "#repo=a\n| b=1\n| ",
                if ["table ", "fields ", "project ", "SELECT "]
                    .iter()
                    .any(|word| query.starts_with(word))
                {
                    "\n| user=outer"
                } else if matches!(*query, "bin(1h)" | "dcount(user)") {
                    "\n| _count>3"
                } else {
                    "\n| c=3"
                },
            ),
            ("#repo=a | join({#repo=b | ", "}, field=k, include=z)"),
        ] {
            let longer = format!("{before}{query}{after}");
            let error = first_error(&longer);
            let part = marked(&longer, &error);
            assert!(error.message.contains(form), "{longer}: {}", error.message);
            assert_eq!(
                part.start,
                before.len() + marked(query, &first_error(query)).start,
                "{longer}"
            );
            let written = format!("{}{form}{}", &longer[..part.start], &longer[part.end..]);
            let result = check(&written);
            assert!(!refused(&result), "{written}: {:?}", result.diagnostics);
        }
    }
}

/// Stages behind an aggregate, and the CQL form that the message gives for each.
const BEHIND_AGGREGATE: &[(&str, &str)] = &[
    ("where _count > 5", "_count > 5"),
    (
        "where _count > 5\n// a comment on a line of its own",
        "_count > 5",
    ),
    ("having _count > 5", "_count > 5"),
    ("filter _count > 5", "_count > 5"),
    ("search _count > 5", "_count > 5"),
    ("sort _count", "sort(_count, order=asc, limit=max)"),
    ("sort -_count", "sort(_count, order=desc, limit=max)"),
    (
        "order by _count desc",
        "sort(_count, order=desc, limit=max)",
    ),
    ("project user", "select([user])"),
    ("table user _count", "table([user, _count], limit=max)"),
];

fn late_text(query: &str) -> Vec<Diagnostic> {
    let result = check(query);
    assert_eq!(result.outcome, Outcome::Invalid, "{query}");
    let errors = result.diagnostics.into_iter();
    errors
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .inspect(|error| assert_eq!(error.code, "CQL_FREE_TEXT_AFTER_AGGREGATE", "{query}"))
        .collect()
}

#[test]
fn a_command_word_behind_an_aggregate_gets_its_advice() {
    for (stage, form) in BEHIND_AGGREGATE {
        let query = format!("a=1 | groupBy(user) | {stage}");
        let [error] = late_text(&query).try_into().expect(stage);
        assert!(
            error
                .message
                .contains("a text search cannot follow an aggregate")
                || error
                    .message
                    .starts_with("A text search cannot follow an aggregate"),
            "{error:?}"
        );
        assert!(
            error.message.ends_with(&format!(" Write {form}.")),
            "{error:?}"
        );
        let code = stage.lines().next().unwrap();
        assert_eq!(&query[marked(&query, &error)], code);
        let written = format!("a=1 | groupBy(user) | {form}");
        assert!(!refused(&check(&written)), "{written}");
    }
    // The result has the name that the query gave it.
    let [error] = late_text("groupBy(user, function=count(as=count)) | where count > 5")
        .try_into()
        .unwrap();
    assert!(error.message.ends_with(" Write count > 5."), "{error:?}");
}

#[test]
fn other_text_behind_an_aggregate_is_named_once_for_each_stage() {
    let general = "Free-text filters must precede the first aggregate; use a field comparison after aggregation.";
    for (query, stages) in [
        ("count() | foo", 1),
        ("count() | foo bar baz", 1),
        ("count() | _count > 5 foo bar", 1),
        ("count() | foo bar | baz", 2),
        ("count() | case { foo bar; baz; * }", 2),
    ] {
        let errors = late_text(query);
        assert_eq!(errors.len(), stages, "{query}: {errors:?}");
        assert!(errors.iter().all(|error| error.message == general));
    }
    for (query, advice) in [
        (
            "count() | search error",
            "Put the text search before the aggregate, or compare a field that the aggregate returns.",
        ),
        (
            "count() | rex \"x\"",
            "Use a field regex filter or a regex() step.",
        ),
        ("count() | sort a desc b asc", "Use sort() to order rows."),
        (
            "count() | count",
            "a free output name if it writes a field.",
        ),
        ("count() | tstats x", "CQL has no tstats command."),
        ("count() | user_name exists", "write user_name=*."),
    ] {
        let [error] = late_text(query).try_into().expect(query);
        assert!(
            error
                .message
                .starts_with("A text search cannot follow an aggregate. "),
            "{query}: {}",
            error.message
        );
        assert!(error.message.contains(advice), "{query}: {}", error.message);
        assert!(!error.message.to_lowercase().contains("quote"), "{query}");
    }
}

#[test]
fn advice_is_the_same_with_windows_line_ends() {
    for (query, ..) in REPLACED.iter().chain(CHECKED).chain(EXAMPLES).chain(SHOWN) {
        let longer = format!("#repo=a\n| {query}\n| b=1");
        let messages = |query: &str| -> Vec<_> {
            let diagnostics = check(query).diagnostics.into_iter();
            diagnostics.map(|diagnostic| diagnostic.message).collect()
        };
        assert_eq!(messages(&longer), messages(&longer.replace('\n', "\r\n")));
    }
}

#[test]
fn a_form_fits_in_a_branch_of_case() {
    for query in [
        "length(user) > 5",
        "user in (\"a\", \"b\")",
        "x == 5",
        "x := a ** 2",
        "(a + b) > 5",
    ] {
        let (.., form) = REPLACED
            .iter()
            .find(|(known, ..)| *known == query)
            .copied()
            .unwrap_or((query, "", "test(length(user) > 5)"));
        let longer = format!("case {{ {query} | y := 1; * | y := 2 }}");
        let error = first_error(&longer);
        let part = marked(&longer, &error);
        assert!(error.message.contains(form), "{longer}: {}", error.message);
        let written = format!("{}{form}{}", &longer[..part.start], &longer[part.end..]);
        assert!(!refused(&check(&written)), "{written}");
    }
}

#[test]
fn a_semicolon_at_the_end_is_named() {
    for query in ["user=bob;", "count() ;\n"] {
        let error = first_error(query);
        assert_eq!(
            error.message,
            "A query does not end with a semicolon. Remove it."
        );
        assert_eq!(&query[marked(query, &error)], ";");
    }
}

#[test]
fn messages_for_unread_text_depend_on_the_form() {
    for (query, outcome, message) in [
        (
            "a=1 ) b=2",
            Outcome::Invalid,
            "Closing bracket `)` has nothing to close. Remove it.",
        ),
        (
            "This is a sentence, not a query",
            Outcome::Invalid,
            "Write a pipe before the next step, or remove the extra text.",
        ),
        // The platform reads all of these.
        (
            "user.contains(\"x\") b=1",
            Outcome::Unsupported,
            "The checker cannot read the query from here on.",
        ),
        (
            "#(\"x\") b=1",
            Outcome::Unsupported,
            "The checker cannot read the query from here on.",
        ),
        (
            "user not = \"bob\"",
            Outcome::Invalid,
            "Expected a filter value.",
        ),
        // The next name would be the name of a parameter.
        (
            "host=web? user=bob",
            Outcome::Invalid,
            "Put values containing ? in double quotes, or supply a parameter name.",
        ),
        (
            "#repo=main? #type=web | count()",
            Outcome::Invalid,
            "Put values containing ? in double quotes, or supply a parameter name.",
        ),
        (
            "host=?name =bob",
            Outcome::Invalid,
            "Expected a filter value.",
        ),
        // This flag has the wrong case.
        (
            "user!=/bob/I",
            Outcome::Invalid,
            "Regex literal flags must be g, m, i, d or F.",
        ),
        // The first regex is complete.
        (
            "user=/x/ /b",
            Outcome::Invalid,
            "Unterminated regular expression. A value that begins with / is a regex and needs a second / at its end, as in path=/bash$/.",
        ),
        (
            "user=/a|\nb/",
            Outcome::Invalid,
            "A regex literal ends at the line break. Write \\n in the pattern to match a line break.",
        ),
        (
            "groupBy(user) | count() / sum(bytes) > 5",
            Outcome::Invalid,
            "Write a pipe before the next step, or remove the extra text.",
        ),
    ] {
        assert_eq!(check(query).outcome, outcome, "{query}");
        assert_eq!(first_error(query).message, message, "{query}");
    }
}

#[test]
fn a_long_or_broken_text_is_not_repeated() {
    let name = "a".repeat(200);
    for query in [
        format!("length({name}) > 5"),
        "length(a,\nb) > 5".to_owned(),
        "length(unknown(a)) > 5".to_owned(),
    ] {
        let message = first_error(&query).message;
        assert!(
            message.contains("write a form such as test(length(CommandLine) > 100)."),
            "{query}: {message}"
        );
    }
}

#[test]
fn a_form_with_a_part_missing_is_still_refused() {
    for query in [
        "x := ** 2",
        "x := ? 1",
        "x := || b",
        "a=1 || ",
        "a in ",
        "a in (",
        "a=[",
        "a[*]",
        "a[*]=",
        "a=1, ",
        "+= 1",
        "count() as ",
        "count() by ",
        "count( as n)",
        "regex( /x/)",
        "test( /x/)",
        "<aid>",
        "=<aid>",
        "5 < ",
        "a=/",
    ] {
        for query in [query.to_owned(), format!("a=1 | {query} | count()")] {
            assert!(refused(&check(&query)), "{query}");
        }
    }
}

#[test]
fn advice_reaches_the_end_of_a_long_filter() {
    let filter = "a=1 ".repeat(3000);
    let error = first_error(&format!("{filter}length(user) > 5"));
    assert!(
        error.message.contains("test(length(user) > 5)"),
        "{}",
        error.message
    );
    assert_eq!(error.span.expect("a position").start, filter.len());
}

#[test]
fn a_long_wrong_query_is_answered_quickly() {
    let comparisons = "a>\"x\" ".repeat(3000);
    let list = format!("user in ({}\"z\")", "b,".repeat(20_000));
    for query in [comparisons, list] {
        let began = Instant::now();
        assert!(refused(&check(&query)));
        let elapsed = began.elapsed();
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    }
}

#[test]
fn surplus_brackets_and_text_after_a_step_are_invalid() {
    for (query, marked_text, message) in [
        ("count())", ")", "Remove"),
        ("groupBy([dock]])", "]", "Remove"),
        ("dock=west /[)]/ | count())", ")", "has nothing to close"),
        (
            "dock=west /* ]} */ | count()) // [",
            ")",
            "has nothing to close",
        ),
        ("$saved() extra", "e", "pipe"),
        ("(dock=west)) | count()", ")", "has nothing to close"),
        ("depth := west + east]", "]", "has nothing to close"),
        ("case { dock=west; *; } }", "}", "has nothing to close"),
        ("head(7).", ".", "pipe"),
        ("head(7),", ",", "pipe"),
        ("count() label", "l", "pipe"),
    ] {
        let analysis = check(query);
        assert_eq!(analysis.outcome, Outcome::Invalid, "{query}: {analysis:?}");
        let error = first_error(query);
        assert_eq!(error.code, "CQL_SYNTAX", "{query}: {error:?}");
        assert_eq!(
            &query[marked(query, &error)],
            marked_text,
            "{query}: {error:?}"
        );
        assert!(error.message.contains(message), "{query}: {error:?}");
    }
    for query in ["$saved()", "futureFunction()"] {
        assert_eq!(check(query).outcome, Outcome::Unsupported, "{query}");
    }
}

#[test]
fn an_unread_field_spelling_stays_unsupported() {
    for query in [
        "depth := west&east",
        "depth := west~7",
        r"depth := west\east",
        r"depth := west\\east",
        r"depth := west\\7",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Unsupported, "{query}: {result:?}");
    }
    for query in ["count()&", "count()~", r"count()\"] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
    }
}

#[test]
fn bracket_messages_mark_the_bracket_and_show_checked_repairs() {
    for (query, bracket, form) in [
        ("groupBy([dock, reef]", "(", "groupBy([dock, reef])"),
        (
            "groupBy([dock, reef) | count()",
            ")",
            "groupBy([dock, reef])",
        ),
        ("groupBy([dock, reef))", ")", "groupBy([dock, reef])"),
        ("in(dock, values=[2, 3)", ")", "in(dock, values=[2, 3])"),
        ("count(", "(", "count()"),
        ("depth := (west + east", "(", "depth := (west + east)"),
        (
            "case { dock=west | depth := 2",
            "{",
            "case { dock=west | depth := 2}",
        ),
        (
            "groupBy([dock, reef] | count()",
            "(",
            "groupBy([dock, reef])",
        ),
        (
            r#"format("%s %s"), field=[dock, reef])"#,
            ",",
            r#"format("%s %s", field=[dock, reef])"#,
        ),
    ] {
        let error = first_error(query);
        assert_eq!(error.code, "CQL_SYNTAX", "{query}: {error:?}");
        assert_eq!(&query[marked(query, &error)], bracket, "{query}: {error:?}");
        assert!(error.message.contains(form), "{query}: {error:?}");
        assert_eq!(check(form).outcome, Outcome::Ready, "{form}");
    }
}

#[test]
fn empty_argument_and_list_entries_mark_the_comma() {
    for (query, fixed) in [
        ("table([reef, dock,])", "table([reef, dock])"),
        ("groupBy(reef, limit=7,)", "groupBy(reef, limit=7)"),
        ("table([reef,, dock])", "table([reef, dock])"),
        ("table([, reef])", "table([ reef])"),
        ("head(,7)", "head(7)"),
    ] {
        let error = first_error(query);
        assert_eq!(error.code, "CQL_SYNTAX", "{query}: {error:?}");
        assert!(
            error.message.contains("Remove the comma"),
            "{query}: {error:?}"
        );
        let mut repaired = query.to_owned();
        repaired.replace_range(marked(query, &error), "");
        assert_eq!(repaired, fixed, "{query}: {error:?}");
        assert_eq!(check(&repaired).outcome, Outcome::Ready, "{repaired}");
    }
    assert_eq!(check("case { dock=west; *; }").outcome, Outcome::Ready);
}

#[test]
fn copied_forms_suggest_checked_replacements() {
    for (query, original, form) in [
        ("array:length(berths[])", "berths[]", "\"berths[]\""),
        (
            r#"objectArray:eval(array=berths[], asArray="next[]", function={next := berths.id})"#,
            "berths[]",
            "\"berths[]\"",
        ),
        ("concatArray(berths[], as=joined)", "berths[]", "berths"),
        ("split(berths[])", "berths[]", "berths"),
        ("table([berths[]])", "berths[]", "berths[0]"),
        ("depth := berths[]", "berths[]", "berths[0]"),
        ("groupBy(dock, function=count)", "count", "count()"),
        ("stats(sum)", "sum", "sum(FIELD)"),
        (
            "timeChart(function=[count, sum(depth)])",
            "count",
            "count()",
        ),
        ("count(as total)", "as total", "as=total"),
        (
            "bucket(span=1h, as hour)",
            "as hour",
            "function=count(as=hour)",
        ),
        (
            "groupBy(dock, function=sum(depth, as total))",
            "as total",
            "as=total",
        ),
        (
            r#"tiers := ["gold", "iron"]"#,
            r#"tiers := ["gold", "iron"]"#,
            r#"array:append(array="tiers[]", values=["gold", "iron"])"#,
        ),
        (
            "dock=west | eval(pair=[reef, pier])",
            "eval(pair=[reef, pier])",
            r#"array:append(array="pair[]", values=[reef, pier])"#,
        ),
        ("sort(dock, sort=desc)", "sort=desc", "order=desc"),
        (
            "sort([dock, reef], direction=[asc, desc])",
            "direction=[asc, desc]",
            "order=[asc, desc]",
        ),
        (
            r#"correlate("East": {dock=west}, West: {dock=east | pier <=> East.dock}, within=2m)"#,
            "\"East\"",
            "East",
        ),
        (
            "correlate(East: {dock=west}, West: {dock=east | pier <=> dock}, within=2m)",
            "pier <=> dock",
            "pier <=> East.dock",
        ),
        (
            r#"correlate(query=["East": {dock=west}, West: {dock=east | pier <=> East.dock}], within=2m)"#,
            "\"East\"",
            "East",
        ),
    ] {
        let error = first_error(query);
        assert!(error.message.contains(form), "{query}: {error:?}");
        let start = query.rfind(original).unwrap();
        let mut fixed = query.to_owned();
        fixed.replace_range(start..start + original.len(), form);
        assert_eq!(
            check(&fixed).outcome,
            Outcome::Ready,
            "{fixed}: {:?}",
            check(&fixed).diagnostics
        );
    }
}

#[test]
fn an_expression_takes_neither_a_list_nor_a_query() {
    let values = r#"["west", "east"]"#;
    for (query, fact) in [
        ("tiers := []".to_owned(), r#"array="name[]""#),
        (format!("tiers[0] := {values}"), r#"array="name[]""#),
        (format!("test(dock == {values})"), "in(field=..., values="),
        (
            format!("side := if({values} != dock, then=1, else=2)"),
            "in(field=..., values=",
        ),
        (format!("tiers := {values} + 1"), "one value, not a list"),
        ("side := {dock=west}".to_owned(), "not a query in braces"),
        (
            "eval(side=depth + {dock=west})".to_owned(),
            "not a query in braces",
        ),
    ] {
        let error = first_error(&query);
        assert_eq!(error.code, "CQL_ARGUMENT_TYPE", "{query}: {error:?}");
        assert!(error.message.contains(fact), "{query}: {error:?}");
        assert_eq!(check(&query).outcome, Outcome::Invalid, "{query}");
    }
    for query in [
        format!("test(in(field=dock, values={values}))"),
        format!("side := if(in(field=dock, values={values}), then=1, else=2)"),
    ] {
        assert_eq!(check(&query).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn a_quoted_correlation_name_still_has_to_be_a_plain_word() {
    let query = r#"correlate("East-Dock": {dock=west}, West: {dock=east}, within=2m)"#;
    let error = first_error(query);
    assert!(
        error
            .message
            .contains("ASCII letters, digits and underscores")
    );
    assert_eq!(&query[marked(query, &error)], r#""East-Dock""#);
}

#[test]
fn regex_and_self_join_messages_name_a_usable_form() {
    for (query, fixed) in [
        ("dock=/*reef/", "dock=/.*reef/"),
        ("dock=/+reef/", "dock=/.*reef/"),
        (
            r#"regex("?reef", field=dock)"#,
            r#"regex(".*reef", field=dock)"#,
        ),
        ("dock=/(*reef)/", "dock=/(.*reef)/"),
    ] {
        let error = first_error(query);
        assert!(
            error.message.contains("nothing to repeat") && error.message.contains(".*"),
            "{query}: {error:?}"
        );
        assert_eq!(check(fixed).outcome, Outcome::Ready, "{fixed}");
    }
    for (query, form) in [
        (
            "selfJoinFilter(field=dock, where={count() > 7})",
            "groupBy(dock, limit=max) | _count>7",
        ),
        (
            "selfJoin(where=[{count() >= 7}], field=[dock, reef])",
            "groupBy([dock, reef], limit=max) | _count>=7",
        ),
    ] {
        let error = first_error(query);
        assert!(error.message.contains(form), "{query}: {error:?}");
        assert_eq!(check(form).outcome, Outcome::Ready);
    }
}
