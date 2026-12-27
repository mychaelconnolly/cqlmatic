//! What to write instead, where a query uses a form that CQL does not have.
//!
//! Every form that a message suggests is read and checked first. Where the reader's own text does
//! not pass, the message shows a general example.
use super::{
    ast::*,
    parser::{
        self, BRACKETS, EMPTY_STAGE, Failure, NO_NAME, NO_VALUE, OPEN_REGEX, REGEX_LINES, Stop,
        UNREAD,
    },
    plan,
};
use crate::{
    catalog::{self, Effect, Function},
    contracts::DiagnosticClass,
};
use std::{collections::BTreeSet, net::IpAddr, ops::Range};

/// The wrong part and the message.
type Advice = (Range<usize>, String);

/// The longest text of the reader's own that a message repeats.
const LONGEST: usize = 120;
/// How many terms of a stage are searched for the wrong part. A stage can have thousands.
const TERMS: usize = 32;
const FIXED: &str = "A filter compares a field with a fixed value.";
const CALCULATED: &str = "test(length(CommandLine) > 100)";
const SUCH: &str = "a form such as ";
const CONDITION: &str =
    "CQL has no ? operator. Write a call such as if(a > 5, then=\"x\", else=\"y\").";
const RESULTS: &str =
    "if() takes both results as arguments, as in if(a > 5, then=\"x\", else=\"y\").";
const BOTH: &str = "A calculation has no and. For both conditions, write a call such as if(a > 1, then=b > 2, else=false).";
const EITHER: &str = "A calculation has no or. For either condition, write a call such as if(a > 1, then=true, else=b > 2). For a default value, write a call such as coalesce([a, b]).";
const TEST_BOTH: &str = "test() takes one comparison. For both, write a step for each, as in test(a > 1) | test(b > 2).";
const TEST_EITHER: &str = "test() takes one comparison. For either, write a branch for each, as in case { test(a > 1); test(b > 2) }.";

/// The signs of a comparison as people write them, in a filter and in an expression.
const SIGNS: [(&str, &str, &str); 15] = [
    ("===", "=", "=="),
    ("!==", "!=", "!="),
    ("= !", "!=", "!="),
    ("! =", "!=", "!="),
    ("=!", "!=", "!="),
    ("==", "=", "=="),
    ("!=", "!=", "!="),
    ("<>", "!=", "!="),
    ("<=", "<=", "<="),
    (">=", ">=", ">="),
    ("=<", "<=", "<="),
    ("=>", ">=", ">="),
    ("=", "=", "=="),
    ("<", "<", "<"),
    (">", ">", ">"),
];

/// The failure with a message that says what to write, where the text shows the form without doubt.
pub(super) fn explain(input: &str, stop: &Stop) -> Option<Failure> {
    let mut diagnostic = stop.failure.diagnostic.clone();
    let mut starts = vec![stop.stage];
    let recent = stop.terms.len().saturating_sub(TERMS);
    starts.extend(stop.terms[recent..].iter().filter(|at| **at > stop.stage));
    let reader = Reader {
        input,
        pos: stop.pos,
        stage: stop.stage,
        starts,
        call: stop.call.clone(),
    };
    let (range, message) = match diagnostic.message.as_str() {
        _ if diagnostic.code == "CQL_RESERVED_WORD" => reader.membership(),
        EMPTY_STAGE => reader.double_pipe(),
        BRACKETS => reader.array_element().or_else(|| reader.value_list()),
        OPEN_REGEX | REGEX_LINES => reader.slash(),
        NO_NAME => reader.regex_argument(),
        message if matches!(message, UNREAD | NO_VALUE) || message.starts_with("Expected '") => {
            reader.unread()
        }
        _ => None,
    }?;
    if stop.failure.unsupported {
        diagnostic.code = "CQL_SYNTAX".into();
        diagnostic.class = DiagnosticClass::Rule;
    }
    diagnostic.message = message;
    diagnostic.span = Some(Box::new(span(input, range.start, range.end)));
    Some(Failure {
        diagnostic,
        unsupported: false,
    })
}

/// Whether a message can suggest `cql`: it is one short line that the checker accepts.
pub(super) fn passes(cql: &str) -> bool {
    short(cql) && parser::read_query(cql).is_some_and(|query| super::validate::accepts(&query, cql))
}

fn short(cql: &str) -> bool {
    !cql.is_empty() && cql.len() <= LONGEST && !cql.contains(['\n', '\r'])
}

pub(super) fn ordered_rows(
    producer: &Call,
    consumer: &Call,
    kind: &str,
    limit: u64,
    available: impl Fn(&str) -> bool,
) -> Option<String> {
    let resolved = literal_call(producer)?;
    let consumer = literal_call(consumer)?;
    let limit = if limit == u64::MAX {
        Value::Word("max".into())
    } else {
        Value::Number(limit.to_string())
    };
    let named = |name: &str, value| Arg {
        name: Some(name.into()),
        value,
    };
    let unnamed = |value| Arg { name: None, value };
    let args = &resolved.arguments;
    let name = resolved.function.name;
    let mut call = match kind {
        "head" if matches!(name, "sort" | "table" | "top") => {
            let mut call = producer.clone();
            call.args.retain(|arg| arg.name.as_deref() != Some("limit"));
            call
        }
        "table" | "tail" => {
            let key = match name {
                "sort" => args
                    .get("field")
                    .map_or_else(|| Value::Word("_count".into()), |key| (*key).clone()),
                "table" => args
                    .get("sortby")
                    .map_or_else(|| Value::Word("@timestamp".into()), |key| (*key).clone()),
                "top" => {
                    let rank = catalog::top_value_field(args);
                    if field(rank) == rank {
                        Value::Word(rank.into())
                    } else {
                        Value::String(rank.into())
                    }
                }
                _ => return None,
            };
            if !catalog::static_field_list(&key)?.into_iter().all(available) {
                return None;
            }
            let mut arguments = if kind == "table" {
                vec![
                    unnamed((*consumer.arguments.get("fields")?).clone()),
                    named("sortby", key),
                ]
            } else {
                vec![unnamed(key)]
            };
            let reverse = kind == "tail";
            if let Some(value) = args.get("reverse") {
                if args.contains_key("order") {
                    return None;
                }
                arguments.push(named("reverse", Value::Bool(value.boolean()? ^ reverse)));
            } else {
                let order = args
                    .get("order")
                    .map_or_else(|| Value::Word("desc".into()), |order| (*order).clone());
                arguments.push(named(
                    "order",
                    if reverse {
                        opposite_order(&order)?
                    } else {
                        order
                    },
                ));
            }
            if let Some(value) = args.get("type") {
                arguments.push(named("type", (*value).clone()));
            }
            Call::new(if kind == "table" { "table" } else { "sort" }, arguments)
        }
        _ => return None,
    };
    call.args.push(named("limit", limit));
    let cql = call.render();
    (short(&cql)
        && parser::read_query(&cql)
            .is_some_and(|query| super::validate::accepts_ordering_advice(&query, &cql)))
    .then_some(cql)
}

fn literal_call(call: &Call) -> Option<catalog::ResolvedCall<'_>> {
    fn literal(value: &Value) -> bool {
        match value {
            Value::Word(_) | Value::String(_) | Value::Number(_) | Value::Bool(_) => true,
            Value::Array(values) => values.iter().all(literal),
            _ => false,
        }
    }
    if !call.args.iter().all(|arg| literal(&arg.value)) {
        return None;
    }
    catalog::resolve(call).filter(|resolved| resolved.diagnostics.is_empty())
}

fn opposite_order(value: &Value) -> Option<Value> {
    if let Value::Array(values) = value {
        return Some(Value::Array(
            values.iter().map(opposite_order).collect::<Option<_>>()?,
        ));
    }
    let order = catalog::static_field_name(value)?.to_ascii_lowercase();
    let opposite = if !order.is_empty() && "ascending".starts_with(&order) {
        "desc"
    } else if !order.is_empty() && "descending".starts_with(&order) {
        "asc"
    } else {
        return None;
    };
    Some(Value::Word(opposite.into()))
}

/// The reader's own text as `own` when it passes, else the general form, for "as in ...".
fn example(own: String, general: &str) -> String {
    if passes(&own) { own } else { general.into() }
}

/// The same for "write ...".
fn passing(own: String, general: &str) -> String {
    if passes(&own) {
        own
    } else {
        format!("{SUCH}{general}")
    }
}

/// The brackets and commas of `text` outside double quotes.
fn structure(text: &str) -> impl Iterator<Item = (usize, char)> {
    let (mut quoted, mut escaped) = (false, false);
    text.char_indices().filter(move |(_, c)| {
        let inside = quoted;
        if !escaped && *c == '"' {
            quoted = !quoted;
        }
        escaped = inside && !escaped && *c == '\\';
        !inside && "()[]{},".contains(*c)
    })
}

/// The top-level parts of `text` between commas.
fn parts(text: &str) -> Vec<&str> {
    let (mut depth, mut start, mut parts) = (0_usize, 0, Vec::new());
    for (at, c) in structure(text) {
        match c {
            ',' if depth == 0 => {
                parts.push(text[start..at].trim());
                start = at + 1;
            }
            ',' => {}
            '(' | '[' | '{' => depth += 1,
            _ => depth = depth.saturating_sub(1),
        }
    }
    parts.push(text[start..].trim());
    parts.retain(|part| !part.is_empty());
    parts
}

/// The values of a list such as `"a", "b"`, `bob|alice` or `"a" or "b"`.
fn list_values(list: &str) -> Option<Vec<Value>> {
    let mut rest = list.trim();
    let mut values = Vec::new();
    while !rest.is_empty() {
        let end = if rest.starts_with('"') {
            let (text, end) = parser::read_name(rest, 0)?;
            values.push(Value::String(text));
            end
        } else if let Some(text) = rest.strip_prefix('\'') {
            let end = text.find('\'')?;
            values.push(Value::String(text[..end].into()));
            end + 2
        } else {
            let end = rest
                .find(|c: char| c.is_whitespace() || ",|".contains(c))
                .unwrap_or(rest.len());
            let word = &rest[..end];
            if word.starts_with('/')
                || word.contains(|c: char| "()[]{}\"=<>?$".contains(c))
                || !word.contains(char::is_alphanumeric)
            {
                return None;
            }
            values.push(match word.parse::<serde_json::Number>() {
                Ok(_) => Value::Number(word.into()),
                Err(_) => Value::String(word.into()),
            });
            end
        };
        rest = rest[end..].trim_start();
        let word = rest.split(|c: char| !c.is_alphanumeric()).next();
        let word = word.unwrap_or_default();
        rest = if word.eq_ignore_ascii_case("or") {
            &rest[2..]
        } else if rest.is_empty() {
            rest
        } else {
            rest.strip_prefix("||")
                .or_else(|| rest.strip_prefix([',', '|']))?
        }
        .trim_start();
    }
    (!values.is_empty()).then_some(values)
}

fn network(text: &str) -> bool {
    text.split_once('/')
        .is_some_and(|(ip, bits)| ip.parse::<IpAddr>().is_ok() && bits.parse::<u8>().is_ok())
}

fn number(text: &str) -> bool {
    text.parse::<serde_json::Number>().is_ok()
}

/// Whether `test` holds for a part of an expression.
fn any(value: &Value, test: fn(&Value) -> bool) -> bool {
    test(value)
        || match value {
            Value::Binary { left, right, .. } => any(left, test) || any(right, test),
            Value::Unary { value, .. } => any(value, test),
            Value::Call(call) => call.args.iter().any(|arg| any(&arg.value, test)),
            _ => false,
        }
}

fn is_duration(value: &Value) -> bool {
    matches!(value, Value::Word(word) if plan::duration(word))
}

fn is_aggregate(value: &Value) -> bool {
    matches!(value, Value::Call(call) if aggregate(&call.name).is_some())
}

/// How many milliseconds before now `now() - 1h`, `ago(1h)` or `-1h` is.
fn before_now(value: &Value) -> Option<u64> {
    let length = |value: &Value| match value {
        Value::Number(number) => number.parse().ok(),
        Value::Word(text) | Value::String(text) => plan::duration_millis(text),
        _ => None,
    };
    let called = |value: &Value, name| matches!(value, Value::Call(call) if call.name == name);
    match value {
        Value::Binary {
            left, op, right, ..
        } if op == "-" && called(left, "now") => length(right),
        Value::Call(call) if called(value, "ago") => {
            call.args.first().and_then(|arg| length(&arg.value))
        }
        Value::Unary { op, value } if op == "-" && any(value, is_duration) => length(value),
        _ => None,
    }
}

fn duration_text(milliseconds: u64) -> String {
    let units = [
        (86_400_000, "d"),
        (3_600_000, "h"),
        (60_000, "m"),
        (1000, "s"),
        (1, "ms"),
    ];
    let (unit, name) = units
        .into_iter()
        .find(|(unit, _)| milliseconds >= *unit && milliseconds.is_multiple_of(*unit))
        .unwrap_or((1, "ms"));
    format!("{}{name}", milliseconds / unit)
}

fn flipped(sign: &str) -> String {
    sign.replace(['<', '>'], if sign.starts_with('<') { ">" } else { "<" })
}

fn calculated(value: &Value) -> bool {
    match value {
        Value::Call(_) | Value::Binary { .. } => true,
        Value::Unary { value, .. } => !matches!(value.as_ref(), Value::Number(_)),
        _ => false,
    }
}

fn aggregate(name: &str) -> Option<&'static Function> {
    catalog::function(name).filter(|spec| spec.effect == Effect::Aggregate)
}

/// `text` as the start of a sentence.
fn sentence(text: &str) -> String {
    text[..1].to_uppercase() + &text[1..]
}

/// The call `text` with its result named `name`.
fn named(text: &str, name: &str) -> Option<String> {
    let (Value::Call(call), _) = parser::read_expression(text, 0, 9)? else {
        return None;
    };
    let spec = catalog::function(&call.name)?;
    let open = text.strip_suffix(')')?.trim_end();
    if spec.name == "groupBy" && call.args.iter().all(|arg| arg.name.is_none()) {
        let own = format!("{open}, function=count(as={name}))");
        return Some(passing(own, "groupBy(user, function=count(as=n))"));
    }
    spec.argument_kind("as")?;
    let separator = if call.args.is_empty() { "" } else { ", " };
    Some(passing(
        format!("{open}{separator}as={name})"),
        "count(as=n)",
    ))
}

/// The CQL form of a stage such as `sort -_count`, `fields a, b`, `limit 5` or `where a > 5`, if
/// its words show one.
fn command(stage: &str) -> Option<String> {
    let stage = stage.split("\n//").next()?.split(" //").next()?.trim();
    let (word, rest) = stage.split_once(char::is_whitespace).unwrap_or((stage, ""));
    let function = match word.to_ascii_lowercase().as_str() {
        "where" | "having" | "filter" | "search" => {
            return Some(rest.trim().to_owned()).filter(|own| passes(own));
        }
        "limit" | "take" => "head",
        "order" => "sort",
        "fields" | "project" | "keep" => "select",
        "dedup" | "distinct" => "groupBy",
        _ => {
            let known = |spec: &&Function| spec.name.eq_ignore_ascii_case(word);
            catalog::FUNCTIONS.iter().find(known)?.name
        }
    };
    let sort = function == "sort";
    let mut names = Vec::new();
    let mut order = "";
    for word in rest.split([',', ' ']).filter(|word| !word.is_empty()) {
        match word.to_ascii_lowercase().as_str() {
            "by" if sort && names.is_empty() => {}
            "asc" if sort && order.is_empty() => order = ", order=asc",
            "desc" if sort && order.is_empty() => order = ", order=desc",
            // One order for all the names, and no clause behind them.
            "by" | "from" => return None,
            _ if !order.is_empty() => return None,
            _ if sort && names.is_empty() && word.starts_with('-') => {
                order = ", order=desc";
                names.push(&word[1..]);
            }
            _ => names.push(word),
        }
    }
    let rows = matches!(function, "head" | "tail") && matches!(names.as_slice(), [n] if number(n));
    if !rows && !names.iter().all(|name| bare_field(name)) {
        return None;
    }
    let list = names.join(", ");
    let own = if names.len() > 1 {
        format!("{function}([{list}]{order})")
    } else {
        format!("{function}({list}{order})")
    };
    Some(own).filter(|own| passes(own))
}

/// What an advisory says about a word that is searched as text, for places where quotes around the
/// word do not help.
fn without_quotes(advice: &str) -> String {
    advice
        .replace(", or quote it to search for the text", "")
        .replace(" Quote it if you meant to search for the text.", "")
}

/// The message for a stage behind an aggregate that searches text. `advice` is what the parser says
/// about its words, and `fields` are the fields that the aggregate left.
pub(super) fn late_text(
    stage: &str,
    advice: &str,
    fields: Option<&BTreeSet<String>>,
) -> Option<String> {
    let follows = |own: &String| passes(&format!("count() | {own}"));
    let Some(mut own) = command(stage).filter(follows) else {
        let advice = without_quotes(advice);
        return (!advice.is_empty())
            .then(|| format!("A text search cannot follow an aggregate. {advice}"));
    };
    // The result of count() is _count.
    let left = |name: &str| fields.is_some_and(|fields| fields.contains(name));
    if let Some((name, end)) = parser::read_name(&own, 0)
        && !own[end..].starts_with('(')
        && !left(&name)
        && left(&format!("_{name}"))
    {
        own.insert(0, '_');
    }
    let word = stage.split_whitespace().next()?;
    Some(format!(
        "{word} is searched as text, and a text search cannot follow an aggregate. Write {own}."
    ))
}

struct Comparison {
    left: Range<usize>,
    left_value: Value,
    /// The sign as it is written, as a filter takes it and as an expression takes it.
    written: &'static str,
    filter: &'static str,
    sign: &'static str,
    right: Range<usize>,
    right_value: Value,
}

struct Reader<'a> {
    input: &'a str,
    pos: usize,
    stage: usize,
    /// Where the stage and its last terms start, in order.
    starts: Vec<usize>,
    call: Range<usize>,
}

impl<'a> Reader<'a> {
    fn at(input: &'a str, stage: &Range<usize>, pos: usize) -> Self {
        Self {
            input,
            pos,
            stage: stage.start,
            starts: vec![pos],
            call: 0..0,
        }
    }
    fn unread(&self) -> Option<Advice> {
        self.placeholder()
            .or_else(|| self.command_list())
            .or_else(|| self.value_list())
            .or_else(|| self.comma_list())
            .or_else(|| self.eval())
            .or_else(|| self.assignment())
            .or_else(|| self.operator())
            .or_else(|| self.comparison())
            .or_else(|| self.named_result())
            .or_else(|| self.separator())
            .or_else(|| self.next_step())
            .or_else(|| self.command_word())
    }
    /// The text in `range`. A form that is not the expected one can end before it starts.
    fn text(&self, range: Range<usize>) -> &'a str {
        self.input.get(range).unwrap_or_default()
    }
    fn rest(&self, at: usize) -> &'a str {
        self.input.get(at..).unwrap_or_default()
    }
    fn skip(&self, at: usize) -> usize {
        self.input.len() - self.rest(at).trim_start().len()
    }
    /// The end of what was read.
    fn end(&self) -> usize {
        self.text(0..self.pos).trim_end().len()
    }
    fn word(&self, at: usize) -> &'a str {
        let rest = self.rest(at);
        let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'));
        &rest[..end.unwrap_or(rest.len())]
    }
    fn is_word(&self, at: usize, word: &str) -> bool {
        self.word(at).eq_ignore_ascii_case(word)
    }
    /// The field name that ends at `end`.
    fn name_before(&self, end: usize) -> Range<usize> {
        let head = self.text(0..end).trim_end();
        let name = head.trim_end_matches(|c: char| c.is_alphanumeric() || "_@#.".contains(c));
        name.len()..head.len()
    }
    fn name(&self, start: usize) -> Option<Range<usize>> {
        let (name, end) = parser::read_name(self.input, start)?;
        let keyword = ["not", "and", "or"]
            .iter()
            .any(|word| self.is_word(start, word));
        (!keyword && !number(&name)).then_some(start..end)
    }
    /// The last term before `end` that is a name with nothing but `not` or `!` behind it.
    fn negatable_name(&self, end: usize) -> Option<(Range<usize>, bool)> {
        self.starts.iter().rev().find_map(|start| {
            let name = self.name(*start).filter(|name| name.end < end)?;
            let between = self.text(name.end..end).trim();
            let negated = between == "!" || between.eq_ignore_ascii_case("not");
            (negated || between.is_empty()).then_some((name, negated))
        })
    }
    /// A comparison that a filter can read: the name, the sign and the value.
    fn filter(&self, start: usize) -> Option<(Range<usize>, &'static str, Range<usize>)> {
        let name = self.name(start)?;
        let at = self.skip(name.end);
        let sign = ["!=", ">=", "<=", "=", ">", "<"]
            .into_iter()
            .find(|sign| self.rest(at).starts_with(sign))?;
        let value = self.skip(at + sign.len());
        let (_, end) = parser::read_value(self.input, value)?;
        Some((name, sign, value..end))
    }
    /// The bracket that closes the one at `open`.
    fn closing(&self, open: usize) -> Option<usize> {
        let mut depth = 0_usize;
        structure(self.rest(open)).find_map(|(at, c)| {
            match c {
                ',' => {}
                '(' | '[' | '{' => depth += 1,
                _ => depth = depth.saturating_sub(1),
            }
            (depth == 0).then_some(open + at)
        })
    }
    /// The name of the function whose argument is unfinished, and where that argument starts.
    fn enclosing(&self) -> Option<(Range<usize>, usize)> {
        let mut open = Vec::new();
        for (at, c) in structure(self.text(self.stage..self.pos)) {
            let at = self.stage + at;
            match c {
                '(' | '[' | '{' => open.push((c, at, at + 1)),
                ',' => {
                    if let Some(last) = open.last_mut() {
                        last.2 = at + 1;
                    }
                }
                _ => drop(open.pop()),
            }
        }
        let &(_, at, argument) = open.iter().rev().find(|(c, ..)| *c == '(')?;
        let head = self.text(0..at);
        let name = head.trim_end_matches(|c: char| c.is_alphanumeric() || "_:.".contains(c));
        Some((name.len()..at, self.skip(argument)))
    }
    /// The whole call of `function` with `text` in place of `part`.
    fn edited(&self, function: &Range<usize>, part: Range<usize>, text: &str) -> Option<Advice> {
        let end = self.closing(function.end)? + 1;
        let (head, tail) = (function.start..part.start, part.end..end);
        let own = format!("{}{text}{}", self.text(head), self.text(tail));
        Some((function.start..end, own))
    }
    /// "write CQL", with where to put it when other filters stand beside `range`, because a
    /// function cannot stand between filters.
    fn write_step(&self, range: &Range<usize>, cql: &str) -> String {
        let before = self.text(self.stage..range.start).trim_end();
        let after = self.rest(range.end).trim_start();
        let last = before.rsplit([' ', '\t', '\n', '(']).next();
        if last.is_some_and(|word| word.eq_ignore_ascii_case("or"))
            || self.is_word(self.skip(range.end), "or")
        {
            format!(
                "write a branch of case for each, as in case {{ a=1; {} }}.",
                cql.trim_start_matches(SUCH)
            )
        } else if (matches!(before, "" | "!") || before.eq_ignore_ascii_case("not"))
            && (after.is_empty() || after.starts_with(['|', '}', ';']))
        {
            format!("write {cql}.")
        } else {
            format!("write {cql} as a step of its own, between pipes.")
        }
    }
    fn sign(&self, at: usize) -> Option<(&'static str, &'static str, &'static str)> {
        SIGNS
            .into_iter()
            .find(|(written, ..)| self.rest(at).starts_with(written))
    }
    /// The comparison of two expressions at `start`.
    fn compare(&self, start: usize) -> Option<Comparison> {
        let (left_value, left) = parser::read_expression(self.input, start, 3)?;
        let at = self.skip(left);
        let (written, filter, sign) = self.sign(at)?;
        let right = self.skip(at + written.len());
        let (right_value, end) = if self.rest(right).starts_with('/') {
            let (_, end) = parser::read_value(self.input, right)?;
            (Value::String(self.text(right..end).into()), end)
        } else {
            parser::read_expression(self.input, right, 3)?
        };
        Some(Comparison {
            left: start..left,
            left_value,
            written,
            filter,
            sign,
            right: right..end,
            right_value,
        })
    }
    /// One side of a comparison for test(), with relative times as milliseconds.
    fn operand(&self, range: &Range<usize>, value: &Value) -> Option<String> {
        if let Some(milliseconds) = before_now(value) {
            return Some(format!("now() - {milliseconds}"));
        }
        match value {
            Value::Word(word) if plan::duration(word) => {
                plan::duration_millis(word).map(|n| n.to_string())
            }
            value if any(value, is_duration) => None,
            _ => Some(self.text(range.clone()).into()),
        }
    }
    /// "write test(...)" for the comparison.
    fn test(&self, c: &Comparison, general: &str) -> String {
        let left = self.operand(&c.left, &c.left_value);
        let right = self.operand(&c.right, &c.right_value);
        let own = left
            .zip(right)
            .map(|(left, right)| format!("test({left} {} {right})", c.sign));
        self.write_step(
            &(c.left.start..c.right.end),
            &passing(own.unwrap_or_default(), general),
        )
    }
    fn comparison(&self) -> Option<Advice> {
        self.starts.iter().find_map(|start| {
            // The term behind a negation has a start of its own.
            if self.is_word(*start, "not") || self.rest(*start).starts_with('!') {
                return None;
            }
            let c = self.compare(*start)?;
            let (end, message) = self
                .range(&c)
                .or_else(|| Some((c.right.end, self.compared(&c)?)))?;
            (*start..end)
                .contains(&self.pos)
                .then_some((*start..end, message))
        })
    }
    /// `5 < a < 10` or `a>5<10`, with the end of the second value.
    fn range(&self, c: &Comparison) -> Option<(usize, String)> {
        let at = self.skip(c.right.end);
        let (written, second, _) = self.sign(at)?;
        let (Value::Number(high), end) =
            parser::read_expression(self.input, self.skip(at + written.len()), 3)?
        else {
            return None;
        };
        let (name, first, low) = match (&c.left_value, &c.right_value) {
            (Value::Number(low), Value::Word(name)) => (name, flipped(c.filter), low),
            (Value::Word(name), Value::Number(low)) => (name, c.filter.into(), low),
            _ => return None,
        };
        let own = format!("({name}{first}{low} {name}{second}{high})");
        let cql = passing(own, "(bytes>5 bytes<10)");
        let message = format!("A comparison has one sign. For a range, write {cql}.");
        Some((end, message))
    }
    fn compared(&self, c: &Comparison) -> Option<String> {
        let range = c.left.start..c.right.end;
        let (left, right) = (self.text(c.left.clone()), self.text(c.right.clone()));
        let equality = matches!(c.sign, "==" | "!=");
        if equality && c.written != c.filter {
            let name = match (&c.left_value, &c.right_value) {
                (Value::Word(null), Value::Word(name) | Value::String(name))
                    if null.eq_ignore_ascii_case("null")
                        && !name.eq_ignore_ascii_case("null")
                        && !right.starts_with('/') =>
                {
                    Some(name)
                }
                (Value::Word(name) | Value::String(name), Value::Word(null))
                    if null.eq_ignore_ascii_case("null") && !name.eq_ignore_ascii_case("null") =>
                {
                    Some(name)
                }
                _ => None,
            };
            if let Some(name) = name {
                let replacement = presence_filter(name, c.filter == "=");
                if passes(&replacement) {
                    return Some(format!(
                        "Use a wildcard to check field presence. Write {replacement}."
                    ));
                }
            }
        }
        match &c.left_value {
            Value::Call(call) if aggregate(&call.name).is_some() => {
                return Some(self.aggregate_result(call, c));
            }
            Value::Unary { value, .. } if c.sign == "==" => {
                let Value::Word(name) = value.as_ref() else {
                    return None;
                };
                let cql = passing(format!("not {name}={right}"), "not user=\"bob\"");
                return Some(format!("A minus sign excludes nothing. Write {cql}."));
            }
            Value::Binary { op, .. }
                if op == "-"
                    && equality
                    && !left.contains([' ', '(', ')'])
                    && matches!(c.right_value, Value::String(_) | Value::Word(_)) =>
            {
                let own = format!("{}{}{right}", quote(left), c.filter);
                let cql = passing(own, "\"user-agent\"=\"x\"");
                return Some(format!(
                    "A field name with - in it needs double quotes. Write {cql}."
                ));
            }
            Value::Number(number) => {
                let Value::Word(name) = &c.right_value else {
                    return None;
                };
                let cql = passing(format!("{name}{}{number}", flipped(c.filter)), "bytes>5");
                return Some(format!("The field stands first. Write {cql}."));
            }
            // Results of different steps need more than one change.
            value if any(value, is_aggregate) => return None,
            value if calculated(value) && before_now(&c.right_value).is_none() => {
                let test = self.test(c, CALCULATED);
                return Some(format!("{FIXED} To compare a calculated value, {test}"));
            }
            Value::Word(_) | Value::String(_) => {}
            _ => return None,
        }
        if before_now(&c.right_value).is_some() {
            return Some(self.relative_time(c));
        }
        match &c.right_value {
            Value::Call(call) if c.sign == "==" && aggregate(&call.name).is_some() => {
                let cql = self.write_step(&range, &named(right, left)?);
                Some(format!(
                    "A function names its result with as=. {}",
                    sentence(&cql)
                ))
            }
            value if any(value, is_aggregate) => None,
            Value::Word(_) if equality => {
                let cql = passing(format!("{left}{}{right}", c.filter), "user=\"bob\"");
                let test = self.test(c, "test(a == b)");
                Some(format!(
                    "{FIXED} For the text {right}, write {cql}. For another field, {test}"
                ))
            }
            Value::Word(word) => {
                let what = if plan::duration(word) {
                    "To compare with a time span"
                } else {
                    "To compare two fields"
                };
                let test = self.test(c, "test(a > b)");
                Some(format!("{FIXED} {what}, {test}"))
            }
            value if !calculated(value) => {
                let cql = passing(format!("{left}{}{right}", c.filter), "user=\"bob\"");
                (c.written != c.filter)
                    .then(|| format!("A filter has no {} sign. Write {cql}.", c.written))
            }
            _ if c.written == "=" => {
                let step = passing(format!("{left} := {right}"), "x := a + b");
                let step = self.write_step(&range, &step);
                let test = self.test(c, CALCULATED);
                Some(format!(
                    "{FIXED} To calculate {left}, {step} To compare the two, {test}"
                ))
            }
            _ => {
                let test = self.test(c, CALCULATED);
                Some(format!(
                    "{FIXED} To compare with a calculated value, {test}"
                ))
            }
        }
    }
    fn relative_time(&self, c: &Comparison) -> String {
        let test = self.test(c, "test(@timestamp > now() - 3600000)");
        let search = if self.text(c.left.clone()) == "@timestamp" && c.sign.starts_with('>') {
            let span = before_now(&c.right_value).map(duration_text);
            let own = format!("setTimeInterval(start={})", span.unwrap_or_default());
            format!(
                " Set the time range of the search, or begin the query with {}.",
                passing(own, "setTimeInterval(start=1h)")
            )
        } else {
            String::new()
        };
        format!("A filter cannot calculate a time.{search} To compare the times, {test}")
    }
    /// `count() > 5`: the result exists only in the next step.
    fn aggregate_result(&self, call: &Call, c: &Comparison) -> String {
        let only = |call: &Call| {
            let (outputs, _) = catalog::aggregate_outputs(call)?;
            outputs.into_iter().next()
        };
        let output = only(call).unwrap_or_default();
        let (left, right) = (self.text(c.left.clone()), self.text(c.right.clone()));
        let compared = format!("{}{}{right}", field(&output), c.filter);
        // The steps before this one, in the same query or branch.
        let mut open = vec![0];
        for (at, c) in structure(self.text(0..self.stage)) {
            match c {
                '{' => open.push(at + 1),
                '}' => drop(open.pop()),
                _ => {}
            }
        }
        let grouped = self
            .text(open.last().copied().unwrap_or(0)..self.stage)
            .trim_end()
            .strip_suffix('|')
            .and_then(parser::read_query)
            .is_some_and(|earlier| {
                earlier.steps.iter().any(|step| {
                    matches!(step, Step::Call(group) if group.name == "groupBy"
                        && catalog::aggregate_outputs(group)
                            .is_some_and(|(outputs, _)| outputs.contains(&output)))
                })
            });
        if grouped {
            let cql = passing(compared, "_count>5");
            format!("A step before this one has the result in a field. Write {cql}.")
        } else {
            let cql = passing(format!("{left} | {compared}"), "count() | _count>5");
            format!(
                "A filter cannot use the result of {}() in the same step. Compare it in the next one: write {cql}.",
                call.name
            )
        }
    }
    /// `user in ("a", "b")`, `src_ip in 10.0.0.0/8`, `"x" in user`
    fn membership(&self) -> Option<Advice> {
        let word = self.pos.checked_sub(2)?;
        if !self.input.get(word..self.pos)?.eq_ignore_ascii_case("in") {
            return None;
        }
        let (name, negated) = self.negatable_name(word)?;
        let field = self.text(name.clone());
        let open = self.skip(self.pos);
        let (range, message) = if self.rest(open).starts_with(['(', '[']) {
            let close = self.closing(open)?;
            let range = name.start..close + 1;
            let list = self.text(open + 1..close);
            (
                range.clone(),
                self.list_message(field, list, negated, &range)?,
            )
        } else if field.starts_with('"') {
            let searched = self.name(open)?;
            let (text, _) = parser::read_name(self.input, name.start)?;
            let own = format!(
                "{}{}{}",
                self.text(searched.clone()),
                if negated { "!=" } else { "=" },
                quote(&format!("*{text}*"))
            );
            let cql = passing(own, "user=\"*x*\"");
            let message = format!("To find text inside a field, write {cql}.");
            (name.start..searched.end, message)
        } else {
            let list = self
                .rest(open)
                .split([' ', '\r', '\n', '|', ')', '}'])
                .next()?;
            if !network(list.trim_matches('"')) {
                return None;
            }
            let range = name.start..open + list.len();
            (
                range.clone(),
                self.list_message(field, list, negated, &range)?,
            )
        };
        Some((range, format!("CQL has no in operator. {message}")))
    }
    fn list_message(
        &self,
        field: &str,
        list: &str,
        negated: bool,
        range: &Range<usize>,
    ) -> Option<String> {
        let (low, high) = ["..", " TO ", " to "]
            .iter()
            .find_map(|between| list.split_once(between))
            .unwrap_or_default();
        let (low, high) = (low.trim(), high.trim());
        if number(low) && number(high) {
            let not = if negated { "not " } else { "" };
            let own = format!("{not}({field}>={low} {field}<={high})");
            let cql = passing(own, "(port>=1 port<=5)");
            return Some(format!("For a range, write {cql}."));
        }
        let values = list_values(list)?;
        let negation = if negated { "!" } else { "" };
        let addresses = |value: &Value| value.text().is_some_and(network);
        let (what, cql) = if values.iter().any(addresses) {
            let list = match values.as_slice() {
                [only] => only.render(),
                _ => Value::Array(values).render(),
            };
            (
                "To find the addresses of a network",
                passing(
                    format!("{negation}cidr({field}, subnet={list})"),
                    "cidr(src_ip, subnet=\"10.0.0.0/8\")",
                ),
            )
        } else {
            let own = format!(
                "{negation}in({field}, values={})",
                Value::Array(values).render()
            );
            (
                "For a list of values",
                passing(own, "in(user, values=[\"a\", \"b\"])"),
            )
        };
        Some(format!("{what}, {}", self.write_step(range, &cql)))
    }
    /// `user=("a" or "b")`, `user != [bob, alice]`, `FileName=in(["a"])`, `x has_any ("a", "b")`
    fn value_list(&self) -> Option<Advice> {
        self.starts.iter().find_map(|start| {
            let name = self.name(*start)?;
            let at = self.skip(name.end);
            let Some((written, sign, _)) = self.sign(at) else {
                return self.list_operator(name);
            };
            let mut at = self.skip(at + written.len());
            if self.is_word(at, "in") {
                at += 2;
            }
            if !self.rest(at).starts_with(['(', '[', '{']) {
                return None;
            }
            let close = self.closing(at).filter(|close| *close >= self.pos)?;
            let range = *start..close + 1;
            let list = self.text(at + 1..close).trim();
            let inner = list
                .strip_prefix('[')
                .and_then(|list| list.strip_suffix(']'));
            let (field, list) = (self.text(name), inner.unwrap_or(list));
            let message = self.list_message(field, list, sign == "!=", &range)?;
            Some((
                range,
                format!("A filter compares a field with one value. {message}"),
            ))
        })
    }
    fn list_operator(&self, name: Range<usize>) -> Option<Advice> {
        let operator = self.rest(self.skip(name.end)).split([' ', '(']).next()?;
        let form = match operator.to_ascii_lowercase().as_str() {
            "has_any" => "in(user, values=[\"*a*\", \"*b*\"], ignoreCase=true)",
            "has_all" => "user=/a/i user=/b/i",
            "in~" => "in(user, values=[\"a\", \"b\"], ignoreCase=true)",
            _ => return None,
        };
        let message = format!("CQL has no {operator} operator. Write a filter such as {form}.");
        Some((name.start..self.skip(name.end) + operator.len(), message))
    }
    /// `port=80,443`
    fn comma_list(&self) -> Option<Advice> {
        let start = *self.starts.last()?;
        let (name, sign, value) = self.filter(start)?;
        if value.end != self.end() || !matches!(sign, "=" | "!=") {
            return None;
        }
        let mut end = value.end;
        while self.rest(self.skip(end)).starts_with(',') {
            let next = self.skip(self.skip(end) + 1);
            (_, end) = parser::read_value(self.input, next)?;
        }
        let list = self.text(value.start..end);
        if end == value.end || list.contains('\n') || self.sign(self.skip(end)).is_some() {
            return None;
        }
        let message = self.list_message(self.text(name), list, sign == "!=", &(start..end))?;
        Some((
            start..end,
            format!("A filter compares a field with one value. {message}"),
        ))
    }
    /// `table user, host`
    fn command_list(&self) -> Option<Advice> {
        let stage = self
            .rest(self.stage)
            .split(['|', '\n', '}', ';'])
            .next()?
            .trim_end();
        let read = self.text(self.stage..self.pos);
        if !self.rest(self.pos).starts_with(',') || read.trim() == self.word(self.stage) {
            return None;
        }
        let message = format!("A step is a function call. Write {}.", command(stage)?);
        Some((self.stage..self.stage + stage.len(), message))
    }
    /// `lookup a, b`
    fn command_word(&self) -> Option<Advice> {
        let word = self.word(self.stage);
        let end = self.stage + word.len();
        let next = self.skip(end);
        let hint = parser::bare_command_word_hint(word)
            .filter(|_| next > end && !self.rest(next).starts_with([':', '=', '!', '<', '>']))?;
        let hint = without_quotes(hint);
        let message = format!("{word} is not a query-language command here.{hint}");
        Some((self.stage..end, message))
    }
    /// `eval x := 5`, `eval(x := 5)`, `let x = a / 2`
    fn eval(&self) -> Option<Advice> {
        let word = self.word(self.stage);
        let known = ["let", "eval", "extend", "set"];
        known
            .iter()
            .find(|known| word.eq_ignore_ascii_case(known))?;
        let next = self.skip(self.stage + word.len());
        let open = self.rest(next).starts_with('(');
        let name = self.name(next + usize::from(open))?;
        let at = self.skip(name.end);
        let signs = [":=", "="];
        let sign = signs
            .iter()
            .find(|sign| self.rest(at).starts_with(**sign))?;
        let value = self.skip(at + sign.len());
        let (_, value_end) = parser::read_expression(self.input, value, 0)?;
        let closed = open && self.rest(value_end).starts_with(')');
        let range = self.stage..value_end + usize::from(closed);
        let (name, value) = (self.text(name), self.text(value..value_end));
        let cql = passing(format!("{name} := {value}"), "x := a + b");
        let message = format!("An assignment needs no {word}. Write {cql}.");
        range.contains(&self.pos).then_some((range, message))
    }
    /// `x += 1`, `a=1 x := 5`
    fn assignment(&self) -> Option<Advice> {
        let head = self.text(0..self.pos);
        let sign = head.chars().next_back().filter(|c| ":+-*".contains(*c))?;
        let name = self.name_before(self.pos - 1);
        if !self.rest(self.pos).starts_with('=')
            || self.sign(self.pos).is_some_and(|(sign, ..)| sign != "=")
            || name.is_empty()
            || name.start < self.stage
        {
            return None;
        }
        let target = self.text(name.clone());
        let value = self.skip(self.pos + 1);
        let (_, end) = parser::read_expression(self.input, value, 0)?;
        let value = self.text(value..end);
        if sign != ':' {
            let cql = passing(format!("{target} := {target} {sign} {value}"), "x := x + 1");
            return Some((
                name.start..end,
                format!("CQL has no {sign}= sign. Write {cql}."),
            ));
        }
        let cql = passing(format!("{target} := {value}"), "x := a + b");
        let range = name.start..end;
        let step = sentence(&self.write_step(&range, &cql));
        Some((range, format!("An assignment is a step of its own. {step}")))
    }
    /// Where the unfinished value of an assignment or an argument starts.
    fn expression_start(&self) -> Option<usize> {
        let argument = self.enclosing().map(|(_, argument)| argument);
        let start = argument.unwrap_or(self.stage);
        let Some(name) = self.name(start) else {
            return argument;
        };
        let at = self.skip(name.end);
        if argument.is_none() {
            let assigned = self.rest(at).starts_with(":=");
            return assigned.then(|| self.skip(at + 2));
        }
        let named = matches!(self.sign(at), Some(("=", ..)));
        Some(if named { self.skip(at + 1) } else { start })
    }
    /// Forms that an expression does not have: `? :`, `then`, `case {`, `and`, `or`, `^`, `**`, ` . `
    fn operator(&self) -> Option<Advice> {
        let start = self.expression_start()?;
        let end = self.end();
        let left = self.input.get(start..end)?;
        let rest = self.rest(self.pos);
        if rest.starts_with('{') && left.eq_ignore_ascii_case("case") && self.enclosing().is_none()
        {
            let target = self.text(self.name(self.stage)?);
            let own = format!("case {{ a>5 | {target} := \"x\"; * | {target} := \"y\" }}");
            let cql = passing(own, "case { a>5 | x := \"x\"; * | x := \"y\" }");
            let message = format!(
                "case is a step and has no value. Assign the field in each branch: write {cql}."
            );
            let end = self.closing(self.pos).map_or(self.pos, |close| close + 1);
            return Some((self.stage..end, message));
        }
        if let Some((sign, message)) = self.condition(left) {
            return Some((self.pos..self.pos + sign, message.into()));
        }
        let (sign, base, next) = if left.ends_with("**") {
            ("**", self.text(0..end - 2).trim_end().len(), self.pos)
        } else if (rest.starts_with('^') || rest.starts_with(". ")) && end < self.pos {
            (&rest[..1], end, self.skip(self.pos + 1))
        } else {
            return None;
        };
        let (_, next_end) = parser::read_expression(self.input, next, 9)?;
        let (base, next) = (self.text(start..base), self.text(next..next_end));
        // A longer calculation has an order that the text alone does not show.
        let own = |own: String| if bare_field(base) { own } else { String::new() };
        let message = if sign == "." {
            let own = own(format!("format(\"%s%s\", field=[{base}, {next}])"));
            let cql = passing(own, "format(\"%s%s\", field=[a, b])");
            format!("A dot does not join text. Write {cql}.")
        } else {
            let own = own(format!("math:pow({base}, exponent={next})"));
            let cql = passing(own, "math:pow(a, exponent=2)");
            format!("CQL has no {sign} operator. Write {cql}.")
        };
        Some((start..next_end, message))
    }
    /// `a > 5 ? "x" : "y"`, `if(a > 5) then "x" else "y"`, `test(a > 1 and b > 2)`, `x := a or b`,
    /// with the length of the sign.
    fn condition(&self, left: &str) -> Option<(usize, &'static str)> {
        let rest = self.rest(self.pos);
        if rest.starts_with('?') {
            return Some((1, CONDITION));
        }
        let word = self.word(self.pos).to_ascii_lowercase();
        if word == "then" && left.starts_with("if") && left.ends_with(')') {
            return Some((4, RESULTS));
        }
        let function = self.enclosing().map(|(function, _)| self.text(function));
        let test = function == Some("test");
        if word == "and" || rest.starts_with("&&") {
            Some((word.len().max(2), if test { TEST_BOTH } else { BOTH }))
        } else if word == "or" || rest.starts_with("||") {
            Some((2, if test { TEST_EITHER } else { EITHER }))
        } else {
            None
        }
    }
    /// `count() as n`, `sum(bytes) by user`, `rename(a as b)`, `sort(_count desc)`,
    /// `count(distinct user)`
    fn named_result(&self) -> Option<Advice> {
        let end = self.end();
        let call = self.call.clone();
        if call.end == end && !call.is_empty() {
            let mut by = self.pos;
            let mut name = None;
            if self.is_word(by, "as") {
                let given = self.name(self.skip(by + 2))?;
                by = self.skip(given.end);
                name = Some(given);
            }
            if self.is_word(by, "by") {
                return self.grouped(call, by + 2, name);
            }
            let name = name?;
            let cql = named(self.text(call.clone()), self.text(name.clone()))?;
            let message = format!("A function names its result with as=. Write {cql}.");
            return Some((call.start..name.end, message));
        }
        let (function, _) = self.enclosing()?;
        let spec = catalog::function(self.text(function.clone()))?;
        let word = self.word(self.pos);
        let before = self.name_before(end);
        let old = self.text(before.clone());
        let order = word.to_ascii_lowercase();
        let (fact, (range, own), general) = if word.eq_ignore_ascii_case("as") && !old.is_empty() {
            let name = self.name(self.skip(self.pos + 2))?;
            let new = self.text(name.clone());
            if spec.name == "rename" {
                let text = format!("field={old}, as={new}");
                (
                    "The new name is an argument of its own.",
                    self.edited(&function, before.start..name.end, &text)?,
                    "rename(field=a, as=b)",
                )
            } else if spec.effect == Effect::Aggregate {
                spec.argument_kind("as")?;
                (
                    "A function names its result with as=.",
                    self.edited(&function, end..name.end, &format!(", as={new}"))?,
                    "count(as=n)",
                )
            } else {
                let own = format!("rename(field={old}, as={new})");
                let cql = passing(own, "rename(field=a, as=b)");
                let message = format!(
                    "A list of fields gives no new names. Write {cql} as a step of its own."
                );
                return Some((before.start..name.end, message));
            }
        } else if spec.name == "sort" && matches!(order.as_str(), "asc" | "desc") {
            let part = end..self.pos + word.len();
            (
                "The order is an argument of its own.",
                self.edited(&function, part, &format!(", order={order}"))?,
                "sort(_count, order=desc)",
            )
        } else if spec.name == "count" && old.eq_ignore_ascii_case("distinct") {
            let name = self.name(self.pos)?;
            let text = format!("{}, distinct=true", self.text(name.clone()));
            (
                "distinct is an argument of its own.",
                self.edited(&function, before.start..name.end, &text)?,
                "count(user, distinct=true)",
            )
        } else {
            return None;
        };
        Some((range, format!("{fact} Write {}.", passing(own, general))))
    }
    fn grouped(&self, call: Range<usize>, by: usize, name: Option<Range<usize>>) -> Option<Advice> {
        let text = self.text(call.clone());
        aggregate(text.split('(').next()?)?;
        let mut names = vec![self.name(self.skip(by))?];
        while let end = self.skip(names.last()?.end)
            && self.rest(end).starts_with(',')
        {
            names.push(self.name(self.skip(end + 1))?);
        }
        let end = names.last()?.end;
        let names: Vec<_> = names.into_iter().map(|name| self.text(name)).collect();
        let function = match name {
            Some(name) => named(text, self.text(name))?,
            None => text.into(),
        };
        let own = format!("groupBy([{}], function={function})", names.join(", "));
        let cql = passing(own, "groupBy(user, function=count())");
        Some((
            call.start..end,
            format!("CQL groups with groupBy(). Write {cql}."),
        ))
    }
    /// The end of a comparison, an assignment or a function call that starts at `start`, and
    /// whether it is a comparison.
    fn step(&self, start: usize) -> Option<(usize, bool)> {
        if let Some((_, _, value)) = self.filter(start) {
            return Some((value.end, true));
        }
        let name = self.name(start)?;
        let (_, end) = if self.rest(name.end).starts_with('(') {
            parser::read_expression(self.input, start, 9)?
        } else {
            let at = self.skip(name.end);
            let value = self.rest(at).starts_with(":=").then(|| self.skip(at + 2))?;
            parser::read_expression(self.input, value, 0)?
        };
        Some((end, false))
    }
    /// `user=bob, host=x`, `x := 5; y := 6`, `count();`
    fn separator(&self) -> Option<Advice> {
        let (sign, name) = match self.rest(self.pos).chars().next()? {
            ',' => (',', "comma"),
            ';' => (';', "semicolon"),
            _ => return None,
        };
        // Inside an argument or a branch these characters have a meaning of their own.
        if self.enclosing().is_some() {
            return None;
        }
        let range = self.pos..self.pos + 1;
        let next = self.skip(self.pos + 1);
        if sign == ';' && self.rest(next).is_empty() {
            return Some((
                range,
                "A query does not end with a semicolon. Remove it.".into(),
            ));
        }
        let start = *self.starts.last()?;
        let (left_end, left_filter) = self.step(start)?;
        let (right_end, right_filter) = self.step(next)?;
        if left_end != self.end() {
            return None;
        }
        let mut left = self.text(start..left_end).to_owned();
        let right = self.text(next..right_end);
        // let x = 5; y=6
        if self.is_word(self.stage, "let") && start > self.stage {
            left = left.replacen('=', ":=", 1);
        } else if left_filter && right_filter && sign == ',' {
            let cql = example(format!("{left} {right}"), "user=\"bob\" host=\"x\"");
            let message = format!(
                "A comma does not stand between filters. Write a space or and, as in {cql}."
            );
            return Some((range, message));
        }
        let cql = example(format!("{left} | {right}"), "x := 5 | y := 6");
        let message = format!("A {name} does not stand between steps. Write a pipe, as in {cql}.");
        Some((range, message))
    }
    /// `user="a" || host="b"`
    fn double_pipe(&self) -> Option<Advice> {
        let first = self.text(0..self.pos).strip_suffix('|')?;
        let left = self.starts.iter().rev().find_map(|start| {
            let (_, _, value) = self.filter(*start)?;
            (value.end == first.trim_end().len()).then(|| self.text(*start..value.end))
        });
        let advice = if self.expression_start().is_some() {
            "For either of two conditions, write if(a > 1, then=true, else=b > 2).".into()
        } else {
            let next = self.skip(self.pos + 1);
            let own = left
                .zip(self.filter(next))
                .map(|(left, (_, _, value))| format!("{left} or {}", self.text(next..value.end)));
            let cql = example(own.unwrap_or_default(), "user=\"a\" or host=\"b\"");
            format!("Between filters, write or, as in {cql}.")
        };
        let message = format!("|| is read as two pipes with nothing between them. {advice}");
        Some((first.len()..self.pos + 1, message))
    }
    /// A complete step with the next one right behind it.
    fn next_step(&self) -> Option<Advice> {
        let end = self.end();
        let (next, _) = self.step(self.pos)?;
        // The platform can read another name in front of a parenthesis as text.
        let name = self.text(self.stage..end).split('(').next()?;
        let known = name.contains(":=") || catalog::function(name).is_some();
        if !known || self.enclosing().is_some() {
            return None;
        }
        let (step, following) = (self.text(self.stage..end), self.text(self.pos..next));
        let cql = example(format!("{step} | {following}"), "count(as=n) | n>5");
        let mut message =
            format!("A step ends before this. Write a pipe between the two, as in {cql}.");
        if self.text(end..self.pos).contains('\n') {
            message += " Check two separate queries one at a time.";
        }
        Some((self.pos..next, message))
    }
    /// `aid=<aid>`
    fn placeholder(&self) -> Option<Advice> {
        let (name, _) = self.rest(self.pos).strip_prefix('<')?.split_once('>')?;
        let field = self.name_before(self.text(0..self.pos).trim_end().strip_suffix('=')?.len());
        let word = |c: char| c.is_alphanumeric() || "_- .".contains(c);
        if field.is_empty() || !name.starts_with(char::is_alphanumeric) || !name.chars().all(word) {
            return None;
        }
        let own = format!("{}=\"value\"", self.text(field));
        let cql = example(own, "user=\"value\"");
        let message =
            format!("<{name}> is a placeholder. Write a value in its place, as in {cql}.");
        Some((self.pos..self.pos + name.len() + 2, message))
    }
    /// `bytes / 1024 > 10`, `path=/usr/bin/bash`
    fn slash(&self) -> Option<Advice> {
        self.starts.iter().rev().find_map(|start| {
            let name = self.name(*start);
            let found = name.as_ref().map_or(*start, |name| self.skip(name.end));
            if self.rest(found).starts_with('/') {
                let pos = found;
                let starts = self.starts.clone();
                let call = self.call.clone();
                let reader = Reader {
                    pos,
                    starts,
                    call,
                    ..*self
                };
                return reader.eval().or_else(|| reader.comparison());
            }
            let sign = ["!=", "=~", "="]
                .into_iter()
                .find(|sign| self.rest(found).starts_with(sign))?;
            let value = self.skip(found + sign.len());
            let (range, message) = path(self.input, name?, literal_path_sign(sign), value)?;
            let regex = parser::read_value(self.input, value);
            let complete = regex.is_some_and(|(_, end)| end == range.end);
            (!complete).then_some((range, message))
        })
    }
    /// `tags[*]="x"`, `items[].name="x"`
    fn array_element(&self) -> Option<Advice> {
        let ends_here = |start: &usize| self.name(*start).filter(|name| name.end == self.pos);
        let name = self.starts.iter().rev().find_map(ends_here)?;
        let rest = self.rest(self.pos);
        let member = rest
            .strip_prefix("[*]")
            .or_else(|| rest.strip_prefix("[]"))?;
        let after = member.trim_start_matches(|c: char| c.is_alphanumeric() || "_.".contains(c));
        if !after.trim_start().starts_with(['=', '!']) {
            return None;
        }
        let example = if after.len() < member.len() {
            "objectArray:exists(\"items[]\", condition={items.name=\"x\"})"
        } else {
            "array:contains(\"tags[]\", value=\"x\")"
        };
        let message = format!(
            "A filter reads one element of an array, such as {}[0]. To look at every element, write a function such as {example}.",
            self.text(name.clone())
        );
        Some((name.start..self.input.len() - after.len(), message))
    }
    /// `if(FileName=/x/i, ...)`, `regex(/x/i, field=FileName)`
    fn regex_argument(&self) -> Option<Advice> {
        let (Pattern::Regex { pattern, flags }, end) = parser::read_value(self.input, self.pos)?
        else {
            return None;
        };
        let (function, argument) = self.enclosing()?;
        let spec = catalog::function(self.text(function.clone()))?;
        let regex = self.text(self.pos..end);
        let pattern = quote(&pattern);
        let flags = match flags.as_str() {
            "" => String::new(),
            flags => format!(", flags={}", quote(flags)),
        };
        let given = self
            .text(argument..self.end())
            .strip_suffix('=')
            .map(str::trim);
        let Some(name) = given.filter(|name| spec.argument_kind(name).is_none()) else {
            let (range, own) = self.edited(&function, self.pos..end, &(pattern + &flags))?;
            let cql = passing(own, "regex(\"x\", field=FileName, flags=\"i\")");
            let message = format!("A function takes a regex in double quotes. Write {cql}.");
            return Some((range, message));
        };
        if spec.name == "test" {
            let cql = example(format!("{name}={regex}"), "FileName=/x/");
            let message = format!(
                "test() compares calculated values. For a regex, write a filter, as in {cql}."
            );
            return Some((function.start..self.closing(function.end)? + 1, message));
        }
        let own = format!("regex({pattern}, field={name}{flags})");
        let cql = passing(own, "regex(\"x\", field=FileName)");
        let message = format!(
            "In {}(), = gives an argument its name. For a regex as the condition, write {cql}.",
            spec.name
        );
        Some((argument..end, message))
    }
}

/// The advice for the value of `field` at `value`, which begins with a slash.
fn path(input: &str, field: Range<usize>, sign: &str, value: usize) -> Option<Advice> {
    let text = input[value..].split_whitespace().next()?;
    let plain = |c: char| c.is_alphanumeric() || "/_-.~*%:@+".contains(c);
    if !text.starts_with('/') || !text.chars().all(plain) || text.contains(".*") {
        return None;
    }
    let own = format!("{}{sign}{}", &input[field], quote(text));
    let cql = passing(own, "path=\"/usr/bin/bash\"");
    let message = format!(
        "A value that begins with / is a regex and ends with a second /. For a path, write {cql}."
    );
    Some((value..value + text.len(), message))
}

fn literal_path_sign(sign: &str) -> &str {
    if sign == "=~" { "=" } else { sign }
}

/// The advice for regex flags that are the rest of a path.
pub(super) fn path_flags(query: &str, stage: Range<usize>, regex: &str) -> Option<String> {
    // Flags in the wrong case are flags.
    let flags = regex.rsplit('/').next()?;
    if flags.chars().all(|c| "gmidfGMIDF".contains(c)) {
        return None;
    }
    let at = stage.start + query.get(stage.clone())?.find(regex)?;
    let head = query[..at].trim_end();
    let sign = ["!=", "=~", "="]
        .into_iter()
        .find(|sign| head.ends_with(sign))?;
    let name = Reader::at(query, &stage, at).name_before(head.strip_suffix(sign)?.len());
    let (_, message) = path(query, name, literal_path_sign(sign), at)?;
    Some(message)
}

/// The advice for a comparison by size with a value that is not a number.
pub(super) fn unequal(query: &str, stage: Range<usize>, name: &str, value: &str) -> Option<String> {
    query
        .get(stage.clone())?
        .match_indices(name)
        .take(TERMS)
        .find_map(|(at, _)| {
            let reader = Reader::at(query, &stage, stage.start + at);
            let c = reader.compare(reader.pos)?;
            let written = c.written == c.filter && query[c.right.start..].starts_with(value);
            let message = written.then(|| reader.compared(&c))??;
            Some(message.trim_start_matches(FIXED).trim_start().to_owned())
        })
}

/// The advice for a call with more unnamed arguments than the function takes.
pub(super) fn unnamed_arguments(spec: &Function, query: &str, call: &Call, typed: bool) -> String {
    let allowed = match spec.positional {
        [] => format!("Every argument of {}() needs its name.", spec.name),
        names => format!(
            "In {}(), only {} can stand without a name.",
            spec.name,
            names.join(" and ")
        ),
    };
    if let Some(own) = named_arguments(spec, query, call).filter(|own| passes(own)) {
        return format!("{allowed} Write {own}.");
    }
    if let Some((name, "F" | "A")) = spec.unnamed_list()
        && call
            .args
            .iter()
            .filter(|arg| arg.name.is_none())
            .enumerate()
            .all(|(index, arg)| {
                matches!(&arg.value, Value::Word(value) | Value::String(value)
                if plan::checked_field(value).is_ok()
                    && (index == 0 || list_option(spec, value, &BTreeSet::new(), false).is_none()))
            })
    {
        return if typed {
            format!("{allowed} Pass {name} as one array in a typed plan.")
        } else {
            format!("{allowed} Pass {name} as one bracketed list.")
        };
    }
    format!("{allowed}{}", other_arguments(spec))
}

fn other_arguments(spec: &Function) -> String {
    let others: Vec<_> = spec
        .arguments
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| !spec.positional.contains(name))
        .collect();
    match others.as_slice() {
        [] => " It has no other argument.".into(),
        others => format!(" Its other arguments are {}.", others.join(", ")),
    }
}

enum ListOption {
    Named(&'static str),
    Unassignable,
    UnsupportedSortType(&'static [String]),
}

fn list_option(
    spec: &Function,
    value: &str,
    given: &BTreeSet<&str>,
    quoted: bool,
) -> Option<ListOption> {
    if value.starts_with(|ch: char| ch.is_ascii_digit() || "+-.".contains(ch))
        && value.parse::<f64>().is_ok()
    {
        return if matches!(spec.argument_kind("limit"), Some("i" | "l")) {
            (!given.contains("limit")).then_some(ListOption::Named("limit"))
        } else {
            (!quoted).then_some(ListOption::Unassignable)
        };
    }
    let rules = catalog::parameter_rules(spec.name);
    if spec.name == "sort" && value == "any" && !given.contains("type") {
        let rule = rules.iter().find(|rule| rule.name == "type")?;
        return Some(ListOption::UnsupportedSortType(&rule.choices));
    }
    let mut choices = rules.iter().filter(|rule| {
        !given.contains(rule.name.as_str())
            && (rule.choices.iter().any(|choice| choice == value)
                || rule.name == "order" && order_spelling(value))
    });
    let name = choices.next()?.name.as_str();
    Some(if choices.next().is_none() {
        ListOption::Named(name)
    } else {
        ListOption::Unassignable
    })
}

pub(super) fn order_spelling(value: &str) -> bool {
    !value.is_empty()
        && ["ascending", "descending"].iter().any(|word| {
            word.get(..value.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(value))
        })
}

pub(super) struct UnnamedOptionAdvice<'a> {
    pub range: Range<usize>,
    pub message: String,
    pub fields: BTreeSet<&'a str>,
}

/// A field after the first key can be mistaken for a named option.
pub(super) fn unnamed_list_option<'a>(
    spec: &Function,
    call: &'a Call,
    known_field: impl Fn(&str) -> bool,
) -> Option<UnnamedOptionAdvice<'a>> {
    let plain = call.plain_fields.as_ref()?;
    let Value::Array(fields) = &call.args.first()?.value else {
        return None;
    };
    let named = call.args.get(1..1 + plain.named_count)?;
    let given: BTreeSet<_> = named.iter().filter_map(|arg| arg.name.as_deref()).collect();

    let mut kept = vec![fields.first()?];
    let mut options = Vec::new();
    let mut shown = Vec::new();
    let mut first = None;
    let mut destinations = BTreeSet::new();
    let mut advised_fields = BTreeSet::new();
    let mut supported_types = None;
    let mut can_rewrite = true;
    for (field, item) in fields.iter().zip(&plain.items).skip(1) {
        let (range, quoted) = match item {
            PlainField::Bare(range) => (range, false),
            PlainField::Quoted(range) => (range, true),
            PlainField::Other => {
                kept.push(field);
                continue;
            }
        };
        let Some((text, option)) = field
            .text()
            .and_then(|text| list_option(spec, text, &given, quoted).map(|option| (text, option)))
            .filter(|(text, _)| !known_field(text))
        else {
            kept.push(field);
            continue;
        };
        first.get_or_insert_with(|| range.clone());
        advised_fields.insert(text);
        if shown.len() < 3 {
            shown.push(if text.len() <= LONGEST {
                text
            } else {
                "this number"
            });
        }
        match option {
            ListOption::Named(name) if destinations.insert(name) => {
                options.push(if quoted {
                    format!("{name}={}", field.render())
                } else {
                    format!("{name}={text}")
                });
            }
            ListOption::UnsupportedSortType(types) => {
                supported_types = Some(types);
                can_rewrite = false;
            }
            _ => can_rewrite = false,
        }
    }

    let range = first?;
    for field in &kept {
        if let Value::Word(name) | Value::String(name) = field {
            advised_fields.remove(name.as_str());
        }
    }
    let mut message = if let [only] = shown.as_slice() {
        format!("{}() reads {only} as a field name.", spec.name)
    } else {
        format!("{}() reads {} as field names.", spec.name, shown.join(", "))
    };
    if can_rewrite {
        let fields = if let [field] = kept.as_slice() {
            field.render()
        } else {
            format!(
                "[{}]",
                kept.iter()
                    .map(|field| field.render())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let mut parts = vec![fields];
        parts.extend(options);
        parts.extend(named.iter().filter_map(|arg| {
            let name = arg.name.as_deref()?;
            Some(format!("{}={}", field(name), arg.value.render()))
        }));
        let suggestion = format!("{}({})", spec.name, parts.join(", "));
        if passes(&suggestion) {
            message += &format!(" To set the options, write {suggestion}.");
        } else {
            can_rewrite = false;
        }
    }
    if let Some(types) = supported_types {
        message += &format!(" Set type to one of {}.", types.join(", "));
    } else if !can_rewrite {
        message += &other_arguments(spec);
    }
    message += " Use a bracketed field list for intentional field names.";
    Some(UnnamedOptionAdvice {
        range,
        message,
        fields: advised_fields,
    })
}

pub(super) fn concat_separator(
    fields: &[Value],
    output: Option<&Value>,
    scalar: bool,
    known_field: impl Fn(usize, &str) -> bool,
) -> Option<String> {
    let field_edge = |ch: char| ch.is_alphanumeric() || "_#@[]()".contains(ch);
    let separator = |index: usize, text: &str| {
        (text.starts_with(|ch| !field_edge(ch))
            || text.ends_with(|ch| !field_edge(ch))
            || !text.is_empty() && !text.contains(char::is_alphanumeric))
            && !known_field(index, text)
    };
    let first = fields
        .iter()
        .enumerate()
        .find_map(|(index, value)| match value {
            Value::String(text) if separator(index, text) => Some(text),
            _ => None,
        })?;
    let first = if first.len() <= LONGEST {
        quote(first)
    } else {
        "the quoted text".into()
    };
    let mut pattern = String::new();
    let mut inputs = Vec::new();
    let mut can_rewrite = true;
    for (index, value) in fields.iter().enumerate() {
        match value {
            Value::String(text) if separator(index, text) => {
                pattern.push_str(&text.replace('%', "%%"));
            }
            value => {
                if matches!(value, Value::String(text) if !known_field(index, text)) {
                    can_rewrite = false;
                }
                pattern.push_str("%s");
                inputs.push(value.render());
            }
        }
    }
    let general = r#"format("%s-%s", field=[account, region])"#;
    let suggestion = if can_rewrite && !inputs.is_empty() {
        let arguments = format!("{}, field=[{}]", quote(&pattern), inputs.join(", "));
        let format = format!("format({arguments})");
        let own = match (scalar, output) {
            (true, _) => format,
            (false, Some(output @ Value::Parameter(_))) => {
                format!("format({arguments}, as={})", output.render())
            }
            (false, output) => {
                let name = output.and_then(Value::text).unwrap_or("_concat");
                format!("{} := {format}", field(name))
            }
        };
        passing(own, general)
    } else {
        format!("{SUCH}{general}")
    };
    Some(format!(
        "concat() reads {first} as a field name. To insert it as literal text, use {suggestion}."
    ))
}

/// The names that people leave out, in the order of their values.
fn usual_names(spec: &Function) -> Vec<&'static str> {
    match spec.name {
        "bucket" | "groupBy" => vec!["function"],
        "cidr" => vec!["subnet"],
        // People write the value and the field in either order.
        "default" => vec![],
        "format" | "formatTime" | "regex" => vec!["field"],
        "geohash" => vec!["lat", "lon"],
        "percentile" => vec!["percentiles"],
        "rename" => vec!["as"],
        "replace" => vec!["with", "field"],
        "setTimeInterval" => vec!["start", "end"],
        "sort" => vec!["order"],
        "text:substring" => vec!["begin", "end"],
        "timeChart" => vec!["span", "function"],
        "top" => vec!["limit"],
        _ => {
            let required = spec.required.iter().copied();
            required
                .filter(|name| !spec.positional.contains(name))
                .collect()
        }
    }
}

/// The call with its fields as one list and a name for each other argument.
fn named_arguments(spec: &Function, query: &str, call: &Call) -> Option<String> {
    let (_, arguments) = query.get(call.start..call.end)?.split_once('(')?;
    let texts = parts(arguments.strip_suffix(')')?);
    // An assignment adds one argument to its call.
    if texts.len() > call.args.len() {
        return None;
    }
    let (unnamed, named): (Vec<_>, Vec<_>) = texts
        .into_iter()
        .zip(&call.args)
        .partition(|(_, arg)| arg.name.is_none());
    let mut out = Vec::new();
    let mut unnamed = unnamed.as_slice();
    // A time span is not the series of a chart.
    let span = matches!(unnamed.first(), Some((_, arg)) if any(&arg.value, is_duration));
    if let Some(first) = spec.positional.first()
        && !(spec.name == "timeChart" && span)
    {
        let order = |text: &str| matches!(text.to_ascii_lowercase().as_str(), "asc" | "desc");
        let members = match spec.argument_kind(first) {
            Some("F") if spec.name != "rename" => unnamed
                .iter()
                .take_while(|(text, arg)| matches!(arg.value, Value::Word(_)) && !order(text))
                .count(),
            Some("e[]") => unnamed.len(),
            _ => 1,
        };
        let (list, others) = unnamed.split_at(members.max(1).min(unnamed.len()));
        let list: Vec<_> = list.iter().map(|(text, _)| *text).collect();
        out.push(match list.as_slice() {
            [only] => (*only).to_owned(),
            list => format!("[{}]", list.join(", ")),
        });
        unnamed = others;
    }
    let given = |name: &&str| {
        named
            .iter()
            .any(|(_, arg)| arg.name.as_deref() == Some(*name))
    };
    let names: Vec<_> = usual_names(spec)
        .into_iter()
        .filter(|name| !given(name))
        .collect();
    match (names.as_slice(), unnamed) {
        ([name], [_, _, ..]) if matches!(spec.argument_kind(name)?, "s[]" | "S" | "N") => {
            let list: Vec<_> = unnamed.iter().map(|(text, _)| *text).collect();
            out.push(format!("{name}=[{}]", list.join(", ")));
        }
        (names, unnamed) if unnamed.len() <= names.len() => {
            out.extend(
                names
                    .iter()
                    .zip(unnamed)
                    .map(|(name, (text, _))| format!("{name}={text}")),
            );
        }
        _ => return None,
    }
    out.extend(named.iter().map(|(text, _)| (*text).to_owned()));
    Some(format!("{}({})", spec.name, out.join(", ")))
}

/// The advice for an argument name that the function does not have, as the end of a message.
pub(super) fn unknown_argument(
    spec: &Function,
    query: &str,
    call: &Call,
    arguments: &std::collections::BTreeMap<String, &Value>,
) -> Option<String> {
    let text = query.get(call.start..call.end)?;
    let unknown = |arg: &&Arg| {
        let name = arg.name.as_deref();
        name.is_some_and(|name| spec.argument_kind(name).is_none())
    };
    let arg = call.args.iter().find(unknown)?;
    let name = arg.name.as_deref()?;
    if catalog::argument_spelling(spec, name).is_some_and(|correction| {
        spec.required.contains(&correction) && !arguments.contains_key(correction)
    }) {
        return None;
    }
    let (own, general) = match spec.name {
        "sort" if name.eq_ignore_ascii_case("by") => {
            (text.replacen("by=", "", 1), "sort(_count, order=desc)")
        }
        "rename" => (
            format!("rename(field={}, as={})", field(name), arg.value.render()),
            "rename(field=a, as=b)",
        ),
        "if" | "test" => {
            let own = text.replacen(&format!("{name}="), &format!("{name} == "), 1);
            let general = if spec.name == "test" {
                "test(a == 5)"
            } else {
                "if(a == 5, then=1, else=0)"
            };
            let cql = example(own, general);
            return Some(format!(" To compare, write == instead of =, as in {cql}."));
        }
        _ => return None,
    };
    Some(format!(" Write {}.", passing(own, general)))
}

/// `sort(-_count)`, `sort(desc(_count))`
pub(super) fn sort_order(value: &Value) -> Option<String> {
    let (key, order) = match value {
        Value::Unary { value, .. } => (value.as_ref(), "desc"),
        Value::Call(call) => (&call.args.first()?.value, call.name.as_str()),
        _ => return None,
    };
    let order = ["asc", "desc"]
        .into_iter()
        .find(|known| order.eq_ignore_ascii_case(known))?;
    let own = format!("sort({}, order={order})", key.render());
    let cql = passing(own, "sort(_count, order=desc)");
    Some(format!(
        "sort() takes the names of fields, and the order as an argument of its own. Write {cql}."
    ))
}

/// The CQL form of a function that other languages have, and an example. `{0}` and `{1}` stand for
/// the arguments. A filter or a step has no value, so `scalar` places get none.
fn counterpart(name: &str, scalar: bool) -> Option<(&'static str, &'static str)> {
    Some(match name {
        "tolower" | "lcase" => ("lower({0})", "lower(a)"),
        "toupper" | "ucase" => ("upper({0})", "upper(a)"),
        "strlen" | "len" => ("length({0})", "length(a)"),
        "substr" | "substring" => ("", "text:substring(a, begin=0, end=5)"),
        "strftime" => ("", "formatTime(\"%H:%M\", field=@timestamp, as=time)"),
        "strptime" | "todatetime" => ("", "parseTimestamp(\"yyyy-MM-dd\", field=a)"),
        "dcount" | "dc" => ("count({0}, distinct=true)", "count(a, distinct=true)"),
        "iff" | "iif" => ("if({0}, then={1}, else={2})", "if(a > 5, then=1, else=0)"),
        "strcat" => ("", "format(\"%s%s\", field=[a, b])"),
        "ago" => ("", "test(@timestamp > now() - 3600000)"),
        _ if scalar => return None,
        "isnull" => ("not {0}=*", "not a=*"),
        "isnotnull" => ("{0}=*", "a=*"),
        "isempty" => ("(not {0}=* or {0}=\"\")", "(not a=* or a=\"\")"),
        "isnotempty" => ("({0}=* {0}!=\"\")", "(a=* a!=\"\")"),
        "cidrmatch" => (
            "cidr({1}, subnet={0})",
            "cidr(src_ip, subnet=\"10.0.0.0/8\")",
        ),
        "ipv4_is_private" => (
            "cidr({0}, subnet=[\"10.0.0.0/8\", \"172.16.0.0/12\", \"192.168.0.0/16\"])",
            "cidr(src_ip, subnet=[\"10.0.0.0/8\", \"172.16.0.0/12\", \"192.168.0.0/16\"])",
        ),
        "limit" | "take" => ("head({0})", "head(10)"),
        "bin" => (
            "bucket(span={0}, function=count())",
            "bucket(span=1h, function=count())",
        ),
        "where" => ("{0}", "a>5"),
        "case" => ("", "case { a>5 | x := \"x\"; * | x := \"y\" }"),
        "mvexpand" => ("split({0})", "split(a)"),
        "rex" | "extract" => ("", "regex(\"id=(?<id>[0-9]+)\", field=a)"),
        "countif" => ("", "a>5 | count()"),
        "sumif" => ("", "a>5 | sum(b)"),
        _ => return None,
    })
}

pub(super) fn is_foreign_function(name: &str) -> bool {
    counterpart(&name.to_ascii_lowercase(), false).is_some()
}

/// The advice for a function that CQL does not have, as the end of a message.
pub(super) fn foreign_function(query: &str, call: &Call, scalar: bool) -> Option<String> {
    let name = call.name.to_ascii_lowercase();
    if let Some((name, method)) = call.name.rsplit_once('.').filter(|_| !scalar) {
        let [
            Arg {
                value: Value::String(text),
                ..
            },
        ] = call.args.as_slice()
        else {
            return None;
        };
        let pattern = match method.to_ascii_lowercase().as_str() {
            "contains" => format!("*{text}*"),
            "startswith" => format!("{text}*"),
            "endswith" => format!("*{text}"),
            _ => return None,
        };
        let cql = passing(
            format!("{}={}", field(name), quote(&pattern)),
            "user=\"*x*\"",
        );
        return Some(format!(" For text inside a field, write {cql}."));
    }
    let (own, general) = counterpart(&name, scalar)?;
    let (_, arguments) = query.get(call.start..call.end)?.split_once('(')?;
    let mut own = own.to_owned();
    for (index, argument) in parts(arguments.strip_suffix(')')?).iter().enumerate() {
        own = own.replace(&format!("{{{index}}}"), argument);
    }
    Some(format!(" In CQL, write {}.", passing(own, general)))
}
