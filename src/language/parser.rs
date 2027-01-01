//! Context-sensitive recursive descent: filters deliberately give OR higher precedence.
use super::{advice::slips, ast::*};
use crate::catalog::{self, ArgumentRole};
use crate::contracts::{
    Diagnostic, MAX_DEPTH, MAX_NODES, MAX_QUERY_UTF16, MAX_REQUEST_BYTES, Severity,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

mod borrowed_filters;
pub(super) use borrowed_filters::regex_text;
mod precedence;

#[derive(Debug)]
pub struct Failure {
    pub diagnostic: Diagnostic,
    pub unsupported: bool,
}
type Result<T> = std::result::Result<T, Failure>;
const FILTER_END: [char; 5] = ['|', '}', ')', ';', ','];
pub(crate) const COLON_TEXT: &str = "CQL_COLON_TEXT";

pub(super) fn syntax_failure(input: &str, range: Range<usize>, message: String) -> Failure {
    let mut diagnostic = Diagnostic::error("CQL_SYNTAX", message);
    diagnostic.span = Some(Box::new(span(input, range.start, range.end)));
    Failure {
        diagnostic,
        unsupported: false,
    }
}

/// Where the parser gave up, and what it had read of the unfinished stage.
#[derive(Debug)]
pub(super) struct Stop {
    pub failure: Failure,
    /// The first byte that it did not read.
    pub pos: usize,
    /// The end of what it read, without the space and the comments behind it.
    pub end: usize,
    /// Where the innermost unfinished stage starts.
    pub stage: usize,
    /// Where the filter terms of that stage start.
    pub terms: Vec<usize>,
    /// The last function call that was complete.
    pub call: Range<usize>,
    pub comments: Vec<Range<usize>>,
    pub regexes: Vec<Range<usize>>,
}

pub(super) const UNREAD: &str = "The checker cannot read the query from here on.";
pub(super) const TRAILING: &str = "Write a pipe before the next step, or remove the extra text.";
const SAVED_QUERY: &str =
    "Saved-query and resource invocations require resolution outside this profile.";
pub(super) const NO_VALUE: &str = "Expected a filter value.";
pub(super) const QUESTION_MARK: &str =
    "Put values containing ? in double quotes, or supply a parameter name.";
pub(super) const AGGREGATE_ALIAS_LIST: &str = "Use ':=' aliases inside an aggregate function list.";
pub(super) const NO_NAME: &str = "Expected an identifier.";
pub(super) const EMPTY_STAGE: &str = "An interior pipeline stage cannot be empty.";
pub(super) const PAREN_FILTER_CALL: &str =
    "Filter functions cannot be parenthesized as Boolean expressions; use a pipeline stage.";
pub(super) const COLON_CALL: &str =
    "A colon before the opening parenthesis becomes part of the function name.";
pub(super) const OPEN_REGEX: &str = "Unterminated regular expression. A value that begins with / is a regex and needs a second / at its end, as in path=/bash$/.";
pub(super) const REGEX_LINES: &str =
    "A regex literal ends at the line break. Write \\n in the pattern to match a line break.";
pub(super) const BRACKETS: &str = "Put text containing brackets in double quotes. For a list, use in(port, values=[80, 443]). For a range, use two comparisons such as port>=80 port<=90.";

pub(super) fn bare_command_word_hint(word: &str) -> Option<&'static str> {
    match word.to_ascii_lowercase().as_str() {
        "limit" | "take" => {
            Some(" Use head() or tail() to limit rows, or quote it to search for the text.")
        }
        "order" => Some(" Use sort() to order rows, or quote it to search for the text."),
        "project" | "project-away" | "project-rename" => Some(
            " Use select(), drop(), or rename() to shape fields, or quote it to search for the text.",
        ),
        "summarize" => {
            Some(" Use groupBy() or an aggregate function, or quote it to search for the text.")
        }
        "extend" => {
            Some(" Use field := expression to assign fields, or quote it to search for the text.")
        }
        "distinct" => Some(
            " Use groupBy() or count(field=..., distinct=true), or quote it to search for the text.",
        ),
        "where" | "search" => {
            Some(" Use a field comparison or a test() filter, or quote it to search for the text.")
        }
        "dedup" => Some(" Use groupBy() or selfJoinFilter(), or quote it to search for the text."),
        "fields" => Some(" Use select() or drop(), or quote it to search for the text."),
        "rex" => Some(" Use regex(), or quote it to search for the text."),
        "spath" => Some(" Use parseJson(), or quote it to search for the text."),
        "lookup" => Some(" Use match(), or quote it to search for the text."),
        "tstats" => {
            Some(" CQL has no tstats command. Quote it if you meant to search for the text.")
        }
        "eventstats" | "inlinestats" => {
            Some(" Use stats() or groupBy() to combine a total with a row selector.")
        }
        "streamstats" => Some(" Use accumulate() for a running aggregate."),
        "mvexpand" | "mv-expand" | "mv_expand" => {
            Some(" Use split() on the array to emit one event per element.")
        }
        "makeresults" => Some(" Use createEvents() to create temporary events."),
        "inputlookup" => Some(" Use readFile() to read a lookup as events."),
        "appendcols" => Some(" Use join() on a shared field to combine columns."),
        "group_by" => Some(" Use groupBy() to aggregate by field."),
        "filldown" => Some(
            " Sort the rows and use accumulate() with selectLast() to carry the last value forward.",
        ),
        "fieldsummary" | "getschema" => {
            Some(" Use fieldstats() to list the fields and how many events have them.")
        }
        "addtotals" => Some(" Use an assignment to add the fields."),
        "addcoltotals" | "appendpipe" => {
            Some(" Use appendAggregation() to add a row with a total.")
        }
        "autoregress" => Some(" Use neighbor() to read values of the row before."),
        "accum" => Some(" Use accumulate() for a running total."),
        "trendline" => Some(" Use slidingWindow() for a moving average."),
        "makecontinuous" | "timeslice" => {
            Some(" Use bucket() or timeChart() to group events by time.")
        }
        "inputcsv" => Some(" Use readFile() to read a lookup as events."),
        "outputcsv" | "outputlookup" => {
            Some(" A query returns its result and cannot write a file.")
        }
        "makemv" => Some(" Use splitString() to split a text into an array."),
        "nomv" => Some(" Use concatArray() to join the elements of an array."),
        "mvcombine" => Some(" Use groupBy() with collect() to gather the values of several rows."),
        "strcat" => Some(" Use format() or concat() to join values."),
        "rangemap" => Some(" Use case { ... } to name ranges of values."),
        "xmlkv" => Some(" Use parseXml() to extract fields from XML."),
        "parse-kv" => Some(" Use kvParse() to extract key=value pairs."),
        "erex" => Some(" Use regex() with named groups to extract fields."),
        "untable" | "xyseries" => Some(" Use transpose() to exchange rows and columns."),
        "geostats" => Some(" Use worldMap() to show events by location."),
        "project-keep" | "project-reorder" => Some(" Use select() or table() to choose fields."),
        _ => None,
    }
}

fn simple_identifier(text: &str) -> bool {
    text.split('.').all(|segment| {
        let mut bytes = segment.bytes();
        bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// The fields that every event has.
fn event_field(name: &str) -> bool {
    matches!(
        name,
        "@timestamp"
            | "@timestamp.nanos"
            | "@ingesttimestamp"
            | "@timezone"
            | "@rawstring"
            | "@id"
            | "#repo"
            | "#type"
    )
}

pub(super) fn field_like_identifier(text: &str) -> bool {
    if let Some(tag) = text.strip_prefix('#') {
        return simple_identifier(tag);
    }
    event_field(text)
        || simple_identifier(text)
            && (text.contains(['.', '_'])
                || text
                    .as_bytes()
                    .windows(2)
                    .any(|pair| pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase()))
}

const PARAMETER_DEFAULT: &str = "A parameter default is one word, number or quoted text. For a list, put the brackets around the parameter, as in values=[?{name=\"a\"}].";

/// `value IS NULL` is SQL, while `VALUE IS NULL` can be a line of a log.
fn all_capitals(text: &str) -> bool {
    !text.contains(|c: char| c.is_ascii_lowercase())
}

fn only_whitespace(text: &str) -> bool {
    !text.is_empty() && text.chars().all(char::is_whitespace)
}

/// What follows `target` in `source`, after any leading negation.
fn after_bare_text<'a>(source: &'a str, target: &str, negated: bool) -> Option<&'a str> {
    let source = if negated {
        if let Some(tail) = source.strip_prefix('!') {
            super::advice::filter_scope::trivia(tail)
        } else {
            let (_, tail) = source.split_at_checked(3).filter(|(head, tail)| {
                head.eq_ignore_ascii_case("not") && tail.starts_with(char::is_whitespace)
            })?;
            super::advice::filter_scope::trivia(tail)
        }
    } else {
        source
    };
    source.strip_prefix(target)
}

/// Windows variables that are usually not written in capitals.
const WINDOWS_VARIABLES: [&str; 25] = [
    "AllUsersProfile",
    "AppData",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ComputerName",
    "ComSpec",
    "HomeDrive",
    "HomePath",
    "LocalAppData",
    "LogonServer",
    "Path",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "PSModulePath",
    "Public",
    "SystemDrive",
    "SystemRoot",
    "Temp",
    "Tmp",
    "UserName",
    "UserProfile",
    "WinDir",
];

/// The filter for a `like` pattern with `%` as its wildcard.
pub(super) fn percent_form(tested: &str, text: &str) -> String {
    let inner = text.trim_matches('%');
    if text.starts_with('%') && text.ends_with('%') && !inner.contains('%') {
        format!("{tested} like {}", quote(inner))
    } else {
        format!("{tested}={}", quote(&text.replace('%', "*")))
    }
}

/// Whether a percent sign in `text` belongs to an encoded byte such as `%2e` or to a variable
/// such as `%APPDATA%`.
pub(super) fn literal_percent(text: &str) -> bool {
    text.match_indices('%').any(|(at, _)| {
        let rest = &text[at + 1..];
        if let [a, b, tail @ ..] = rest.as_bytes()
            && a.is_ascii_hexdigit()
            && b.is_ascii_hexdigit()
        {
            // In `%admin%` the two letters start a word.
            let word = a.is_ascii_alphabetic()
                && b.is_ascii_alphabetic()
                && tail.first().is_some_and(u8::is_ascii_alphabetic);
            if !word {
                return true;
            }
        }
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || "_()".contains(c)))
            .unwrap_or(rest.len());
        let (name, after) = rest.split_at(end);
        (after.starts_with('%') || after.starts_with(":~"))
            && (name.contains(|c: char| c.is_ascii_uppercase())
                && !name.contains(|c: char| c.is_ascii_lowercase())
                || WINDOWS_VARIABLES
                    .iter()
                    .any(|variable| variable.eq_ignore_ascii_case(name)))
    })
}

/// The value of a filter that finds `text` where `op` says. Quotes do not stop a star from matching
/// anything, so a `literal` text with a star becomes a regex.
pub(super) fn text_at(op: &str, text: &str, literal: bool) -> Option<String> {
    if literal && text.contains('*') {
        let whole = super::plan::regex_literal(text);
        let part = &whole[2..whole.len() - 2];
        return Some(match op {
            "contains" => format!("/{part}/i"),
            "startswith" => format!(r"/\A{part}/i"),
            "endswith" => format!(r"/{part}\z/i"),
            "equals" => format!("/{whole}/"),
            _ => return None,
        });
    }
    let glob = match op {
        "contains" => format!("*{text}*"),
        "startswith" => format!("{text}*"),
        "endswith" => format!("*{text}"),
        "equals" => text.to_owned(),
        _ => return None,
    };
    Some(quote(&glob))
}

fn has_position(positions: &[usize], range: &Range<usize>) -> bool {
    let point = positions.partition_point(|at| *at < range.start);
    positions.get(point).is_some_and(|at| *at < range.end)
}

fn bare_pattern_delimiter(c: char) -> bool {
    query_space(c) || "|(){},;<>!=\"".contains(c)
}

fn query_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c')
}

pub(crate) fn signed_exponent(text: &str) -> bool {
    text.split_once(['e', 'E'])
        .is_some_and(|(_, exponent)| exponent.starts_with(['+', '-']))
        && text.parse::<f64>().is_ok()
}

/// The operator and spaced calculation suggested for a glued signed word.
fn signed_spacing(word: &str) -> Option<(usize, String)> {
    let mut operators = word[1..].match_indices(['+', '-', '*', '/', '%']);
    let (first, operator) =
        operators.find(|(index, _)| word[..index + 1].parse::<f64>().is_ok())?;
    let first = first + 1;
    let mut replacement = word[..first].to_owned();
    let mut start = first;
    for (index, sign) in
        std::iter::once((first, operator)).chain(operators.map(|(index, sign)| (index + 1, sign)))
    {
        let operand = &word[start..index];
        if index != first
            && (operand.is_empty()
                || operand.ends_with(['e', 'E'])
                    && operand[..operand.len() - 1].parse::<f64>().is_ok())
        {
            continue;
        }
        replacement.push_str(operand);
        replacement.push(' ');
        replacement.push_str(sign);
        replacement.push(' ');
        start = index + 1;
    }
    replacement.push_str(&word[start..]);
    Some((first, replacement))
}

fn bound_operand_ends(tail: &str) -> bool {
    tail.is_empty() || tail.starts_with(query_space) || tail.starts_with(FILTER_END)
}

pub(super) fn valid_literal_regex_flags(flags: &str) -> bool {
    flags.bytes().all(|flag| b"gmidF".contains(&flag))
}

/// Find the delimiter after an opening slash. On failure, return the offset
/// of the line break or the end of the input.
pub(crate) fn regex_delimiter(body: &str) -> std::result::Result<usize, usize> {
    let mut in_class = false;
    let mut escaped = false;
    for (offset, byte) in body.bytes().enumerate() {
        if matches!(byte, b'\n' | b'\r') {
            return Err(offset);
        }
        if !escaped {
            match byte {
                b'/' if !in_class => return Ok(offset),
                b'[' => in_class = true,
                b']' => in_class = false,
                _ => {}
            }
        }
        escaped = byte == b'\\' && !escaped;
    }
    Err(body.len())
}

fn regex_class_tail(token: &str) -> bool {
    regex_delimiter(token).is_ok_and(|end| valid_literal_regex_flags(&token[end + 1..]))
}

/// An `=` or `!=` filter comparison whose value is an unquoted identifier-shaped word.
#[derive(Debug)]
pub struct BareComparison {
    pub field: String,
    pub op: String,
    pub word: String,
    /// Byte range from the field name to the end of the word.
    pub span: std::ops::Range<usize>,
}

/// The bare-word comparisons of `pipeline`, the parse of `input`, in source order, each with
/// its `Filter::Compare` node; empty when `input` does not parse.
pub fn bare_comparisons<'a>(
    pipeline: &'a Pipeline,
    input: &str,
) -> Vec<(&'a Filter, BareComparison)> {
    let empty = BTreeMap::new();
    let options = input.contains('$').then_some(&empty);
    let Ok(parsed) = parse_all(input, options) else {
        return Vec::new();
    };
    let mut nodes = Vec::new();
    comparison_nodes(pipeline, &mut nodes);
    if nodes.len() != parsed.comparisons.len() {
        return Vec::new();
    }
    nodes
        .into_iter()
        .zip(parsed.comparisons)
        .filter_map(|(node, bare)| Some((node, bare?)))
        .collect()
}

fn comparison_nodes<'a>(pipeline: &'a Pipeline, nodes: &mut Vec<&'a Filter>) {
    fn filter<'a>(f: &'a Filter, nodes: &mut Vec<&'a Filter>) {
        match f {
            Filter::Compare { .. } => nodes.push(f),
            Filter::And(xs) | Filter::Or(xs) => xs.iter().for_each(|x| filter(x, nodes)),
            Filter::Not(x) => filter(x, nodes),
            Filter::Call(c) => call(c, nodes),
            Filter::Text(_) | Filter::Bool(_) => {}
        }
    }
    fn call<'a>(c: &'a Call, nodes: &mut Vec<&'a Filter>) {
        c.args.iter().for_each(|arg| value(&arg.value, nodes));
    }
    fn value<'a>(v: &'a Value, nodes: &mut Vec<&'a Filter>) {
        match v {
            Value::Call(c) => call(c, nodes),
            Value::Query {
                pipeline,
                attributes,
                ..
            } => {
                comparison_nodes(pipeline, nodes);
                attributes.iter().for_each(|arg| value(&arg.value, nodes));
            }
            Value::Array(xs) => xs.iter().for_each(|x| value(x, nodes)),
            Value::Binary { left, right, .. } => {
                value(left, nodes);
                value(right, nodes);
            }
            Value::Unary { value: v, .. } => value(v, nodes),
            Value::Word(_)
            | Value::String(_)
            | Value::ArrayPath { .. }
            | Value::Number(_)
            | Value::Bool(_)
            | Value::Parameter(_) => {}
        }
    }
    for step in &pipeline.steps {
        match step {
            Step::Filter(f) => filter(f, nodes),
            Step::Call(c) => call(c, nodes),
            Step::Assign { value: v, .. } => value(v, nodes),
            Step::Case(branches) => branches.iter().for_each(|p| comparison_nodes(p, nodes)),
            Step::Match { arms, .. } => {
                for (pattern, branch) in arms {
                    if let Pattern::Predicate {
                        call: predicate, ..
                    } = pattern
                    {
                        call(predicate, nodes);
                    }
                    comparison_nodes(branch, nodes);
                }
            }
            Step::Link { .. } => {}
        }
    }
}

pub fn parse(input: &str) -> Result<Pipeline> {
    parse_with_line_comments(input).map(|(pipeline, _)| pipeline)
}

/// Parses `input` and returns the byte ranges of the `//` comments the parser skipped as
/// trivia, in order. Text inside a string or regex literal is never one of them.
pub fn parse_with_line_comments(input: &str) -> Result<(Pipeline, Vec<std::ops::Range<usize>>)> {
    parse_all(input, None).map(|parsed| (parsed.pipeline, parsed.comments))
}

pub(crate) fn parse_with_parameters(input: &str) -> Result<(Pipeline, bool)> {
    parse_all(input, None).map(|parsed| (parsed.pipeline, parsed.has_parameters))
}

/// Reparse a call to distinguish a default from literal text in the same argument list.
pub(super) fn call_without_defaults(input: &str) -> Result<Call> {
    let mut parser = Parser::new(input, 0, true);
    parser.mask_defaults = true;
    let name = parser.identifier()?;
    parser.call(name, 0)
}

pub(crate) fn parse_for_check(
    input: &str,
    parameters: &BTreeMap<String, String>,
) -> Result<(Pipeline, Vec<Range<usize>>, Vec<Diagnostic>)> {
    let parsed = parse_all(input, Some(parameters))?;
    let notes = parameters
        .keys()
        .filter(|name| !parsed.bound.contains(name.as_str()))
        .map(|name| {
            let mut note = Diagnostic::warning(
                "CQL_UNUSED_PARAMETER",
                format!("The query does not use parameter {}.", quote(name)),
            );
            note.severity = Severity::Info;
            note
        })
        .collect();
    Ok((parsed.pipeline, parsed.comments, notes))
}

struct Parsed<'a> {
    pipeline: Pipeline,
    comments: Vec<Range<usize>>,
    comparisons: Vec<Option<BareComparison>>,
    has_parameters: bool,
    bound: BTreeSet<&'a str>,
}

fn parse_all<'a>(
    input: &'a str,
    parameters: Option<&'a BTreeMap<String, String>>,
) -> Result<Parsed<'a>> {
    if input.len() > MAX_QUERY_UTF16
        && input.encode_utf16().take(MAX_QUERY_UTF16 + 1).count() > MAX_QUERY_UTF16
    {
        return Err(Failure {
            diagnostic: Diagnostic::error(
                "CQL_INPUT_LIMIT",
                "CQL must contain at most 66,000 UTF-16 units.",
            ),
            unsupported: false,
        });
    }
    if let Some(failure) = unreadable_query_text(input) {
        return Err(failure);
    }
    let stop = match parse_pipeline(input, false, true, parameters) {
        Ok(parsed) => return Ok(parsed),
        Err(stop) => stop,
    };
    if let Some(failure) = slips::comment_failure(input, &stop)
        .or_else(|| super::advice::match_operator_failure(input, &stop))
    {
        return Err(failure);
    }
    let bracket = super::advice::bracket_failure(input, &stop);
    if bracket.is_none()
        && let Some(failure) = super::advice::slip_failure(input, &stop)
    {
        return Err(failure);
    }
    // Recognize function composition only when the complete query can be parsed.
    if stop.failure.unsupported {
        match parse_pipeline(input, true, true, parameters) {
            Ok(parsed) => return Ok(parsed),
            Err(alternative)
                if bracket.is_none()
                    && matches!(
                        alternative.failure.diagnostic.code.as_str(),
                        "CQL_QUOTE" | "CQL_FIELD_NAME_COLON"
                    ) =>
            {
                return Err(alternative.failure);
            }
            Err(alternative)
                if bracket.is_none() && alternative.failure.diagnostic.message == SAVED_QUERY =>
            {
                return Err(alternative.failure);
            }
            Err(alternative) => {
                if bracket.is_none()
                    && let Some(failure) = super::advice::explain(input, &alternative)
                {
                    return Err(super::advice::amend_step_failure(
                        input,
                        alternative.stage,
                        failure,
                    ));
                }
            }
        }
    }
    if let Some(failure) = bracket {
        return Err(failure);
    }
    if let Some(failure) = super::advice::row_clause_failure(input, &stop) {
        return Err(failure);
    }
    let stage = stop.stage;
    let failure = super::advice::explain(input, &stop)
        .or_else(|| super::advice::comparison_call_failure(input, &stop))
        .unwrap_or_else(|| {
            let mut failure = stop.failure;
            if failure.diagnostic.message == TRAILING {
                failure.diagnostic.code = "CQL_SYNTAX".into();
                failure.diagnostic.class = crate::contracts::DiagnosticClass::Rule;
                failure.unsupported = false;
            }
            failure
        });
    Err(super::advice::amend_step_failure(input, stage, failure))
}

/// Reads a complete query without advice, so that advice can try what it is about to suggest.
pub(super) fn read_query(input: &str) -> Option<Pipeline> {
    parse_pipeline(input, false, false, None)
        .or_else(|_| parse_pipeline(input, true, false, None))
        .ok()
        .map(|parsed| parsed.pipeline)
}

/// Read the filter of a borrowed WHERE, correcting only equality operators.
pub(super) fn read_where_filter(input: &str) -> Option<(String, Pipeline)> {
    let mut source = input.to_owned();
    while let Err(stop) = parse_pipeline(&source, false, false, None) {
        let pos = stop.pos;
        let before = source[..pos].strip_suffix('=')?;
        if before.ends_with(['!', '<', '>', '='])
            || !source[pos..].starts_with('=')
            || source[pos..].starts_with("==")
        {
            return None;
        }
        let start = before.trim_end().len();
        let end = source.len() - source[pos + 1..].trim_start().len();
        source.replace_range(start..end, "=");
    }
    let pipeline = read_query(&source)?;
    Some((source, pipeline))
}

/// The field name at `start` and where it ends.
pub(super) fn read_name(input: &str, start: usize) -> Option<(String, usize)> {
    let mut p = Parser::new(input, start, false);
    p.identifier().ok().map(|name| (name, p.pos))
}

/// The value of a filter at `start` and where it ends.
pub(super) fn read_value(input: &str, start: usize) -> Option<(Pattern, usize)> {
    let mut p = Parser::new(input, start, false);
    p.pattern(true).ok().map(|value| (value, p.pos))
}

/// The expression at `start` with the operators that bind as tightly as `min`, and where it ends.
pub(super) fn read_expression(input: &str, start: usize, min: u8) -> Option<(Value, usize)> {
    let mut p = Parser::new(input, start, false);
    let value = p.expression(min).ok()?;
    Some((value, p.end()))
}

fn unreadable_query_text(input: &str) -> Option<Failure> {
    let start = input
        .bytes()
        .position(|b| !b.is_ascii_graphic() && !query_space(char::from(b)))?;
    let (offset, c, name) = input[start..]
        .char_indices()
        .find_map(|(offset, c)| unreadable_character(c).map(|name| (start + offset, c, name)))?;
    let code = c as u32;
    let message = format!(
        r"A query cannot contain U+{code:04X} ({name}) anywhere, including in quotes or comments. Replace it with a space or remove it. If a quoted value or a regex needs it, write \u{code:04X}."
    );
    let mut diagnostic = Diagnostic::error("CQL_SYNTAX", message);
    diagnostic.span = Some(Box::new(span(input, offset, offset + c.len_utf8())));
    Some(Failure {
        diagnostic,
        unsupported: false,
    })
}

pub(crate) fn after_commands(
    input: &str,
    parameters: Option<&BTreeMap<String, String>>,
    borrowed: &[super::validate::ReplacedStep],
) -> Option<Pipeline> {
    for composition in [false, true] {
        let mut p = Parser::new(input, 0, composition);
        p.parameters = parameters;
        p.bound_rewrites = true;
        p.borrowed = borrowed;
        if let Ok(pipeline) = p.query() {
            return Some(pipeline);
        }
    }
    None
}

fn parse_pipeline<'a>(
    input: &'a str,
    function_composition: bool,
    bound_rewrites: bool,
    parameters: Option<&'a BTreeMap<String, String>>,
) -> std::result::Result<Parsed<'a>, Box<Stop>> {
    let mut p = Parser::new(input, 0, function_composition);
    p.bound_rewrites = bound_rewrites;
    p.parameters = parameters;
    let result = match p.query() {
        Ok(result) => result,
        Err(failure) => {
            return Err(Box::new(Stop {
                failure,
                end: p.end(),
                pos: p.pos,
                stage: p.stage,
                terms: p.terms,
                call: p.last_call,
                comments: p.comments,
                regexes: p.regexes,
            }));
        }
    };
    Ok(Parsed {
        pipeline: result,
        comments: p
            .comments
            .into_iter()
            .filter(|range| input[range.start..].starts_with("//"))
            .collect(),
        comparisons: p.comparisons.into_iter().map(|(_, bare)| bare).collect(),
        has_parameters: !p.parameter_starts.is_empty(),
        bound: p.bound.into_iter().map(|(_, name)| name).collect(),
    })
}

struct Parser<'a> {
    borrowed: &'a [super::validate::ReplacedStep],
    input: &'a str,
    pos: usize,
    depth: usize,
    nodes: usize,
    function_composition: bool,
    bound_rewrites: bool,
    named_query_kind: PipelineKind,
    advisories: Vec<Advisory>,
    null_phrases: Vec<(usize, String)>,
    bare_text_terms: Vec<Range<usize>>,
    /// Where the alternatives after the first start in the last `or`; empty when it had one term.
    or_starts: Vec<usize>,
    mixed_groups: precedence::MixedGroups,
    /// Byte ranges of skipped comments along the committed parse.
    comments: Vec<std::ops::Range<usize>>,
    regexes: Vec<Range<usize>>,
    comparisons: Vec<(usize, Option<BareComparison>)>,
    /// Quoted strings of the stage being parsed, along the committed parse.
    strings: Vec<QuotedString>,
    parameter_starts: Vec<usize>,
    mask_defaults: bool,
    parameters: Option<&'a BTreeMap<String, String>>,
    bound: Vec<(usize, &'a str)>,
    bound_bytes: usize,
    /// Where the innermost unfinished stage and its filter terms start, and the last complete call.
    stage: usize,
    terms: Vec<usize>,
    last_call: Range<usize>,
}

struct QuotedString {
    range: Range<usize>,
    usage: StringUse,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringUse {
    Text,
    Compared,
    Regex,
}

#[derive(Clone, Copy)]
enum LiteralTail {
    Bare,
    Quoted,
    Regex,
    Parameter,
}

#[derive(Clone, Copy)]
enum ExpressionContext {
    Field,
    /// A position that takes a field name and no calculation.
    Name,
    ListField,
    Value,
    Compared,
    Aggregate,
    Text,
    IntervalEndpoint,
    InlineCondition,
}

impl ExpressionContext {
    fn calculation(self) -> bool {
        matches!(self, Self::Field | Self::InlineCondition)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PipelineKind {
    TopLevel,
    Subquery,
    Arm,
    MandatoryCorrelation,
    AggregationCorrelation,
}

struct LinkSuffix {
    // Keep links with their own spans so pipe-separated and adjacent links share validation.
    steps: Vec<(Step, Range<usize>)>,
    filter_end: Option<usize>,
    kind: PipelineKind,
}

impl LinkSuffix {
    fn new(kind: PipelineKind) -> Self {
        Self {
            steps: Vec::new(),
            filter_end: None,
            kind,
        }
    }
}

fn empty_stage_advice(pipe: usize, message: &str, informational: bool) -> Advisory {
    Advisory {
        code: "CQL_EMPTY_STAGE",
        message: message.into(),
        informational,
        compared_pattern: None,
        range: Some(pipe..pipe + 1),
    }
}

impl<'a> Parser<'a> {
    fn new(input: &'a str, pos: usize, function_composition: bool) -> Self {
        Self {
            input,
            borrowed: &[],
            pos,
            depth: 0,
            nodes: 0,
            function_composition,
            bound_rewrites: false,
            named_query_kind: PipelineKind::Subquery,
            advisories: vec![],
            null_phrases: vec![],
            bare_text_terms: vec![],
            or_starts: vec![],
            mixed_groups: precedence::MixedGroups::new(),
            comments: Vec::new(),
            regexes: Vec::new(),
            comparisons: Vec::new(),
            strings: Vec::new(),
            parameter_starts: Vec::new(),
            mask_defaults: false,
            parameters: None,
            bound: Vec::new(),
            bound_bytes: 0,
            stage: pos,
            terms: Vec::new(),
            last_call: pos..pos,
        }
    }
}

impl<'a> Parser<'a> {
    fn query(&mut self) -> Result<Pipeline> {
        let result = self.pipeline(PipelineKind::TopLevel)?;
        if pipeline_depth(&result) > MAX_DEPTH {
            return self.fail("CQL nesting or node budget exceeded.", true);
        }
        self.space();
        if self.pos != self.input.len() {
            let unread = match result.steps.last() {
                Some(Step::Call(call)) => {
                    !call.is_saved_query() && catalog::function(&call.name).is_none()
                }
                Some(Step::Assign { .. }) => self.unread_field_suffix(),
                _ => false,
            };
            return self.fail(if unread { UNREAD } else { TRAILING }, true);
        }
        Ok(result)
    }
    fn unread_field_suffix(&self) -> bool {
        let field_character = |c: char| c.is_alphanumeric() || "_@#.".contains(c);
        // These characters can occur inside a bare field name when written without spaces.
        self.input[..self.pos].ends_with(|c| field_character(c) || c == ']')
            && self
                .rest()
                .strip_prefix(r"\\")
                .or_else(|| self.rest().strip_prefix(['&', '~', '\\']))
                .is_some_and(|tail| tail.starts_with(field_character))
    }

    fn fail<T>(&self, message: &str, unsupported: bool) -> Result<T> {
        let end = self.input[self.pos..]
            .chars()
            .next()
            .map_or(self.pos, |c| self.pos + c.len_utf8());
        if let Some(c) = self.rest().chars().next().filter(|c| {
            *c == '`'
                || ("'‘’“”".contains(*c)
                    && (self.pos == 0
                        || self.input[..self.pos]
                            .chars()
                            .next_back()
                            .is_some_and(|p| p.is_whitespace() || "=([{,;|<>!+".contains(p))))
        }) {
            let mut diagnostic = Diagnostic::error(
                "CQL_QUOTE",
                format!("'{c}' is not a string delimiter; use straight double quotes."),
            );
            diagnostic.span = Some(Box::new(span(self.input, self.pos, end)));
            return Err(Failure {
                diagnostic,
                unsupported: false,
            });
        }
        let mut d = Diagnostic::error(
            if unsupported {
                "CQL_UNSUPPORTED_SYNTAX"
            } else {
                "CQL_SYNTAX"
            },
            message,
        );
        if unsupported {
            d.class = crate::contracts::DiagnosticClass::Coverage;
        }
        d.span = Some(Box::new(span(self.input, self.pos, end)));
        Err(Failure {
            diagnostic: d,
            unsupported,
        })
    }
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.depth += 1;
        self.nodes += 1;
        if self.depth > MAX_DEPTH || self.nodes > MAX_NODES {
            self.depth -= 1;
            return self.fail("CQL nesting or node budget exceeded.", true);
        }
        let r = f(self);
        self.depth -= 1;
        r
    }
    fn rest(&self) -> &str {
        &self.input[self.pos..]
    }
    fn rewind(&mut self, pos: usize) {
        self.pos = pos;
        self.comments.retain(|range| range.start < pos);
        while self.regexes.last().is_some_and(|range| range.start >= pos) {
            self.regexes.pop();
        }
        self.comparisons.retain(|(start, _)| *start < pos);
        self.strings.retain(|string| string.range.start < pos);
        self.parameter_starts.retain(|start| *start < pos);
        while self.bound.last().is_some_and(|(end, _)| *end > pos) {
            self.bound.pop();
        }
    }
    fn probe<T>(&mut self, pos: usize, f: impl FnOnce(&mut Self) -> T) -> T {
        let saved_pos = self.pos;
        let saved_comments = self.comments.len();
        let saved_regexes = self.regexes.len();
        let saved_comparisons = self.comparisons.len();
        let saved_strings = self.strings.len();
        let saved_parameters = self.parameter_starts.len();
        let saved_bound = self.bound.len();
        self.pos = pos;
        let out = f(self);
        self.pos = saved_pos;
        self.comments.truncate(saved_comments);
        self.regexes.truncate(saved_regexes);
        self.comparisons.truncate(saved_comparisons);
        self.strings.truncate(saved_strings);
        self.parameter_starts.truncate(saved_parameters);
        self.bound.truncate(saved_bound);
        out
    }
    fn space(&mut self) {
        loop {
            while self.rest().starts_with(query_space) {
                self.pos += 1;
            }
            if self.rest().starts_with("//") {
                let start = self.pos;
                self.pos += self.rest().find('\n').unwrap_or(self.rest().len());
                self.comments.push(start..self.pos);
            } else if self.rest().starts_with("/*") {
                if let Some(n) = self.rest()[2..].find("*/") {
                    self.comments.push(self.pos..self.pos + n + 4);
                    self.pos += n + 4;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }
    /// The end of what was read, without the space and the comments behind it.
    fn end(&self) -> usize {
        self.end_before(self.pos)
    }
    /// The same for what was read up to `limit`.
    fn end_before(&self, limit: usize) -> usize {
        let mut end = self.input[..limit].trim_end().len();
        for comment in self.comments.iter().rev().filter(|c| c.start < limit) {
            if comment.end < end {
                break;
            }
            end = self.input[..comment.start].trim_end().len();
        }
        end
    }
    fn eat(&mut self, s: &str) -> bool {
        self.space();
        if self.rest().starts_with(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }
    fn expect(&mut self, s: &str) -> Result<()> {
        if self.eat(s) {
            Ok(())
        } else {
            self.fail(&format!("Expected '{s}'."), false)
        }
    }
    fn keyword(&mut self, s: &str) -> bool {
        self.space();
        let tail = self.rest();
        if tail.get(..s.len()).is_some_and(|x| {
            x == s.to_ascii_lowercase()
                || (s != "like" && s != "true" && s != "false" && x == s.to_ascii_uppercase())
        }) && tail[s.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric() && !"_.[".contains(c))
        {
            self.pos += s.len();
            true
        } else {
            false
        }
    }
    fn ending(&mut self) -> bool {
        self.space();
        self.rest().is_empty() || self.rest().starts_with(FILTER_END)
    }
    fn string(&mut self) -> Result<String> {
        self.string_used_as(StringUse::Text)
    }
    fn string_used_as(&mut self, usage: StringUse) -> Result<String> {
        self.space();
        let start = self.pos;
        self.expect("\"")?;
        let mut text = String::new();
        while let Some(c) = self.rest().chars().next() {
            self.pos += c.len_utf8();
            if c == '"' {
                self.strings.push(QuotedString {
                    range: start..self.pos,
                    usage,
                });
                return Ok(text);
            }
            if c == '\\' {
                let escaped = self.string_escape(&mut text)?;
                text.push(escaped);
            } else {
                text.push(c);
            }
        }
        self.fail("Unterminated string.", false)
    }
    fn string_escape(&mut self, text: &mut String) -> Result<char> {
        let start = self.pos - 1;
        let Some(c) = self.rest().chars().next() else {
            return self.fail("Unterminated string.", false);
        };
        if c == '\n' || c == '\r' {
            return self.fail(
                "A backslash cannot escape a line break in a quoted string.",
                false,
            );
        }
        self.pos += c.len_utf8();
        Ok(match c {
            't' => '\t',
            'n' => '\n',
            'r' => '\r',
            'b' => '\x08',
            'f' => '\x0c',
            '\\' | '"' => c,
            'x' | 'u' => self.hex_escape(start, c)?,
            _ => {
                text.push('\\');
                c
            }
        })
    }
    fn hex_escape(&mut self, start: usize, escape: char) -> Result<char> {
        let width = if escape == 'x' { 2 } else { 4 };
        let Some(code) = hex_prefix(self.rest(), width) else {
            let mut diagnostic = Diagnostic::error(
                "CQL_STRING_ESCAPE",
                format!(
                    r"Write {width} hexadecimal digits after \{escape}, or \\ for a literal backslash."
                ),
            );
            diagnostic.span = Some(Box::new(span(self.input, start, self.pos)));
            return Err(Failure {
                diagnostic,
                unsupported: false,
            });
        };
        self.pos += width;
        if let Some(c) = char::from_u32(u32::from(code)) {
            return Ok(c);
        }
        if (0xd800..=0xdbff).contains(&code)
            && let Some(tail) = self.rest().strip_prefix(r"\u")
            && let Some(low) = hex_prefix(tail, 4)
            && let Some(Ok(c)) = char::decode_utf16([code, low]).next()
        {
            self.pos += 6;
            return Ok(c);
        }
        self.rewind(start);
        self.fail(
            "A lone UTF-16 surrogate is outside the supported string syntax.",
            true,
        )
    }
    fn identifier(&mut self) -> Result<String> {
        self.space();
        if self.rest().starts_with('"') {
            return self.string();
        }
        self.unquoted_identifier()
    }
    fn unquoted_identifier(&mut self) -> Result<String> {
        let start = self.pos;
        self.name_letters(start);
        if self.pos == start {
            self.fail(NO_NAME, true)
        } else {
            Ok(self.input[start..self.pos].into())
        }
    }
    /// Skip the letters and indices that belong to the name starting at `start`.
    fn name_letters(&mut self, start: usize) {
        while let Some(c) = self.rest().chars().next() {
            if c.is_alphanumeric() || "_@#.%".contains(c) {
                self.pos += c.len_utf8();
            } else if c == ':'
                && !self.rest().starts_with(":=")
                && self.rest()[1..]
                    .chars()
                    .next()
                    .is_some_and(|x| x.is_alphanumeric() || x == '_')
            {
                self.pos += 1;
            } else if c == '[' && self.pos > start {
                let before = self.pos;
                self.pos += 1;
                while self.rest().starts_with(|x: char| x.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.pos > before + 1 && self.rest().starts_with(']') {
                    self.pos += 1;
                } else {
                    self.rewind(before);
                    break;
                }
            } else {
                break;
            }
        }
    }
    fn check_field_name(&self, start: usize, field: &str) -> Result<()> {
        if !self.input[start..].starts_with('"') && field.contains(':') {
            let (start, text) = self
                .unquoted_timestamp(start, field)
                .unwrap_or((start, field));
            let mut diagnostic = Diagnostic::error(
                "CQL_FIELD_NAME_COLON",
                format!(
                    "Unquoted text '{text}' contains ':'. Put it in double quotes: {}.",
                    quote(text)
                ),
            );
            diagnostic.span = Some(Box::new(span(self.input, start, start + text.len())));
            return Err(Failure {
                diagnostic,
                unsupported: false,
            });
        }
        Ok(())
    }
    fn unquoted_timestamp(&self, start: usize, word: &str) -> Option<(usize, &str)> {
        if !matches!(word.as_bytes().get(2), Some(b'T' | b't')) {
            return None;
        }
        // The expression parser has already read YYYY-MM- as arithmetic.
        let start = start.checked_sub(8)?;
        let source = self.input.get(start..)?;
        if self.input[..start].ends_with(|c: char| c.is_alphanumeric() || "_.@#".contains(c)) {
            return None;
        }
        let (date_time, mut tail) = source.split_at_checked(16)?;
        if !date_time
            .bytes()
            .zip(*b"0000-00-00T00:00")
            .all(|(byte, expected)| match expected {
                b'0' => byte.is_ascii_digit(),
                b'T' => byte.eq_ignore_ascii_case(&expected),
                _ => byte == expected,
            })
        {
            return None;
        }
        if let [b':', b'0'..=b'9', b'0'..=b'9', ..] = tail.as_bytes() {
            tail = &tail[3..];
        }
        if let Some(fraction) = tail.strip_prefix('.')
            && fraction.starts_with(|c: char| c.is_ascii_digit())
        {
            tail = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
        }
        tail = match tail.as_bytes() {
            [b'Z' | b'z', ..] => &tail[1..],
            [
                b'+' | b'-',
                b'0'..=b'9',
                b'0'..=b'9',
                b':',
                b'0'..=b'9',
                b'0'..=b'9',
                ..,
            ] => &tail[6..],
            _ => tail,
        };
        let text = &source[..source.len() - tail.len()];
        (text.len() >= 8 + word.len()
            && !tail.starts_with(|c: char| c.is_alphanumeric() || "_.:".contains(c)))
        .then_some((start, text))
    }
    /// A bare word in an expression can be a date that needs another form.
    fn check_operand_word(
        &self,
        start: usize,
        word: &str,
        context: ExpressionContext,
    ) -> Result<()> {
        let date = self.unquoted_timestamp(start, word);
        if matches!(context, ExpressionContext::IntervalEndpoint)
            && let Some((start, text)) = date
            && let Some(message) = super::validate::endpoint_date_advice(text)
        {
            let mut diagnostic = Diagnostic::error("CQL_UNSUPPORTED_DURATION", message);
            diagnostic.span = Some(Box::new(span(self.input, start, start + text.len())));
            return Err(Failure {
                diagnostic,
                unsupported: true,
            });
        }
        self.check_field_name(start, word).map_err(|mut failure| {
            if matches!(context, ExpressionContext::Field | ExpressionContext::Value)
                && let Some((_, text)) = date
                && let Some(advice) = super::validate::numeric_date_advice(text)
            {
                failure.diagnostic.message += &format!(" {advice}");
            }
            failure
        })
    }
    /// `bytes%1024` is one name to the platform, though it reads like a remainder.
    fn advise_modulo_name(&mut self, start: usize, name: &str, calculation: bool) {
        let mut parts = name.split('%');
        let divisor = parts.next_back().unwrap_or_default();
        if self.input[start..].starts_with('"')
            || !name.contains('%')
            || divisor.is_empty()
            || parts.any(str::is_empty)
            || !(calculation || divisor.bytes().all(|b| b.is_ascii_digit()))
        {
            return;
        }
        let remainder = name.replace('%', " % ");
        let quoted = quote(name);
        let advice = if calculation {
            format!(
                "Put spaces around %: {remainder}. To read a field with this name, write getField({quoted})."
            )
        } else {
            format!(
                "Calculate it in a step before, as in remainder := {remainder}. To use a field with this name, write {quoted}."
            )
        };
        let message =
            format!("{name} is one field name here, so this calculates no remainder. {advice}");
        let range = start..start + name.len();
        self.advise("CQL_MODULO_SPACING", message, false, Some(range));
    }
    fn check_assignment_target(&mut self, start: usize, field: &str) -> Result<()> {
        self.check_field_name(start, field)?;
        if !self.input[start..].starts_with('"') && reserved_field_prefix(field) {
            self.rewind(start);
            return self.fail(
                "Quote assignment field names whose initial segment is NOT, AND or OR.",
                true,
            );
        }
        Ok(())
    }
    fn pipeline(&mut self, kind: PipelineKind) -> Result<Pipeline> {
        let named_query_kind =
            std::mem::replace(&mut self.named_query_kind, PipelineKind::Subquery);
        let pipeline = self.nested(|p| {
            let pipeline_start = p.pos;
            let enclosing_stage = (p.stage, std::mem::take(&mut p.terms));
            let mut steps = Vec::new();
            let mut advisories = Vec::new();
            let mut step_ranges = Vec::new();
            p.space();
            if p.ending() && !p.rest().starts_with('|') {
                return if kind == PipelineKind::TopLevel && p.rest().is_empty() {
                    Ok(Pipeline::default())
                } else {
                    p.fail("Write a stage in this pipeline, such as '*'.", false)
                };
            }
            let has_leading_pipe = p.eat("|");
            if has_leading_pipe {
                let pipe = p.pos - 1;
                if kind == PipelineKind::Arm {
                    p.rewind(pipe);
                    return p.fail("Remove the leading pipe from this branch.", false);
                }
                if p.ending() {
                    if kind == PipelineKind::TopLevel && p.rest().is_empty() {
                        advisories.push((
                            0,
                            empty_stage_advice(
                                pipe,
                                "This pipe has no stage. Write a query or use * to match all events.",
                                false,
                            ),
                        ));
                        steps.push(Step::Filter(Filter::Text(Pattern::Any)));
                        return Ok(Pipeline {
                            steps,
                            advisories,
                            step_ranges,
                        });
                    }
                    p.rewind(pipe);
                    return p.fail("Expected a stage after the leading pipe.", false);
                }
                advisories.push((
                    0,
                    empty_stage_advice(pipe, "The leading pipe has no effect.", true),
                ));
            }
            let enclosing_groups = std::mem::take(&mut p.mixed_groups);
            let mut stages = 0;
            loop {
                let enclosing = std::mem::take(&mut p.advisories);
                let enclosing_text = std::mem::take(&mut p.bare_text_terms);
                let mut suffix = LinkSuffix::new(kind);
                let earlier_strings = p.strings.len();
                let start = p.pos;
                p.stage = start;
                p.terms.clear();
                let step = p
                    .step(has_leading_pipe || !steps.is_empty(), &mut suffix)
                    .map_err(|mut failure| {
                        if failure.diagnostic.span.is_none() && start < p.pos {
                            failure.diagnostic.span = Some(Box::new(span(p.input, start, p.pos)));
                        }
                        failure
                    })?;
                if let Some(Step::Filter(filter)) = &step
                    && let Some((_, range)) = suffix.steps.first()
                    && filter.has_call()
                {
                    return Err(p.link_and_function(&suffix, range.clone()));
                }
                let end = p.end_before(suffix.filter_end.unwrap_or(p.pos));
                if let (Some(step), Some(previous), Some(previous_range)) =
                    (&step, steps.last(), step_ranges.last())
                {
                    p.advise_pipe_alternative(previous, previous_range, step, start..end);
                }
                for string in p.strings.split_off(earlier_strings) {
                    let raw = &p.input[string.range.start + 1..string.range.end - 1];
                    if let Some(message) = control_escape_advice(raw, string.usage) {
                        p.advisories.push(Advisory {
                            code: "CQL_STRING_ESCAPE_CONTROL",
                            message,
                            informational: false,
                            compared_pattern: None,
                            range: Some(string.range),
                        });
                    } else if string.usage == StringUse::Regex
                        && let Some(escape) = quoted_regex_escape(raw)
                    {
                        p.advisories.push(Advisory {
                            code: "CQL_REGEX_QUOTED_ESCAPE",
                            message: format!(
                                r"The regex receives \{escape}. Write \\{escape} in the quoted argument to express it without an unknown string escape."
                            ),
                            informational: true,
                            compared_pattern: None,
                            range: Some(string.range),
                        });
                    }
                }
                p.bare_text_terms = enclosing_text;
                advisories.extend(
                    std::mem::replace(&mut p.advisories, enclosing)
                        .into_iter()
                        .map(|advice| (steps.len(), advice)),
                );
                if let Some(step) = step {
                    steps.push(step);
                    step_ranges.push(start..end);
                }
                for (link, range) in suffix.steps {
                    steps.push(link);
                    step_ranges.push(range);
                }
                stages += 1;
                p.space();
                if !p.eat("|") {
                    break;
                }
                let pipe = p.pos - 1;
                if p.ending() {
                    if p.rest().starts_with('|') {
                        return p.fail(EMPTY_STAGE, false);
                    }
                    let optional = if kind == PipelineKind::TopLevel {
                        p.rest().is_empty()
                    } else {
                        stages > 1
                    };
                    if !optional {
                        p.rewind(pipe);
                        return p.fail("Remove the trailing pipe from this pipeline.", false);
                    }
                    advisories.push((
                        steps.len() - 1,
                        empty_stage_advice(
                            pipe,
                            "The trailing pipe has no effect. Add a stage if the query is unfinished.",
                            true,
                        ),
                    ));
                    break;
                }
            }
            precedence::advise(
                &steps,
                &step_ranges,
                &p.parameter_starts,
                p.borrowed,
                std::mem::replace(&mut p.mixed_groups, enclosing_groups),
                &mut advisories,
            );
            borrowed_filters::suppress_time_filters(
                &p.input[pipeline_start..p.pos],
                &mut steps,
                &mut advisories,
            );
            if kind != PipelineKind::TopLevel && p.rest().starts_with(['}', ';']) {
                (p.stage, p.terms) = enclosing_stage;
            }
            Ok(Pipeline {
                steps,
                advisories,
                step_ranges,
            })
        });
        self.named_query_kind = named_query_kind;
        pipeline
    }
    fn step(&mut self, after_pipe: bool, suffix: &mut LinkSuffix) -> Result<Option<Step>> {
        self.space();
        let start = self.pos;
        if self.parameters.is_some()
            && let Some((end, parenthesis)) = self.saved_call_header()
        {
            let name = &self.input[start..end];
            if !name[1..].trim_start_matches('"').starts_with("parser://") {
                self.pos = parenthesis;
                if let Ok(call) = self.call(name.into(), start) {
                    return Ok(Some(Step::Call(call)));
                }
                self.rewind(start);
            }
        }
        if self.keyword("case") && self.eat("{") {
            let mut cases = Vec::new();
            loop {
                cases.push(self.pipeline(PipelineKind::Arm)?);
                if self.eat("}") {
                    break;
                }
                self.expect(";")?;
                if self.eat("}") {
                    break;
                }
            }
            if let Some(branch) = cases.last_mut()
                && let Some((word, _)) = slips::last_case_branch(self.input, branch)
            {
                branch.advisories.retain(|(_, advice)| {
                    advice.code != "CQL_BARE_FUNCTION_NAME" || advice.range.as_ref() != Some(&word)
                });
            }
            return Ok(Some(Step::Case(cases)));
        }
        self.rewind(start);
        if let Ok(name) = self.identifier() {
            let adjacent_call = self.rest().starts_with('(') && !name.contains('%');
            if self.eat(":=") {
                self.check_assignment_target(start, &name)?;
                self.space();
                let value_start = self.pos;
                let (value, word_negation) =
                    self.expression_with_word_negation(0, ExpressionContext::Field)?;
                self.reject_array_suffix(value_start, &value, None)?;
                if word_negation {
                    return self.fail(
                        "Use ! to negate a direct assignment value, as in !(a > 1).",
                        false,
                    );
                }
                return Ok(Some(Step::Assign { field: name, value }));
            }
            if self.rest().starts_with("=~")
                && self.probe(self.pos + 2, |p| {
                    p.space();
                    if p.eat("!") {
                        p.space();
                        return !p.rest().starts_with('/');
                    }
                    !p.rest().starts_with(['/', '"', '*'])
                })
            {
                self.pos += 2;
                self.check_field_name(start, &name)?;
                let negated = self.eat("!");
                self.space();
                let word_not = !negated
                    && self.rest().split_at_checked(3).is_some_and(|(word, tail)| {
                        matches!(word, "not" | "NOT")
                            && (tail.starts_with(query_space)
                                || tail.starts_with("//")
                                || tail.starts_with("/*"))
                    });
                if word_not {
                    self.pos += 3;
                    self.space();
                }
                let negated = word_not || negated;
                if self.rest().starts_with('/') {
                    return self.refuse_negated_regex(&name, self.pos);
                }
                let call_start = self.pos;
                let n = self.unquoted_identifier()?;
                let mut c = self.call(n, call_start)?;
                self.check_link_after_call(suffix.kind)?;
                if !self.ending() {
                    return self.refuse_bound_function(start, &name, c, negated);
                }
                if c.name.eq_ignore_ascii_case("regex") {
                    c.field_binding = Some(c.args.len());
                }
                c.args.push(Arg {
                    name: Some("field".into()),
                    value: Value::String(name),
                });
                return Ok(Some(if negated {
                    Step::Filter(Filter::Not(Box::new(Filter::Call(c))))
                } else {
                    Step::Call(c)
                }));
            }
            if self.keyword("match") && self.eat("{") {
                self.check_field_name(start, &name)?;
                self.advise_modulo_name(start, &name, false);
                let mut arms = Vec::new();
                let mut unquoted_true = None;
                loop {
                    self.space();
                    let spelling = self.pos;
                    let pat = self.match_pattern(&name)?;
                    if self.input[spelling..self.pos] == *"true" {
                        unquoted_true.get_or_insert((arms.len(), spelling..self.pos));
                    }
                    self.expect("=>")?;
                    arms.push((pat, self.pipeline(PipelineKind::Arm)?));
                    if self.eat("}") {
                        break;
                    }
                    self.expect(";")?;
                    if self.eat("}") {
                        break;
                    }
                }
                if let Some((index, spelling)) = unquoted_true
                    && index + 1 < arms.len()
                    && arms.iter().position(super::validate::catch_all_arm) == Some(index)
                {
                    self.advise("CQL_UNREACHABLE_BRANCH", "In match, an unquoted true takes every event, like *, so the branches after it never run. To match the text, write \"true\".", false, Some(spelling));
                }
                return Ok(Some(Step::Match { field: name, arms }));
            }
            if !name.eq_ignore_ascii_case("not")
                && !self.input[start..].starts_with('"')
                && adjacent_call
            {
                self.rewind(start);
                let name = self.unquoted_identifier()?;
                let call = self.call(name, start)?;
                self.check_link_after_call(suffix.kind)?;
                let end = self.pos;
                let composition =
                    self.function_composition && (self.keyword("AND") || self.keyword("OR"));
                self.rewind(end);
                if composition {
                    return self.nested(|p| {
                        let first = p.or_tail(
                            Some(Filter::Call(call)),
                            p.bare_text_terms.len(),
                            0,
                            suffix,
                        )?;
                        let filter = p.and_tail(first, start, 0, suffix)?;
                        if let Some(filter) = &filter
                            && !p.advise_field_exists_text(filter)
                        {
                            p.advise_event_field_text(start, filter);
                        }
                        Ok(filter.map(Step::Filter))
                    });
                }
                return Ok(Some(Step::Call(call)));
            }
        }
        self.rewind(start);
        if self.eat("[") {
            let mut args = Vec::new();
            if !self.eat("]") {
                loop {
                    self.reject_comma()?;
                    args.push(self.aggregate_list_item()?);
                    if self.eat("]") {
                        break;
                    }
                    self.list_separator(']')?;
                }
            }
            return Ok(Some(Step::Call(Call {
                name: "stats".into(),
                args: vec![Arg {
                    name: None,
                    value: Value::Array(args),
                }],
                start,
                end: self.pos,
                field_binding: None,
                plain_fields: None,
            })));
        }
        self.rewind(start);
        self.space();
        let first = self.pos;
        let earlier = self.null_phrases.len();
        let Some(filter) = self.and(suffix)? else {
            return Ok(None);
        };
        // A comparison anywhere in this filter identifies a plain word as a field,
        // even when the null phrase is parenthesized or the value is a parameter.
        for (index, name) in self.null_phrases.drain(earlier..) {
            if filter.any_comparison(&|field, _, _| field == name) {
                self.advisories[index].informational = false;
            }
        }
        let filter_end = suffix.filter_end.unwrap_or(self.pos);
        if self.probe(filter_end, |p| p.looks_like_sql(first, &filter)) {
            self.advise(
                "CQL_SQL_STATEMENT",
                "This stage looks like SQL SELECT ... FROM. CQL searches those words as text. Choose the source in the search target or with a CQL source filter, write field comparisons directly, and use select(...) to project fields.",
                false,
                None,
            );
        } else if !self.advise_field_exists_text(&filter)
            && matches!(&filter, Filter::Text(_) | Filter::And(_) | Filter::Or(_))
        {
            let mut head = &filter;
            while let Filter::And(xs) | Filter::Or(xs) = head {
                head = &xs[0];
            }
            if let Filter::Text(Pattern::Text(word)) = head
                && self.input[first..].starts_with(word)
                && !word.starts_with('"')
            {
                let lower = word.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "stats" | "summarize" | "count" | "chart" | "timechart" | "aggregate"
                ) && !matches!(filter, Filter::Text(_))
                    && !super::advice::aggregate_phrase(word, &self.input[first..self.pos])
                {
                    return Ok(Some(Step::Filter(filter)));
                }
                if let Some(function) = crate::catalog::FUNCTIONS
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(word))
                {
                    if !borrowed_filters::ordinary_phrase(
                        word,
                        &filter,
                        &self.input[first..filter_end],
                    ) {
                        self.advise("CQL_BARE_FUNCTION_NAME", format!("{word} is searched as text; write {}() to call the function, or quote it to search for the text.", function.name), false, Some(first..first + word.len()));
                    }
                } else if !(after_pipe
                    && self.probe(self.end_before(filter_end), |p| {
                        p.advise_borrowed_command(first, word, &filter)
                    }))
                    && let Some(hint) = bare_command_word_hint(word)
                {
                    self.advise(
                        "CQL_BARE_COMMAND_WORD",
                        format!(
                            "{word} is not a query-language command here and is searched as text.{hint}"
                        ),
                        false,
                        Some(first..if borrowed_filters::extended_command(word) {
                            self.end_before(filter_end)
                        } else {
                            first + word.len()
                        }),
                    );
                }
            }
            self.advise_event_field_text(first, &filter);
        }
        Ok(Some(Step::Filter(filter)))
    }
    fn check_link_after_call(&mut self, kind: PipelineKind) -> Result<()> {
        let end = self.pos;
        if self.probe(end, |p| p.ending()) || !self.rest().contains("<=>") {
            return Ok(());
        }
        // Read only the rest of this step. Keep the original parse state for ordinary call syntax.
        let mut tail = Parser::new(self.input, end, self.function_composition);
        tail.depth = self.depth;
        tail.nodes = self.nodes;
        let mut suffix = LinkSuffix::new(kind);
        let _ = tail.keyword("AND") || tail.keyword("OR");
        let result = tail.and(&mut suffix);
        if let Err(failure) = result
            && failure.diagnostic.code == "CQL_LINK_PLACEMENT"
        {
            return Err(failure);
        }
        if let Some((_, range)) = suffix.steps.first() {
            return Err(self.link_and_function(&suffix, range.clone()));
        }
        Ok(())
    }
    fn link_and_function(&self, suffix: &LinkSuffix, range: Range<usize>) -> Failure {
        self.link_failure(
            suffix,
            "CQL_FUNCTION_FILTER_COMPOSITION",
            "Filter functions must be separate from links. Write a pipe before the link.",
            range,
        )
    }
    fn link_failure(
        &self,
        suffix: &LinkSuffix,
        code: &str,
        message: &str,
        range: Range<usize>,
    ) -> Failure {
        let (code, message) = match suffix.kind {
            PipelineKind::MandatoryCorrelation | PipelineKind::AggregationCorrelation => {
                (code, message)
            }
            _ => ("CQL_LINK_PLACEMENT", LINK_PLACEMENT),
        };
        let mut diagnostic = Diagnostic::error(code, message);
        diagnostic.span = Some(Box::new(span(self.input, range.start, range.end)));
        Failure {
            diagnostic,
            unsupported: false,
        }
    }
    /// `| @timestamp` searches for that text, which events rarely hold. Another finding of the
    /// stage has the better advice.
    fn advise_event_field_text(&mut self, start: usize, filter: &Filter) {
        let mut terms = self.bare_text_terms.iter();
        let Some(term) = terms.find(|term| event_field(&self.input[(*term).clone()])) else {
            return;
        };
        let term = term.clone();
        if self.advisories.iter().any(|advice| {
            let range = advice.range.as_ref();
            !advice.informational && range.is_some_and(|range| range.end > start)
        }) {
            return;
        }
        let name = &self.input[term.clone()];
        let text = |term: &&Filter| matches!(term, Filter::Text(_));
        let alone = !matches!(filter, Filter::And(terms) if terms.iter().filter(text).count() > 1);
        let form = if alone {
            format!("To require the field, write {name}=*.")
        } else {
            // `@rawstring=VALUE` compares the whole event.
            let value = if name == "@rawstring" {
                String::new()
            } else {
                format!("{name}=VALUE or ")
            };
            format!("A filter on the field needs an operator, such as {value}{name}=/REGEX/.")
        };
        let message = format!("This searches for the text {name}. {form}");
        self.advise("CQL_FIELD_EXISTS_TEXT", message, false, Some(term));
    }
    fn advise_field_exists_text(&mut self, filter: &Filter) -> bool {
        let (Filter::And(terms), [field, exists]) = (filter, self.bare_text_terms.as_slice())
        else {
            return false;
        };
        let name = &self.input[field.clone()];
        let gap = &self.input[field.end..exists.start];
        if !gap.starts_with(char::is_whitespace)
            || !gap.chars().all(char::is_whitespace)
            || !self.input[exists.clone()].eq_ignore_ascii_case("exists")
            || !field_like_identifier(name)
            || terms
                .iter()
                .filter(|term| matches!(term, Filter::Text(Pattern::Text(_))))
                .count()
                != 2
        {
            return false;
        }
        self.advisories.push(Advisory {
            code: "CQL_FIELD_EXISTS_TEXT",
            message: format!("This searches two text terms. To require the field, write {name}=*."),
            informational: false,
            compared_pattern: None,
            range: Some(field.start..exists.end),
        });
        true
    }
    fn match_pattern(&mut self, field: &str) -> Result<Pattern> {
        self.space();
        let guard = self.pos;
        let negated = self.eat("!") || self.keyword("not");
        self.space();
        let start = self.pos;
        if let Ok(name) = self.unquoted_identifier()
            && self.rest().starts_with('(')
        {
            let mut call = self.call(name, start)?;
            if !crate::catalog::function(&call.name)
                .is_some_and(|spec| matches!(spec.name, "in" | "cidr" | "hashMatch" | "wildcard"))
            {
                self.rewind(start);
                return self.fail(
                    "Use a single-field filter such as in(), cidr() or wildcard() as the match guard.",
                    false,
                );
            }
            if !call
                .args
                .iter()
                .any(|arg| arg.name.as_deref() == Some("field"))
            {
                call.field_binding = Some(call.args.len());
                call.args.push(Arg {
                    name: Some("field".into()),
                    value: Value::String(field.into()),
                });
            }
            return Ok(Pattern::Predicate { call, negated });
        }
        self.rewind(guard);
        let pattern = self.pattern(true)?;
        Ok(if matches!(&self.input[guard..self.pos], "*" | "true") {
            Pattern::Any
        } else {
            pattern
        })
    }
    fn looks_like_sql(&mut self, start: usize, filter: &Filter) -> bool {
        let Filter::And(terms) = filter else {
            return false;
        };
        let [
            Filter::Text(Pattern::Text(select)),
            Filter::Text(projection),
            Filter::Text(Pattern::Text(from)),
            Filter::Text(Pattern::Text(source)),
            rest @ ..,
        ] = terms.as_slice()
        else {
            return false;
        };
        let projection = match projection {
            Pattern::Any => "*",
            Pattern::Text(text) if simple_identifier(text) => text,
            _ => return false,
        };
        if !select.eq_ignore_ascii_case("select")
            || !from.eq_ignore_ascii_case("from")
            || !simple_identifier(source)
        {
            return false;
        }
        let Some(end) =
            self.bare_prefix_end(start, &[select, projection, from, source], str::trim_start)
        else {
            return false;
        };
        if rest.is_empty() {
            return (projection == "*" || (select == "SELECT" && from == "FROM"))
                && self.trivia_ends_stage(end);
        }
        let [
            Filter::Text(Pattern::Text(clause)),
            Filter::Compare { .. },
            ..,
        ] = rest
        else {
            return false;
        };
        if !clause.eq_ignore_ascii_case("where") {
            return false;
        }
        let Some(after_where) = self.input[end..self.pos]
            .strip_prefix(char::is_whitespace)
            .and_then(|rest| rest.trim_start().strip_prefix(clause))
            .filter(|rest| rest.starts_with(char::is_whitespace))
        else {
            return false;
        };
        let explicit_and = self.probe(self.pos - after_where.len(), |p| p.keyword("AND"));
        !explicit_and
    }
    fn bare_prefix_end(
        &self,
        start: usize,
        terms: &[&str],
        skip: fn(&str) -> &str,
    ) -> Option<usize> {
        let (first, others) = terms.split_first()?;
        let mut rest = self.input[start..self.pos].strip_prefix(first)?;
        for term in others {
            let spaced = rest.strip_prefix(char::is_whitespace)?;
            rest = skip(spaced).strip_prefix(term)?;
        }
        Some(self.pos - rest.len())
    }
    fn trivia_ends_stage(&mut self, offset: usize) -> bool {
        let end = self.pos;
        self.probe(offset, |p| {
            p.space();
            p.pos
        }) == end
    }
    fn advise(
        &mut self,
        code: &'static str,
        message: impl Into<String>,
        informational: bool,
        range: Option<Range<usize>>,
    ) {
        self.advisories.push(Advisory {
            code,
            message: message.into(),
            informational,
            compared_pattern: None,
            range,
        });
    }
    fn and(&mut self, suffix: &mut LinkSuffix) -> Result<Option<Filter>> {
        self.nested(|p| {
            p.space();
            let start = p.pos;
            let links_before = suffix.steps.len();
            let first = p.or(suffix)?;
            p.and_tail(first, start, links_before, suffix)
        })
    }
    fn and_tail(
        &mut self,
        first: Option<Filter>,
        start: usize,
        links_before: usize,
        suffix: &mut LinkSuffix,
    ) -> Result<Option<Filter>> {
        let mut xs = Vec::new();
        let mut starts = Vec::new();
        if let Some(first) = first {
            xs.push(first);
            starts.push((start, std::mem::take(&mut self.or_starts)));
        }
        loop {
            let boundary = self.pos;
            if !self.keyword("AND") && self.ending() {
                break;
            }
            self.space();
            let start = self.pos;
            let after_link = suffix.steps.len() > links_before;
            if let Some(filter) = self.or(suffix)? {
                if after_link {
                    let message = match suffix.kind {
                        PipelineKind::AggregationCorrelation
                            if matches!(&filter, Filter::Call(call) if crate::catalog::function(&call.name)
                                .is_none_or(|f| f.effect == crate::catalog::Effect::Aggregate)) =>
                        {
                            "Write a pipe before this function call."
                        }
                        PipelineKind::AggregationCorrelation => AGGREGATION_LINK_ORDER,
                        _ => LINK_ORDER,
                    };
                    return Err(self.link_failure(
                        suffix,
                        "CQL_LINK_ORDER",
                        message,
                        start..self.end(),
                    ));
                }
                xs.push(filter);
                starts.push((start, std::mem::take(&mut self.or_starts)));
            }
            if !xs.is_empty() && suffix.steps.len() > links_before {
                suffix.filter_end.get_or_insert(boundary);
            }
        }
        if xs.is_empty() {
            return Ok(None);
        }
        let direct_or = starts.iter().any(|(_, others)| !others.is_empty());
        if xs.len() == 1 && !direct_or {
            self.advise_match_operators(&[&xs[0]], &[start]);
            self.advise_borrowed_terms(&[&xs[0]], &[start]);
        } else {
            // `or` binds tighter, so it takes the first or last word of a phrase beside it.
            let mut words = Vec::with_capacity(xs.len());
            let mut word_starts = Vec::with_capacity(xs.len());
            for (term, (start, others)) in xs.iter().zip(&starts) {
                match term {
                    Filter::Or(alternatives) if !others.is_empty() => words.extend(alternatives),
                    _ => words.push(term),
                }
                word_starts.push(*start);
                word_starts.extend(others);
            }
            if self.bound_rewrites {
                self.advise_filter_commands(&words, &word_starts, suffix.kind)?;
            }
            self.advise_match_operators(&words, &word_starts);
            self.advise_foreign_filters(&words, &word_starts);
            self.advise_borrowed_terms(&words, &word_starts);
            self.advise_single_ampersand(&words, &word_starts);
        }
        if xs.len() == 1 {
            return Ok(Some(xs.remove(0)));
        }
        if direct_or {
            let direct = starts
                .iter()
                .enumerate()
                .filter_map(|(i, (_, others))| (!others.is_empty()).then_some(i))
                .collect();
            let filter_end = suffix.filter_end.unwrap_or(self.pos);
            let end = self.end_before(filter_end);
            let range = start..end;
            let can_rewrite = !has_position(&self.parameter_starts, &range);
            self.mixed_groups.insert(
                xs.as_ptr(),
                precedence::MixedGroup {
                    direct,
                    range,
                    can_rewrite,
                },
            );
        }
        Ok(Some(Filter::And(xs)))
    }
    fn advise_null_phrase(
        &mut self,
        terms: &[&Filter],
        starts: &[usize],
        index: usize,
        name: &str,
    ) -> bool {
        use super::advice::filter_scope::{source_filter, surrounding_filter, trivia};

        let tail = &terms[index..];
        if !name.chars().any(|c| c.is_alphabetic() || c == '_')
            || !name.chars().all(|c| c.is_alphanumeric() || c == '_')
            || !matches!(
                terms[..index],
                [] | [Filter::Compare { .. }] | [Filter::Text(Pattern::Any)]
            )
        {
            return false;
        }
        let [_, Filter::Text(Pattern::Text(is)), target] = tail else {
            return false;
        };
        let target = match target {
            Filter::Text(Pattern::Text(word)) => (word, false),
            Filter::Not(term) => match term.as_ref() {
                Filter::Text(Pattern::Text(word)) => (word, true),
                _ => return false,
            },
            _ => return false,
        };
        let op = starts[index + 1];
        let value = starts[index + 2];
        let end = self.end();
        let target_source = &self.input[value..end];
        if !is.eq_ignore_ascii_case("is")
            || !target.0.eq_ignore_ascii_case("null")
            || !self.input[op..value]
                .strip_prefix(is)
                .is_some_and(|tail| !tail.is_empty() && trivia(tail).is_empty())
            || after_bare_text(target_source, target.0, target.1) != Some("")
        {
            return false;
        }
        let negated = matches!(terms[index], Filter::Not(_));
        let Some(after_name) = after_bare_text(&self.input[starts[index]..op], name, negated)
        else {
            return false;
        };
        let start = op - after_name.len() - name.len();
        let Some(scope) = surrounding_filter(self.input, self.stage, start..end) else {
            return false;
        };
        let before = &self.input[self.stage..scope.range.start];
        let after_pipe =
            before.trim().is_empty() && self.input[..self.end_before(self.stage)].ends_with('|');
        if !after_pipe && !source_filter(before) {
            return false;
        }
        let op = if scope.negated != target.1 { "=" } else { "!=" };
        self.advise(
            "CQL_OPERATOR_TEXT",
            format!("This searches event text. Write {}{op}*. To search for the phrase, put it in double quotes.", field(name)),
            false,
            Some(scope.range),
        );
        true
    }

    fn advise_foreign_filters(&mut self, terms: &[&Filter], starts: &[usize]) {
        for (index, pair) in terms.windows(2).enumerate() {
            let (name, negated_name) = match pair[0] {
                Filter::Text(Pattern::Text(name)) => (name, false),
                Filter::Not(inner) => match inner.as_ref() {
                    Filter::Text(Pattern::Text(name)) => (name, true),
                    _ => continue,
                },
                _ => continue,
            };
            let start = starts[index];
            let op_start = starts[index + 1];
            if !simple_identifier(name.strip_prefix(['#', '@']).unwrap_or(name))
                || !after_bare_text(&self.input[start..op_start], name, negated_name).is_some_and(
                    |tail| !tail.is_empty() && super::advice::filter_scope::trivia(tail).is_empty(),
                )
            {
                continue;
            }
            let next = terms.get(index + 2);
            let op_end = starts.get(index + 2).copied().unwrap_or(self.pos);
            let spelling = &self.input[op_start..op_end];
            let tested = name.as_str();
            let field_name = field_like_identifier(tested);
            if self.advise_null_phrase(terms, starts, index, tested)
                || self.advise_borrowed_words(start, tested, op_start, negated_name)
            {
                continue;
            }
            let (code, reason, hint, end) = match pair[1] {
                Filter::Not(inner)
                    if field_name
                        && let Filter::Text(Pattern::Text(w)) = inner.as_ref()
                        && w.eq_ignore_ascii_case("exists")
                        && let Some(tail) = after_bare_text(spelling, w, true) =>
                {
                    (
                        "CQL_NULL_TEXT",
                        "This searches event text. To require an absent field, write",
                        format!("not {tested}=*"),
                        op_end - tail.len(),
                    )
                }
                Filter::Text(Pattern::Text(word)) if word.eq_ignore_ascii_case("is") => {
                    let (target, negated) = match next {
                        Some(Filter::Text(Pattern::Text(target))) => (target, false),
                        Some(Filter::Not(inner)) => match inner.as_ref() {
                            Filter::Text(Pattern::Text(target)) => (target, true),
                            _ => continue,
                        },
                        _ => continue,
                    };
                    let source = &self.input[op_end..];
                    if !spelling.strip_prefix(word).is_some_and(only_whitespace) {
                        continue;
                    }
                    let Some(after_target) = after_bare_text(source, target, negated) else {
                        continue;
                    };
                    let null_field = match (
                        tested.eq_ignore_ascii_case("null"),
                        target.eq_ignore_ascii_case("null"),
                    ) {
                        (false, true) => Some(tested),
                        (true, false)
                            if simple_identifier(
                                target.strip_prefix(['#', '@']).unwrap_or(target),
                            ) =>
                        {
                            Some(target.as_str())
                        }
                        _ => None,
                    };
                    if let Some(name) = null_field {
                        let field_like =
                            field_like_identifier(name) || word == "IS" && !all_capitals(name);
                        // Only adjacent bare words extend a phrase. The parser already
                        // knows the token positions, including comments between tokens.
                        let bare = |i: usize| match terms.get(i)? {
                            Filter::Text(Pattern::Text(word))
                                if self.input[starts[i]..].starts_with(word) =>
                            {
                                Some(starts[i]..starts[i] + word.len())
                            }
                            _ => None,
                        };
                        let end = self.input.len() - after_target.len();
                        let before = index
                            .checked_sub(1)
                            .and_then(bare)
                            .and_then(|word| self.input.get(word.end..start));
                        let after =
                            bare(index + 3).and_then(|word| self.input.get(end..word.start));
                        if field_like
                            || before
                                .into_iter()
                                .chain(after)
                                .all(|gap| !super::advice::filter_scope::trivia(gap).is_empty())
                        {
                            if !field_like {
                                self.null_phrases
                                    .push((self.advisories.len(), name.to_owned()));
                            }
                            let replacement = presence_filter(name, !negated != negated_name);
                            self.advise("CQL_NULL_TEXT", format!("This searches event text. Write {replacement}. To search for the phrase, put it in double quotes."), !field_like, Some(start..end));
                        }
                        continue;
                    }
                    let hint = if target.eq_ignore_ascii_case("empty")
                        && (field_name || word == "IS" && !all_capitals(tested))
                    {
                        if negated {
                            format!("({tested}=* {tested}!=\"\")")
                        } else {
                            format!("{tested}=\"\"")
                        }
                    } else {
                        continue;
                    };
                    let end = self.input.len() - after_target.len();
                    (
                        "CQL_NULL_TEXT",
                        "This searches event text. Write",
                        hint,
                        end,
                    )
                }
                _ => {
                    let Some((hint, end)) = self.foreign_operator_hint(
                        &terms[index + 1..],
                        &starts[index + 1..],
                        tested,
                    ) else {
                        continue;
                    };
                    (
                        "CQL_OPERATOR_TEXT",
                        "This operator is searched as event text. Write",
                        hint,
                        end,
                    )
                }
            };
            let hint = match hint.strip_prefix("not ") {
                Some(positive) if negated_name => positive.into(),
                None if negated_name => format!("not {hint}"),
                _ => hint,
            };
            self.advisories.push(Advisory {
                code,
                message: format!(
                    "{reason} {hint}. To search for the phrase, put it in double quotes."
                ),
                informational: false,
                compared_pattern: None,
                range: Some(start..end),
            });
        }
        if let [
            Filter::Text(Pattern::Text(command)),
            Filter::Compare {
                field: option,
                op,
                value: Pattern::Text(value),
                ..
            },
            Filter::Text(Pattern::Text(target)),
        ] = terms
            && command.eq_ignore_ascii_case("fillnull")
            && self.input[starts[0]..starts[1]]
                .strip_prefix(command)
                .is_some_and(only_whitespace)
            && option.eq_ignore_ascii_case("value")
            && op == "="
            && simple_identifier(target)
            && self.input[starts[2]..].starts_with(target)
        {
            self.advise("CQL_BARE_COMMAND_WORD", format!(
                "{command} is searched as text. To fill a missing field, write default(field={}, value={}).",
                field(target), quote(value)
            ), false, Some(starts[0]..starts[2] + target.len()));
        }
    }
    fn foreign_operator_hint(
        &self,
        terms: &[&Filter],
        starts: &[usize],
        tested: &str,
    ) -> Option<(String, usize)> {
        let [operator, Filter::Text(value), ..] = terms else {
            return None;
        };
        let value_start = starts[1];
        let spelling = &self.input[starts[0]..value_start];
        let source = &self.input[value_start..];
        let Filter::Text(Pattern::Text(op)) = operator else {
            return None;
        };
        if !spelling
            .strip_prefix(op.as_str())
            .is_some_and(only_whitespace)
        {
            return None;
        }
        let hint = match op.to_ascii_lowercase().as_str() {
            "matches" if source.starts_with('/') && matches!(value, Pattern::Regex { .. }) => {
                Some(format!("{tested}={}", value.render()))
            }
            op @ ("contains" | "startswith" | "endswith" | "equals") => {
                let Pattern::Text(text) = value else {
                    return None;
                };
                if text.is_empty()
                    || (!source.starts_with('"')
                        && !(field_like_identifier(tested)
                            && !spelling.contains(['\n', '\r'])
                            && source.starts_with(text.as_str())))
                {
                    return None;
                }
                if op == "equals" {
                    let value = text_at(op, text, source.starts_with('"'))?;
                    Some(format!("{tested}={value}"))
                } else {
                    super::advice::filter_scope::text_operator(tested, op, text, false)
                }
            }
            _ => None,
        }?;
        Some((hint, read_value(self.input, value_start)?.1))
    }
    fn or(&mut self, suffix: &mut LinkSuffix) -> Result<Option<Filter>> {
        let bare_terms_before = self.bare_text_terms.len();
        let links_before = suffix.steps.len();
        let first = self.primary_filter(suffix)?;
        self.or_tail(first, bare_terms_before, links_before, suffix)
    }
    fn or_tail(
        &mut self,
        first: Option<Filter>,
        bare_terms_before: usize,
        links_before: usize,
        suffix: &mut LinkSuffix,
    ) -> Result<Option<Filter>> {
        if !self.keyword("OR") {
            self.or_starts.clear();
            return Ok(first);
        }
        let mut terms: Vec<_> = first.into_iter().collect();
        let mut starts = Vec::new();
        loop {
            self.space();
            starts.push(self.pos);
            let next = self.primary_filter(suffix)?;
            if let Some((_, range)) = suffix.steps[links_before..].last() {
                return Err(self.link_failure(
                    suffix,
                    "CQL_SYNTAX",
                    "Links cannot be alternatives. Use OR only between filters, then write the links.",
                    range.clone(),
                ));
            }
            terms.extend(next);
            if !self.keyword("OR") {
                break;
            }
        }
        self.or_starts = starts;
        self.bare_text_terms.truncate(bare_terms_before);
        Ok(Some(Filter::Or(terms)))
    }
    fn colon_call(&self) -> bool {
        let source = self.rest();
        let end = source.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'));
        end.is_some_and(|end| {
            source[end..].starts_with('(')
                && source[..end].ends_with(':')
                && source[..end]
                    .chars()
                    .any(|c| c.is_alphanumeric() || c == '_')
        })
    }

    fn primary_filter(&mut self, suffix: &mut LinkSuffix) -> Result<Option<Filter>> {
        self.nested(|p| {
            p.space();
            p.terms.push(p.pos);
            if p.rest().starts_with(['#', '-'])
                && !p.advisories.iter().rev().find(|advice| advice.code == slips::COMMENT)
                    .and_then(|advice| advice.range.as_ref()).is_some_and(|range| range.contains(&p.pos))
                && let Some((range, message)) = slips::comment_text(p.input, p.pos, p.stage)
            {
                p.advise(slips::COMMENT, message, false, Some(range));
            }
            let bare_terms_before = p.bare_text_terms.len();
            let word_negation = p.keyword("NOT");
            if word_negation || p.eat("!") {
                if word_negation && p.ending() {
                    return Err(Failure { diagnostic: Diagnostic::error("CQL_RESERVED_WORD", "'not' is reserved; supply a filter to negate, or quote it to search for text."), unsupported: false });
                }
                let links_before = suffix.steps.len();
                let filter = p.primary_filter(suffix)?;
                if let Some((_, range)) = suffix.steps[links_before..].last() {
                    return Err(p.link_failure(
                        suffix,
                        "CQL_SYNTAX",
                        "Links cannot be negated. Use NOT only on filters, then write the links.",
                        range.clone(),
                    ));
                }
                p.bare_text_terms.truncate(bare_terms_before);
                return Ok(filter.map(|f| Filter::Not(Box::new(f))));
            }
            if p.eat("(") {
                let links_before = suffix.steps.len();
                let f = p.and(suffix)?;
                p.expect(")")?;
                p.bare_text_terms.truncate(bare_terms_before);
                if f.as_ref().is_some_and(Filter::has_call) {
                    if let Some((_, range)) = suffix.steps.get(links_before) {
                        return Err(p.link_and_function(suffix, range.clone()));
                    }
                    return p.fail(PAREN_FILTER_CALL, false);
                }
                return Ok(f);
            }
            let start = p.pos;
            if p.colon_call() {
                return p.fail(COLON_CALL, false);
            }
            if let Ok(name) = p.identifier() {
                let bare_boolean = matches!(&p.input[start..p.pos], "true" | "false");
                if p.rest().starts_with(":'")
                    && p.input[start..p.pos] == name
                    && let Some(error) = p.single_quoted_colon_error(&name)
                {
                    return Err(error);
                }
                if !p.input[start..].starts_with('"')
                    && p.rest().starts_with('(')
                    && !name.contains('%')
                {
                    return Ok(Some(Filter::Call(p.call(name, start)?)));
                }
                if p.input[start..].starts_with('"') && p.rest().starts_with('[') {
                    let closed = p.pos;
                    let path = p.probe(closed, |p| {
                        p.name_letters(start);
                        &p.input[closed..p.pos]
                    });
                    if !path.is_empty() {
                        let indexed = quote(&format!("{name}{path}"));
                        return p.fail(&format!("Write the index inside the double quotes: {indexed}."), false);
                    }
                }
                if p.eat("<=>") {
                    if matches!(suffix.kind, PipelineKind::TopLevel | PipelineKind::Subquery) {
                        let _ = p.identifier();
                        return Err(p.link_failure(suffix, "CQL_LINK_PLACEMENT", LINK_PLACEMENT, start..p.pos));
                    }
                    p.check_field_name(start, &name)?;
                    p.space();
                    if p.rest().starts_with('"') {
                        return p.fail("Quoted link targets are not qualified field references.", true);
                    }
                    let target = p.identifier()?;
                    suffix.steps.push((Step::Link { field: name, target }, start..p.pos));
                    return Ok(None);
                }
                p.space();
                for op in ["!=~", "=~", "!=", ">=", "<=", "=", ">", "<"] {
                    if p.rest().starts_with(op) {
                        let binding = op == "=~";
                        p.pos += op.len();
                        p.check_field_name(start, &name)?;
                        p.advise_modulo_name(start, &name, false);
                        let operator_end = p.pos;
                        p.space();
                        let op = match op {
                            "=~" => p.bound_filter_operator(start, &name, operator_end)?,
                            "!=~" if p.rest().starts_with('/') => {
                                return p.refuse_negated_regex(&name, p.pos);
                            }
                            "!=~" => {
                                if p.rest().starts_with('"')
                                    && let Some((Pattern::Text(text), end)) = read_value(p.input, p.pos)
                                    && let forms = borrowed_filters::value_or_regex(&field(&name), "!=", &quote(&text), &text)
                                    && !forms.is_empty()
                                {
                                    p.advise("CQL_OPERATOR_TEXT", format!("CQL has no !=~ operator. Here ~ is the compared value, and the quoted text is searched as event text.{forms}"), false, Some(start..end));
                                }
                                p.rewind(operator_end - 1);
                                "!="
                            }
                            _ => op,
                        };
                        let value_start = p.pos;
                        let value = p.comparison_pattern(start, &name, op)?;
                        // A whole-stage regex binding can use these words as field names.
                        if bare_boolean
                            && !(binding
                                && start == p.stage
                                && matches!(value, Pattern::Regex { .. })
                                && p.probe(p.pos, Self::ending))
                        {
                            let message = format!("Put the field on the left, as in `sampleFlag={name}`. If {name} is the field name, put it in double quotes.");
                            return Err(syntax_failure(p.input, start..p.end(), message));
                        }
                        let parameterized = p.has_open_parameter(value_start);
                        let borrowed = p.advise_borrowed_comparison(start, &name, op, value_start, &value);
                        if !borrowed {
                            p.advise_split_comparison(&name, &value, value_start);
                        }
                        let bare = match &value {
                            Pattern::Text(word)
                                if matches!(op, "=" | "!=")
                                    && !name.starts_with(['#', '@'])
                                    && p.input[value_start..].starts_with(word.as_str())
                                    && simple_identifier(word)
                                    && !["true", "false", "null"]
                                        .iter()
                                        .any(|literal| word.eq_ignore_ascii_case(literal)) =>
                            {
                                Some(BareComparison {
                                    field: name.clone(),
                                    op: op.into(),
                                    word: word.clone(),
                                    span: start..value_start + word.len(),
                                })
                            }
                            _ => None,
                        };
                        p.comparisons.push((start, bare));
                        return Ok(Some(Filter::Compare {
                            field: name.clone(),
                            op: op.into(),
                            value,
                            parameterized,
                        }));
                    }
                }
                if let Some(word) = p.rest().get(..4)
                    && word != "like" && word.eq_ignore_ascii_case("like")
                    && p.rest()[4..].starts_with(query_space)
                {
                    p.pos += 4;
                    p.space();
                    let value = p.comparison_pattern(start, &name, "like")?;
                    let tested = field(&name);
                    let form = match &value {
                        Pattern::Text(text) if text.starts_with('%') && text.ends_with('%')
                            && !text.trim_matches('%').contains('%') && !text.trim_matches('%').is_empty() =>
                        {
                            format!("{tested} like {}", quote(text.trim_matches('%')))
                        }
                        _ => format!("{tested} like {}", value.render()),
                    };
                    let range = start..p.pos;
                    let mut message = "The like operator must be lowercase.".to_owned();
                    if p.bound_rewrites && super::advice::checked_filter_edit(p.input, range.clone(), &form) {
                        message.push_str(&format!(" Write {form}."));
                    }
                    return Err(syntax_failure(p.input, range, message));
                }
                if p.keyword("like") {
                    if bare_boolean {
                        let message = format!("Put the field on the left, as in `sampleFlag like \"{name}\"`. If {name} is the field name, put it in double quotes.");
                        return Err(syntax_failure(p.input, start..p.pos, message));
                    }
                    p.check_field_name(start, &name)?;
                    p.space();
                    let value_start = p.pos;
                    let value = p.comparison_pattern(start, &name, "like")?;
                    p.advise_split_comparison(&name, &value, value_start);
                    if let Pattern::Text(text) = &value
                        && (text.starts_with('%')
                            || text.strip_suffix('%').is_some_and(|prefix| {
                                !prefix.ends_with(|c: char| c.is_ascii_digit())
                            }))
                        && text.chars().any(|c| c.is_alphanumeric())
                        && !text.contains('*')
                        && !literal_percent(text)
                    {
                        let tested = field(&name);
                        let form = percent_form(&tested, text);
                        let hint = if form.contains(" like ") {
                            format!("like already finds the text anywhere in the field: write {form}.")
                        } else {
                            format!("For a wildcard, write {form}.")
                        };
                        let literal = quote(&format!("*{text}*"));
                        p.advise("CQL_OPERATOR_TEXT", format!("In a like filter, % is an ordinary character. {hint} To find the percent signs too, write {tested}={literal}."), false, Some(start..p.pos));
                    }
                    p.comparisons.push((start, None));
                    return Ok(Some(Filter::Compare {
                        field: name.clone(),
                        op: "like".into(),
                        value,
                        parameterized: p.has_open_parameter(value_start),
                    }));
                }
            }
            p.rewind(start);
            if p.keyword("true") {
                return Ok(Some(Filter::Bool(true)));
            }
            if p.keyword("false") {
                return Ok(Some(Filter::Bool(false)));
            }
            let quoted = p.rest().starts_with('"');
            p.advise_explicit_colon(start);
            let pattern = p.pattern(true)?;
            if quoted
                && let Some((end, message)) = p.probe(start, Self::json_piece)
                && let Some(glued) = (p.advisories.last_mut())
                    .filter(|advice| advice.code == "CQL_FILTER_GLUED_TEXT")
                && (glued.range.as_ref()).is_some_and(|range| range.start == p.pos)
            {
                glued.message = message;
                glued.range = Some(start..end);
            }
            if quoted {
                p.advise_quoted_pattern(None, &pattern, "", start..p.pos);
            }
            if !quoted && let Pattern::Text(word) = &pattern
                && p.input[start..p.pos] == *word
                && word.eq_ignore_ascii_case("if")
            {
                let mut diagnostic = Diagnostic::error("CQL_RESERVED_WORD", format!(
                    "'{word}' is reserved. Quote it to search for text, or use if() for a conditional value."
                ));
                diagnostic.span = Some(Box::new(span(p.input, start, p.pos)));
                return Err(Failure { diagnostic, unsupported: false });
            }
            if !quoted && let Pattern::Text(word) = &pattern
                && p.input[start..p.pos] == *word
                && ["and", "or", "not", "like", "in", "match", "case", "true", "false"].contains(&word.to_ascii_lowercase().as_str())
            {
                return Err(Failure { diagnostic: Diagnostic::error("CQL_RESERVED_WORD", format!("'{word}' is reserved; use the lower-case or upper-case operator spelling where supported, or quote it to search for text.")), unsupported: false });
            }
            if !quoted && p.input[start..p.pos] == *"&&" {
                p.advise("CQL_OPERATOR_TEXT", "&& is searched as text; use and or a space between the terms.", false, Some(start..p.pos));
            }
            if !quoted && let Pattern::Text(word) = &pattern
                && word != "*" && p.input[start..p.pos] == *word
            {
                p.bare_text_terms.push(start..p.pos);
            }
            Ok(Some(Filter::Text(if !quoted && matches!(&pattern, Pattern::Text(text) if text == "*") {
                Pattern::Any
            } else {
                pattern
            })))
        })
    }
    fn bound_filter_operator(
        &mut self,
        start: usize,
        name: &str,
        operator_end: usize,
    ) -> Result<&'static str> {
        if self.rest().starts_with('/') {
            return Ok("=");
        }
        if self.rest().starts_with('"') {
            let (value, end) = self.probe(self.pos, |p| p.string().map(|value| (value, p.pos)))?;
            let tail = &self.input[end..];
            let message = if bound_operand_ends(tail) {
                borrowed_filters::bound_regex_hint(name, &value)
            } else {
                "Use a regex literal or a function call after =~.".into()
            };
            return self.fail(&message, tail.starts_with('('));
        }
        if self.rest().starts_with('*') {
            if let Some((Pattern::Text(value), end)) = read_value(self.input, self.pos)
                && bound_operand_ends(&self.input[end..])
                && !self.input[self.pos..end].contains(['`', '"', '\'', '?'])
            {
                let replacement = format!("{}={value}", field(name));
                if super::advice::passes(&replacement) {
                    return self.fail(&format!("Use {replacement} for a wildcard filter."), false);
                }
            }
            return self.fail("Use = for wildcard filters.", false);
        }
        let (negated, at) = self.probe(self.pos, |p| {
            let negated = p.eat("!");
            p.space();
            (negated, p.pos)
        });
        if negated && self.input[at..].starts_with('/') {
            return self.refuse_negated_regex(name, at);
        }
        if let Some((function, end)) = self.probe(at, |p| {
            let function = p.unquoted_identifier().ok()?;
            p.rest().starts_with('(').then_some((function, p.pos))
        }) {
            self.pos = end;
            let call = self.call(function, at)?;
            return self.refuse_bound_function(start, name, call, negated);
        }
        if self.pos == operator_end && self.rest().starts_with(|c| !bare_pattern_delimiter(c)) {
            // A glued bare value such as ~home still belongs to equality.
            self.rewind(operator_end - 1);
            return Ok("=");
        }
        self.fail("Use a regex literal or a function call after =~.", false)
    }
    fn refuse_negated_regex<T>(&self, name: &str, at: usize) -> Result<T> {
        let general = "Use != with a regex literal to keep nonmatching events.";
        let Some((Pattern::Regex { pattern, mut flags }, end)) = read_value(self.input, at) else {
            return self.fail(general, false);
        };
        if let Ok(info) = super::validate::regex_analysis(&pattern)
            && !info.captures.is_empty()
        {
            return self.fail("A negated regex filter cannot capture named groups.", false);
        }
        if bound_operand_ends(&self.input[end..]) {
            flags.retain(|flag| flag != 'g');
            let literal = Pattern::Regex { pattern, flags }.render();
            let rewrite = format!("{}!={literal}", field(name));
            if super::advice::passes(&rewrite) {
                return self.fail(
                    &format!("Write {rewrite} to keep nonmatching events."),
                    false,
                );
            }
        }
        self.fail(general, false)
    }
    fn comparison_pattern(&mut self, start: usize, field: &str, op: &str) -> Result<Pattern> {
        self.space();
        let quoted = self.rest().starts_with('"');
        let regex = self.rest().starts_with('/');
        let bare_start = !quoted && !regex && !self.rest().starts_with('?');
        let pattern = self.pattern(op != "like")?;
        if quoted && matches!(op, "=" | "!=" | "like") {
            self.advise_quoted_pattern(Some(field), &pattern, op, start..self.pos);
        }
        if self.rest().starts_with(']')
            && let Pattern::Regex { pattern, .. } = &pattern
            && pattern.rfind('[') > pattern.rfind(']')
        {
            return self.fail(
                r"Escape a slash inside the regex character class as \/.",
                true,
            );
        }
        if regex
            && matches!(&pattern, Pattern::Regex { flags, .. } if valid_literal_regex_flags(flags))
        {
            self.advise_literal_tail(LiteralTail::Regex)?;
        }
        if bare_start
            && self.rest().starts_with('"')
            && matches!(&pattern, Pattern::Text(text) if text != "*")
        {
            self.advise_literal_tail(LiteralTail::Bare)?;
        }
        if bare_start
            && matches!(op, "=" | "!=")
            && matches!(&pattern, Pattern::Text(word) if word.eq_ignore_ascii_case("null"))
        {
            let tested = super::ast::field(field);
            let literal = pattern.render();
            let replacement = presence_filter(field, op == "=");
            let intent = if op == "=" { "absence" } else { "presence" };
            self.advise("CQL_NULL_TEXT", format!("For field {intent}, write {replacement}. To compare the text {literal}, write {tested}{op}{literal}."), false, Some(start..self.pos));
        }
        Ok(pattern)
    }
    fn advise_quoted_pattern(
        &mut self,
        field: Option<&str>,
        pattern: &Pattern,
        op: &str,
        range: Range<usize>,
    ) {
        use super::advice::quoted_patterns;
        if let Pattern::Text(text) = pattern
            && let Some(intent) = quoted_patterns::intent(text, field.is_none())
        {
            let form = self.bound_rewrites.then(|| {
                if op == "like" {
                    intent.term_between(("", ""), field, false, false)
                } else {
                    intent.term(field, op == "!=", false)
                }
            });
            let piped = intent.mixed_pipe_parts() || quoted_patterns::holds_pipe(field, text);
            self.advisories.push(Advisory {
                code: "CQL_PATTERN_AS_TEXT",
                message: quoted_patterns::message(form.as_deref(), piped),
                informational: piped,
                compared_pattern: field.map(|field| (field.to_owned(), text.clone())),
                range: Some(range),
            });
        }
    }
    fn advise_split_comparison(&mut self, field: &str, pattern: &Pattern, start: usize) {
        if matches!(pattern, Pattern::Text(_))
            && !self.input[start..].starts_with(['"', '/'])
            && self.rest().starts_with('(')
        {
            self.advise(
                "CQL_FILTER_PAREN_SPLIT",
                format!(
                    "Unquoted '(' ends the filter value on {field}; what follows is parsed as a separate parenthesized filter or free-text search. Put the value in double quotes to match it literally."
                ),
                false,
                Some(self.pos..self.pos + 1),
            );
        }
    }
    /// The end of a piece of JSON such as `"name":"value"`, and how to search for it.
    fn json_piece(&mut self) -> Option<(usize, String)> {
        let start = self.pos;
        let name = self.string().ok()?;
        self.space();
        if !self.eat(":") {
            return None;
        }
        self.space();
        let at = self.pos;
        let value = if self.rest().starts_with('"') {
            let text = self.string().ok()?;
            (!text.contains('*')).then(|| quote(&text))
        } else {
            let input = self.input;
            let token = input[self.pos..].split(bare_pattern_delimiter).next()?;
            self.pos += token.len();
            if !(matches!(token, "true" | "false" | "null") || token.parse::<f64>().is_ok()) {
                return None;
            }
            (token != "null").then(|| token.to_owned())
        };
        let end = self.pos;
        let ends = |ch: char| ch.is_whitespace() || matches!(ch, ')' | '|' | '}' | ';');
        if at == end
            || name.is_empty()
            || name.contains('*')
            || !self.rest().is_empty() && !self.rest().starts_with(ends)
        {
            return None;
        }
        let compare = value.map_or_else(String::new, |value| {
            format!(" To compare the field, write {}={value}.", field(&name))
        });
        Some((
            end,
            format!(
                "This searches for each piece of the text separately.{compare} To search for it as one text, write {}.",
                quote(&self.input[start..end])
            ),
        ))
    }
    fn advise_literal_tail(&mut self, kind: LiteralTail) -> Result<()> {
        if matches!(kind, LiteralTail::Regex) && self.rest().starts_with('[') {
            let token = self
                .rest()
                .split(bare_pattern_delimiter)
                .next()
                .unwrap_or_default();
            if regex_class_tail(token) {
                return self.fail(
                    r"An unescaped slash ended the regex before this bracket. Escape a slash inside the pattern as \/.",
                    false,
                );
            }
            return Ok(());
        }
        let start = self.pos;
        if self.rest().starts_with("//")
            || self.rest().starts_with("/*")
            || self.rest().starts_with('?')
        {
            return Ok(());
        }
        let (end, lone_star) = if self.rest().starts_with('"') {
            let Some(end) = self.probe(start, |p| p.string().ok().map(|_| p.pos)) else {
                return Ok(());
            };
            (end, false)
        } else {
            let token = self
                .rest()
                .split(bare_pattern_delimiter)
                .next()
                .unwrap_or_default();
            let head = token.split('-').next().unwrap_or_default();
            if token.is_empty()
                || ["and", "or", "not", "true", "false"]
                    .iter()
                    .any(|word| head.eq_ignore_ascii_case(word))
            {
                return Ok(());
            }
            (start + token.len(), token == "*")
        };
        let operator_or_call = self.probe(end, |p| {
            p.space();
            p.rest().starts_with(['=', '<', '>', '('])
                || p.rest().starts_with("!=")
                || p.keyword("like")
        });
        if !operator_or_call {
            let behavior = if lone_star {
                "The attached star is a separate filter that matches everything."
            } else {
                "The attached text is searched as a separate filter."
            };
            let fix = match kind {
                LiteralTail::Bare => "To match one value, put the whole value in double quotes.",
                LiteralTail::Parameter => {
                    "Include it in the parameter's value or default to match it there."
                }
                LiteralTail::Quoted => {
                    "Put it inside the double quotes to match it as part of the pattern."
                }
                LiteralTail::Regex => {
                    let regex = self.regexes.last().map_or(start, |range| range.start);
                    let message = slips::regex_end(self.input, regex, start..end);
                    self.advise("CQL_FILTER_GLUED_TEXT", message, false, Some(start..end));
                    return Ok(());
                }
            };
            self.advise(
                "CQL_FILTER_GLUED_TEXT",
                format!("{behavior} {fix}"),
                false,
                Some(start..end),
            );
        }
        Ok(())
    }
    fn pattern(&mut self, allow_regex: bool) -> Result<Pattern> {
        self.space();
        self.saved_call()?;
        if self.rest().starts_with('"') {
            let text = self.string_used_as(StringUse::Compared)?;
            self.advise_literal_tail(LiteralTail::Quoted)?;
            return Ok(Pattern::Text(text));
        }
        if self.rest().starts_with('/') {
            if !allow_regex {
                return self.fail(
                    "Use field=/pattern/ to match a regex. For a text pattern with like, use double quotes.",
                    false,
                );
            }
            self.pos += 1;
            let start = self.pos;
            let end = match regex_delimiter(self.rest()) {
                Ok(end) => start + end,
                Err(end) => {
                    self.pos += end;
                    return self.fail(
                        if self.rest().is_empty() {
                            OPEN_REGEX
                        } else {
                            REGEX_LINES
                        },
                        false,
                    );
                }
            };
            self.pos = end + 1;
            let flags = self.pos;
            while self.rest().starts_with(|x: char| x.is_ascii_alphabetic()) {
                self.pos += 1;
            }
            self.regexes.push(start - 1..self.pos);
            return Ok(Pattern::Regex {
                pattern: self.input[start..end].into(),
                flags: self.input[flags..self.pos].into(),
            });
        }
        let bare_start = self.pos;
        let mut text = String::new();
        let mut has_parameter_value = false;
        while let Some(c) = self.rest().chars().next() {
            if c == '$' {
                return self.fail("Put values containing $ in double quotes.", false);
            }
            let quoted_parameter = c == '?'
                && self.rest()[1..]
                    .trim_start_matches(query_space)
                    .starts_with(['"', '{']);
            if text == "*" && (c == '"' || quoted_parameter) {
                let fix = if quoted_parameter {
                    "Include the wildcard in the parameter's value or default."
                } else {
                    "Put the star inside the double quotes to use it as a wildcard in the pattern."
                };
                self.advise(
                    "CQL_FILTER_GLUED_TEXT",
                    format!("The star and the following pattern are separate filters. {fix}"),
                    false,
                    Some(bare_start..self.pos),
                );
                break;
            }
            if c == '?' {
                let standalone = self.pos == bare_start;
                self.parameter_starts.push(self.pos);
                self.pos += 1;
                if self.rest().starts_with('{') {
                    self.pos += 1;
                    let name = self.parameter_default_start()?;
                    let value = self.nested(|p| p.pattern(allow_regex))?;
                    self.expect("}")?;
                    if standalone {
                        self.advise_literal_tail(LiteralTail::Parameter)?;
                    }
                    let binding = self.bound_parameter(&name)?;
                    match value {
                        Pattern::Text(default) => {
                            text.push_str(binding.unwrap_or(&default));
                        }
                        Pattern::Parameter(fallback) => return Ok(Pattern::Parameter(fallback)),
                        _ => {
                            return self.fail("Put the parameter default in double quotes.", false);
                        }
                    }
                    if standalone {
                        has_parameter_value = true;
                        break;
                    }
                } else {
                    self.space();
                    let quoted = self.rest().starts_with('"');
                    let name = self.parameter_name()?;
                    if quoted {
                        self.advise_literal_tail(LiteralTail::Parameter)?;
                    }
                    if self.rest().starts_with('/')
                        && !self.rest().starts_with("//")
                        && !self.rest().starts_with("/*")
                    {
                        return self.fail(
                            "Include the complete path in the supplied parameter value.",
                            false,
                        );
                    }
                    let Some(value) = self.bound_parameter(&name)? else {
                        return Ok(Pattern::Parameter(name));
                    };
                    text.push_str(value);
                    if quoted {
                        has_parameter_value = true;
                        break;
                    }
                }
                has_parameter_value = true;
                if self.rest().starts_with('/') {
                    break;
                }
                continue;
            }
            if bare_pattern_delimiter(c) {
                break;
            }
            if matches!(c, '[' | ']') {
                return self.fail(BRACKETS, false);
            }
            if "'`".contains(c) || (text.is_empty() && "‘’“”".contains(c)) {
                return self.fail(
                    "This unquoted pattern is outside the supported grammar.",
                    true,
                );
            }
            self.pos += c.len_utf8();
            text.push(c);
        }
        if text.is_empty() && !has_parameter_value {
            return self.fail(NO_VALUE, false);
        }
        if self.input[bare_start..self.pos].ends_with("//") {
            return self.fail(
                "Ambiguous slash syntax is outside this profile; quote the pattern.",
                true,
            );
        }
        Ok(Pattern::Text(text))
    }
    fn parameter_name(&mut self) -> Result<String> {
        self.space();
        if self.rest().starts_with('"') {
            return self.string();
        }
        if self.rest().starts_with('/') {
            return self.fail(
                "Put a parameter name that starts with '/' in double quotes.",
                false,
            );
        }
        let start = self.pos;
        while let Some(c) = self
            .rest()
            .chars()
            .next()
            .filter(|c| parameter_name_char(*c))
        {
            self.pos += c.len_utf8();
        }
        if self.pos == start {
            return self.fail(QUESTION_MARK, false);
        }
        let name = &self.input[start..self.pos];
        if name.ends_with("//") {
            return self.fail(
                "Put a parameter name that ends with '//' in double quotes.",
                false,
            );
        }
        Ok(name.into())
    }
    fn parameter_default_start(&mut self) -> Result<String> {
        let name = self.parameter_name()?;
        self.expect("=")?;
        self.space();
        if self.rest().starts_with('/') {
            return self.fail(
                "Put a parameter default that starts with '/' in double quotes.",
                false,
            );
        }
        if self.rest().starts_with(['[', '{', '(', '!']) {
            return self.fail(PARAMETER_DEFAULT, false);
        }
        Ok(name)
    }
    fn bound_parameter(&mut self, name: &str) -> Result<Option<&'a str>> {
        let Some((name, value)) = self.parameters.and_then(|p| p.get_key_value(name)) else {
            return Ok(None);
        };
        // Count text copied during speculative parses as well as the committed parse.
        self.bound_bytes = self.bound_bytes.saturating_add(value.len());
        if self.bound_bytes > MAX_REQUEST_BYTES {
            return Err(Failure {
                diagnostic: Diagnostic::unsupported(
                    "CQL_UNSUPPORTED_BUDGET",
                    "Parameter text exceeds the checking budget. Supply smaller values.",
                ),
                unsupported: true,
            });
        }
        self.bound.push((self.pos, name));
        Ok(Some(value))
    }
    /// Whether the text read since `start` uses a parameter that got no value for this check.
    fn has_open_parameter(&self, start: usize) -> bool {
        let written = self.parameter_starts.iter().rev();
        let supplied = self.bound.iter().rev();
        written.take_while(|at| **at >= start).count()
            > supplied.take_while(|(end, _)| *end > start).count()
    }
    fn saved_call(&mut self) -> Result<()> {
        self.space();
        if self.saved_call_header().is_some() {
            self.fail(SAVED_QUERY, true)
        } else {
            Ok(())
        }
    }
    fn saved_call_header(&mut self) -> Option<(usize, usize)> {
        if !self.rest().starts_with('$') {
            return None;
        }
        let start = self.pos;
        self.pos += 1;
        let name = self.pos;
        let named = if self.rest().starts_with('"') {
            self.string().is_ok()
        } else {
            while let Some(c) = self.rest().chars().next() {
                if c.is_whitespace() || "|(){},;<>!=\"'`".contains(c) {
                    break;
                }
                self.pos += c.len_utf8();
            }
            self.pos > name
        };
        let end = self.pos;
        self.space();
        let invocation = (named && self.rest().starts_with('(')).then_some((end, self.pos));
        self.rewind(start);
        invocation
    }
    fn call(&mut self, name: String, start: usize) -> Result<Call> {
        self.nested(|p| {
            if !p.rest().starts_with('(') {
                p.space();
                return p.fail(
                    "A function name must be followed immediately by '('.",
                    false,
                );
            }
            p.pos += 1;
            let mut args = Vec::new();
            let mut positional = 0;
            let spec = catalog::function(&name);
            let list = spec.and_then(catalog::Function::unnamed_list);
            let mut field_items = Vec::new();
            let mut plain_fields = None;
            if !p.eat(")") {
                loop {
                    p.reject_comma()?;
                    let before = p.pos;
                    let mut argname = None;
                    // Parentheses around a whole named argument change nothing.
                    let mut parentheses = 0;
                    while p.eat("(") {
                        parentheses += 1;
                    }
                    if let Ok(s) = p.identifier()
                        && p.eat("=")
                        && !p.rest().starts_with('=')
                        && (parentheses == 0
                            || spec.is_some_and(|spec| {
                                spec.name == "eval" || spec.argument_kind(&s).is_some()
                            }))
                    {
                        argname = Some(s);
                    } else {
                        p.rewind(before);
                        parentheses = 0;
                    }
                    let parameter = spec.and_then(|spec| {
                        argname.as_deref().or_else(|| {
                            spec.positional
                                .get(positional)
                                .copied()
                                .or_else(|| list.map(|(name, _)| name))
                        })
                    });
                    let context = spec.map_or(ExpressionContext::Value, |spec| match parameter {
                        Some("values") if spec.name == "in" => ExpressionContext::Compared,
                        Some("condition")
                            if matches!(spec.name, "array:exists" | "objectArray:exists") =>
                        {
                            ExpressionContext::InlineCondition
                        }
                        Some(arg @ ("start" | "end")) if spec.argument_kind(arg) == Some("t") => {
                            ExpressionContext::IntervalEndpoint
                        }
                        // These accept numeric arguments even though their argument kind is e.
                        Some(arg) if matches!((spec.name, arg),
                            ("formatTime", "field") | ("math:pow", "exponent") | ("math:mod", "divisor")
                        ) => ExpressionContext::Value,
                        Some(arg) if spec.argument_kind(arg) == Some("g") => {
                            ExpressionContext::Aggregate
                        }
                        Some(arg) if matches!(list, Some((name, "F" | "A")) if name == arg) => {
                            ExpressionContext::ListField
                        }
                        Some(arg) => match spec.argument_role(arg) {
                            ArgumentRole::Value => ExpressionContext::Text,
                            ArgumentRole::Expression => ExpressionContext::Field,
                            _ => ExpressionContext::Name,
                        },
                        None => ExpressionContext::Value,
                    });
                    p.space();
                    let value_start = p.pos;
                    if argname.is_none()
                        && let Some(spec) = spec.filter(|spec| {
                            spec.argument_kind("as").is_some() || spec.name == "bucket"
                        })
                    {
                        p.reject_space_alias(spec)?;
                    }
                    let unnamed = argname.is_none();
                    if unnamed
                        && parentheses == 0
                        && matches!(list, Some((_, "g")))
                        && let Some(named) = p.aggregate_alias()?
                    {
                        let message = format!(
                            "An output name before ':=' works only in a bracketed list. Write {}, or put brackets around the whole list.",
                            named.render()
                        );
                        p.pos = value_start;
                        return p.fail(&message, false);
                    }
                    let mut value = if parameter == Some("format")
                        && spec.is_some_and(|spec| spec.argument_kind("format").is_some())
                        && let Some(format) = p.bare_format()
                    {
                        Value::Word(format)
                    } else {
                        let kind = match (spec.map(|spec| spec.name), argname.as_deref()) {
                            (Some("correlate"), Some("aggregation")) => {
                                PipelineKind::AggregationCorrelation
                            }
                            (Some("correlate"), None | Some("query")) => {
                                PipelineKind::MandatoryCorrelation
                            }
                            _ => PipelineKind::Subquery,
                        };
                        let enclosing = std::mem::replace(&mut p.named_query_kind, kind);
                        let value = p.expression_in_context(0, context);
                        p.named_query_kind = enclosing;
                        value?
                    };
                    p.reject_array_suffix(value_start, &value, spec.zip(parameter))?;
                    if matches!(spec.map(|spec| spec.name), Some("defineTable" | "remoteTable"))
                        && parameter == Some("include")
                        && matches!(&value, Value::Array(items) if matches!(items.as_slice(), [item] if crate::catalog::all_columns(item)))
                    {
                        value = Value::String("*".into());
                    }
                    if spec.zip(parameter).is_some_and(|(spec, name)| spec.array_path_argument(name))
                        && let Value::String(spelling) = &value
                        && spelling.contains('`')
                        && let Some(name) = decoded_array_path(spelling)
                    {
                        value = Value::ArrayPath { name, spelling: spelling.clone() };
                    }
                    match spec.zip(parameter).and_then(|(spec, name)| spec.argument_kind(name)) {
                        Some("N") => match &mut value {
                            Value::Array(values) => values.iter_mut().for_each(coerce_quoted_number),
                            value => coerce_quoted_number(value),
                        },
                        Some("n") => coerce_quoted_number(&mut value),
                        _ => {}
                    }
                    if spec.is_some_and(|spec| spec.name == "communityId")
                        && parameter == Some("proto")
                        && let Value::Number(text) = value
                    {
                        value = Value::String(text);
                    }
                    // Only a string that is itself the argument denotes the regular expression.
                    if matches!(value, Value::String(_))
                        && spec.zip(parameter).is_some_and(|(spec, parameter)| {
                            spec.argument_kind(parameter) == Some("r")
                        })
                        && let Some(string) = p
                            .strings
                            .last_mut()
                            .filter(|string| string.range.start >= value_start)
                    {
                        string.usage = StringUse::Regex;
                    } else if matches!(
                        spec.zip(parameter)
                            .map(|(spec, parameter)| (spec.name, parameter)),
                        Some(
                            ("wildcard", "pattern")
                                | ("array:contains", "value")
                                | (
                                    "text:contains" | "text:endsWith" | "text:startsWith",
                                    "substring"
                                )
                                | ("text:positionOf", "character")
                        )
                    ) {
                        p.mark_compared_string(&value, value_start);
                    }
                    if matches!(context, ExpressionContext::ListField) {
                        p.join_signed_field_number(value_start, &mut value);
                    }
                    if unnamed && matches!(context, ExpressionContext::ListField) {
                        let token = match &value {
                            Value::Word(text) | Value::Number(text) => Some(text.as_str()),
                            Value::Bool(true) => Some("true"),
                            Value::Bool(false) => Some("false"),
                            _ => None,
                        };
                        let text = p.input[value_start..p.pos].trim_end_matches(query_space);
                        let item = if let Some(token) = token.filter(|_| !text.starts_with('?')) {
                            let end = if text.starts_with(token) {
                                token.len()
                            } else {
                                text.len()
                            };
                            PlainField::Bare(value_start..value_start + end)
                        } else if matches!(value, Value::String(_)) {
                            let start = p.probe(value_start, |p| {
                                while p.eat("(") {}
                                p.pos
                            });
                            p.strings
                                .last()
                                .filter(|quoted| quoted.range.start == start)
                                .map_or(PlainField::Other, |quoted| {
                                    PlainField::Quoted(quoted.range.clone())
                                })
                        } else {
                            PlainField::Other
                        };
                        field_items.push(item);
                    }
                    if matches!(context, ExpressionContext::ListField) {
                        normalize_list_field(&mut value);
                    }
                    for _ in 0..parentheses {
                        p.expect(")")?;
                    }
                    positional += usize::from(unnamed);
                    args.push(Arg {
                        name: argname,
                        value,
                    });
                    if p.eat(")") {
                        break;
                    }
                    p.list_separator(')')?;
                }
            }
            if positional > 1
                && let Some((_, kind)) = list
                && args[..positional]
                    .iter()
                    .all(|arg| arg.name.is_none() && plain_list_item(&arg.value, kind))
            {
                if matches!(kind, "F" | "A") {
                    plain_fields = Some(Box::new(PlainFields {
                        items: field_items,
                        named_count: args.len() - positional,
                    }));
                }
                let items = args.drain(..positional).map(|arg| arg.value).collect();
                let value = Value::Array(items);
                p.nested(|p| {
                    if p.depth + value_depth(&value) > MAX_DEPTH {
                        return p.fail("CQL nesting or node budget exceeded.", true);
                    }
                    Ok(())
                })?;
                args.insert(0, Arg { name: None, value });
            }
            p.last_call = start..p.pos;
            Ok(Call {
                name,
                args,
                start,
                end: p.pos,
                field_binding: None,
                plain_fields,
            })
        })
    }
    fn reject_comma(&mut self) -> Result<()> {
        self.space();
        if self.rest().starts_with(',') {
            return Err(self.empty_item(self.pos));
        }
        Ok(())
    }

    fn list_separator(&mut self, close: char) -> Result<()> {
        self.expect(",")?;
        let comma = self.pos - 1;
        self.space();
        if self.rest().starts_with(close) {
            return Err(self.empty_item(comma));
        }
        Ok(())
    }

    fn empty_item(&self, comma: usize) -> Failure {
        syntax_failure(
            self.input,
            comma..comma + 1,
            "Remove the comma. There is no value for it to separate.".into(),
        )
    }

    fn reject_array_suffix(
        &self,
        start: usize,
        value: &Value,
        argument: Option<(&catalog::Function, &str)>,
    ) -> Result<()> {
        let Value::Word(name) = value else {
            return Ok(());
        };
        let at = start + name.len();
        if !self
            .input
            .get(start..)
            .and_then(|text| text.strip_prefix(name))
            .is_some_and(|tail| tail.starts_with("[]"))
        {
            return Ok(());
        }
        let (reason, form) = match argument {
            Some((spec, "field")) if matches!(spec.name, "concatArray" | "split") => (
                "This argument takes the field name without empty brackets.",
                field(name),
            ),
            Some((spec, parameter)) if spec.array_path_argument(parameter) => (
                "This argument takes a quoted array name.",
                quote(&format!("{name}[]")),
            ),
            _ => (
                "Empty brackets do not select an array element.",
                field(&format!("{name}[0]")),
            ),
        };
        Err(syntax_failure(
            self.input,
            at..at + 2,
            format!("{reason} Write `{form}`."),
        ))
    }

    fn reject_space_alias(&mut self, spec: &catalog::Function) -> Result<()> {
        let start = self.pos;
        if !self.rest().starts_with("as") || !self.rest()[2..].starts_with(query_space) {
            return Ok(());
        }
        if let Some((alias, end)) = self.probe(start + 2, |p| {
            let alias = p.identifier().ok()?;
            let end = p.pos;
            (p.eat(")") || p.eat(",")).then_some((alias, end))
        }) {
            let alias = field(&alias);
            let message = if spec.name == "bucket" {
                format!(
                    "Put `as={alias}` inside the aggregate call. For the default count, write `function=count(as={alias})`."
                )
            } else {
                format!("Name the result with `as=`. Write `as={alias}`.")
            };
            return Err(syntax_failure(self.input, start..end, message));
        }
        Ok(())
    }

    fn reject_quoted_query_name(&mut self) -> Result<()> {
        if !self.rest().starts_with('"') {
            return Ok(());
        }
        let start = self.pos;
        if let Some((name, end)) = self.probe(start, |p| {
            let name = p.string().ok()?;
            let end = p.pos;
            (p.eat(":") && p.eat("{")).then_some((name, end))
        }) {
            let message = if super::plan::query_label(&name) {
                format!("A query name in correlate() has no quotes. Write `{name}`.")
            } else {
                "A query name in correlate() starts with a letter and uses only ASCII letters, digits and underscores. Change the name and its uses.".into()
            };
            return Err(syntax_failure(self.input, start..end, message));
        }
        Ok(())
    }

    fn bare_format(&mut self) -> Option<String> {
        self.space();
        let start = self.pos;
        let rest = self.rest();
        let end = rest
            .find(|c: char| !(c.is_alphanumeric() || "_%.".contains(c)))
            .unwrap_or(rest.len());
        let token = &rest[..end];
        if !token.contains('%') {
            return None;
        }
        let token = token.to_owned();
        self.pos += end;
        self.space();
        if self.rest().starts_with([',', ')']) {
            Some(token)
        } else {
            self.rewind(start);
            None
        }
    }
    fn number_atom(&mut self) -> Option<Value> {
        self.space();
        let start = self.pos;
        let mut digits = 0;
        while self.rest().starts_with(|c: char| c.is_ascii_digit()) {
            self.pos += 1;
            digits += 1;
        }
        if self.rest().starts_with('.') {
            self.pos += 1;
            while self.rest().starts_with(|c: char| c.is_ascii_digit()) {
                self.pos += 1;
                digits += 1;
            }
        }
        if digits == 0 {
            self.rewind(start);
            return None;
        }
        if self.rest().starts_with(['e', 'E']) {
            self.pos += 1;
            if self.rest().starts_with(['+', '-']) {
                self.pos += 1;
            }
            let exponent = self.pos;
            while self.rest().starts_with(|c: char| c.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == exponent {
                self.rewind(start);
                return None;
            }
        }
        if self
            .rest()
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || "_.[%".contains(c))
        {
            self.rewind(start);
            return None;
        }
        Some(Value::Number(self.input[start..self.pos].into()))
    }
    fn positive_atom(&mut self, context: ExpressionContext) -> Result<Value> {
        let start = self.pos;
        self.pos += 1;
        if self
            .rest()
            .starts_with(|c: char| c.is_ascii_digit() || c == '.')
            && let Some(Value::Number(mut number)) = self.number_atom()
        {
            if context.calculation() {
                let word = &self.input[start..self.pos];
                let replacement = if signed_exponent(&number) {
                    super::validate::numeric_literal(&Value::Number(number.clone()))
                        .map_or_else(|| "a plain decimal number".into(), |n| n.to_string())
                } else {
                    number
                };
                self.advise(
                    "CQL_UNARY_PLUS",
                    format!("{word} is read as a field name. Leave out the plus sign and write {replacement}."),
                    false,
                    Some(start..self.pos),
                );
                return Ok(Value::Word(word.into()));
            }
            number.insert(0, '+');
            return Ok(Value::Number(number));
        }
        while self.rest().starts_with(['+', '-']) {
            self.pos += 1;
        }
        if let Ok(name) = self.unquoted_identifier()
            && !name.contains('[')
        {
            let end = self.pos;
            self.space();
            if !self.rest().starts_with('(') {
                let field = &self.input[start..end];
                if !matches!(
                    context,
                    ExpressionContext::Text
                        | ExpressionContext::Compared
                        | ExpressionContext::IntervalEndpoint
                ) {
                    self.advisories.push(Advisory {
                        code: "CQL_UNARY_PLUS",
                        message: format!(
                            "The platform reads {field} as a field name. Leave out the plus sign, or add 0 to the intended field to use its numeric value."
                        ),
                        informational: false,
                        compared_pattern: None,
                        range: Some(start..end),
                    });
                }
                return Ok(Value::Word(field.into()));
            }
        }
        self.rewind(start);
        self.fail(
            "Put '+' between two expressions or directly before a number.",
            false,
        )
    }
    fn query_attributes(&mut self) -> Result<Vec<Arg>> {
        let mut attributes: Vec<Arg> = Vec::new();
        loop {
            self.space();
            let name = ["include", "after", "before"].into_iter().find(|name| {
                self.rest()
                    .strip_prefix(name)
                    .is_some_and(|tail| tail.trim_start().starts_with(':'))
            });
            let Some(name) = name else {
                break;
            };
            self.pos += name.len();
            self.expect(":")?;
            if attributes.iter().any(|a| a.name.as_deref() == Some(name)) {
                return self.fail("Duplicate query attribute.", false);
            }
            let value = if name == "include" && self.eat("*") {
                Value::Word("*".into())
            } else if name == "include" && self.eat("[") {
                let mut fields = Vec::new();
                if !self.eat("]") {
                    loop {
                        self.reject_comma()?;
                        fields.push(if self.eat("*") {
                            Value::Word("*".into())
                        } else {
                            self.expression_in_context(0, ExpressionContext::Name)?
                        });
                        if self.eat("]") {
                            break;
                        }
                        self.list_separator(']')?;
                    }
                }
                Value::Array(fields)
            } else {
                let context = if name == "include" {
                    ExpressionContext::Name
                } else {
                    ExpressionContext::Value
                };
                self.expression_in_context(0, context)?
            };
            attributes.push(Arg {
                name: Some(name.into()),
                value,
            });
        }
        Ok(attributes)
    }
    fn aggregate_list_item(&mut self) -> Result<Value> {
        match self.aggregate_alias()? {
            Some(alias) => Ok(alias),
            None => self.expression(0),
        }
    }
    fn aggregate_alias(&mut self) -> Result<Option<Value>> {
        self.space();
        let start = self.pos;
        if let Ok(alias) = self.identifier()
            && self.eat(":=")
        {
            self.check_assignment_target(start, &alias)?;
            self.saved_call()?;
            if let Ok(name) = self.unquoted_identifier()
                && self.rest().starts_with('(')
            {
                let mut call = self.call(name, start)?;
                call.args.push(Arg {
                    name: Some("as".into()),
                    value: Value::String(alias),
                });
                return Ok(Some(Value::Call(call)));
            }
            self.space();
            return self.fail(
                "Expected a function call after ':=' in the aggregate list.",
                false,
            );
        }
        self.rewind(start);
        Ok(None)
    }
    fn mark_compared_string(&mut self, value: &Value, start: usize) {
        if matches!(value, Value::String(_))
            && let Some(string) = self.strings.last_mut().filter(|s| s.range.start >= start)
        {
            string.usage = StringUse::Compared;
        }
    }
    fn expression(&mut self, min: u8) -> Result<Value> {
        self.expression_in_context(min, ExpressionContext::Field)
    }
    fn expression_in_context(&mut self, min: u8, context: ExpressionContext) -> Result<Value> {
        self.expression_with_word_negation(min, context)
            .map(|(value, _)| value)
    }
    fn join_signed_field_number(&mut self, start: usize, value: &mut Value) {
        if let Value::Unary { op, value: operand } = &*value
            && op == "-"
            && let Value::Number(number) = operand.as_ref()
        {
            let start = self.probe(start, |p| {
                while p.eat("(") {}
                p.pos
            });
            if self.input[start..self.pos]
                .strip_prefix('-')
                .is_some_and(|text| text.starts_with(number))
            {
                *value = Value::Number(format!("-{number}"));
            }
        }
    }
    fn glued_power_field(&mut self, start: usize, word: String) -> String {
        let sign = if self.rest().starts_with('^') {
            "^"
        } else if self.rest().starts_with("**") {
            "**"
        } else {
            return word;
        };
        let exponent = self.pos + sign.len();
        let Some(end) = self.probe(exponent, |p| {
            p.name_letters(exponent);
            (p.pos > exponent && !p.rest().starts_with('(')).then_some(p.pos)
        }) else {
            return word;
        };
        let number = &self.input[exponent..end];
        let rhs = if number.parse::<f64>().is_ok_and(f64::is_finite) {
            Value::Number(number.into())
        } else {
            Value::Word(number.into())
        };
        let name = self.input[start..end].to_owned();
        let assigned = super::advice::assigned_field(self.input, self.stage, start, end);
        let repair = super::advice::power_operator(&name, &Value::Word(word), &rhs, assigned);
        self.pos = end;
        self.advise(
            "CQL_OPERATOR_TEXT",
            format!("{name} is one field name here. {repair} To read that field explicitly, use getField({}).", quote(&name)),
            false,
            Some(start..end),
        );
        name
    }

    fn reject_borrowed_operator(&mut self, min: u8, start: usize, left: &Value) -> Result<()> {
        let rest = self.rest();
        let (operator, replacement) = if min <= 8 && rest.starts_with('^') {
            ("^", "")
        } else if min <= 8 && rest.starts_with("**") {
            ("**", "")
        } else if min <= 2 && rest.starts_with("<>") {
            ("<>", "!=")
        } else if min <= 2 && rest.starts_with("===") {
            ("===", "==")
        } else if min <= 6 && rest.starts_with(['m', 'M', 'd', 'D']) {
            let Some(operator) = self.probe(self.pos, |p| {
                ["mod", "div"].into_iter().find(|word| p.keyword(word))
            }) else {
                return Ok(());
            };
            (operator, if operator == "mod" { "%" } else { "/" })
        } else {
            return Ok(());
        };
        let lhs = &self.input[start..self.end()];
        let right_start = self.pos + operator.len();
        let right = self.probe(right_start, |p| {
            let value = p.expression(9).ok()?;
            Some((value, p.end()))
        });
        let end = right.as_ref().map_or(right_start, |(_, end)| *end);
        let message = if replacement.is_empty() {
            right.map_or_else(
                || {
                    format!(
                        "CQL has no {operator} operator. Use math:pow() with a literal exponent."
                    )
                },
                |(right, _)| {
                    let assigned =
                        super::advice::assigned_field(self.input, self.stage, start, end);
                    let power = &self.input[start..end];
                    let repair = super::advice::power_operator(power, left, &right, assigned);
                    format!("CQL has no {operator} operator. {repair}")
                },
            )
        } else {
            let extra = if operator == "div" {
                " Apply math:floor() to the result to round down."
            } else {
                ""
            };
            right.map_or_else(
                || format!("Use {replacement} in place of {operator}.{extra}"),
                |(_, end)| {
                    let rhs = self.input[right_start..end].trim();
                    format!("Write {lhs} {replacement} {rhs}.{extra}")
                },
            )
        };
        let mut diagnostic = Diagnostic::error("CQL_SYNTAX", message);
        diagnostic.span = Some(Box::new(span(self.input, start, end)));
        Err(Failure {
            diagnostic,
            unsupported: false,
        })
    }

    fn expression_not(&mut self) -> bool {
        let start = self.pos;
        if !self.keyword("NOT") {
            return false;
        }
        self.space();
        if self
            .rest()
            .starts_with(|ch: char| ch.is_alphanumeric() || "_@#.(\"?".contains(ch))
        {
            true
        } else {
            // A bare not can be a field, including to the left of a binary operator.
            self.rewind(start);
            false
        }
    }

    fn negative_word(&mut self, start: usize, context: ExpressionContext) -> Result<Option<Value>> {
        let Some(first) = self.rest().as_bytes().first() else {
            return Ok(None);
        };
        if !first.is_ascii_digit() {
            return Ok(None);
        }
        let end = self.pos
            + self
                .rest()
                .char_indices()
                .find_map(|(i, c)| {
                    (bare_pattern_delimiter(c)
                        || "[]?".contains(c)
                        || self.rest()[i..].starts_with("//")
                        || self.rest()[i..].starts_with("/*"))
                    .then_some(i)
                })
                .unwrap_or(self.rest().len());
        let word = &self.input[start..end];
        if word.contains("&&") {
            return Ok(None);
        }
        if word.parse::<f64>().is_ok() {
            // A signed token before an index can still be a field argument.
            if self.input[end..].starts_with('[') {
                return Ok(None);
            }
            self.pos = end;
            return Ok(Some(Value::Unary {
                op: "-".into(),
                value: Box::new(Value::Number(word[1..].into())),
            }));
        }
        let field_argument = matches!(
            context,
            ExpressionContext::Name | ExpressionContext::ListField
        );
        let spacing = signed_spacing(word);
        if spacing
            .as_ref()
            .is_some_and(|(index, _)| word[index + 1..].starts_with(['/', '*']))
        {
            // Keep the ordinary expression checks for regex and wildcard operands.
            return Ok(None);
        }
        let arithmetic =
            spacing.map(|(index, replacement)| (word.as_bytes()[index] as char, replacement));
        if let Some((operator, _)) = arithmetic
            && (word.ends_with(['+', '-', '*', '/'])
                || self.probe(end, |p| {
                    p.space();
                    p.rest().starts_with(['[', '(', '"', '!']) && !p.rest().starts_with("!=")
                        || p.rest().starts_with("?{")
                }))
        {
            let message = format!(
                "Put spaces around '{operator}' after a negative number, as in `x := -5 {operator} now()`."
            );
            return Err(syntax_failure(self.input, start..end, message));
        }
        if self.input[end..].starts_with('?') || word.ends_with('%') && arithmetic.is_some() {
            return Ok(None);
        }
        self.pos = end;
        if let Some((operator, replacement)) = arithmetic {
            let prefix = format!("{word} is one field name here, so nothing is calculated.");
            let assignment = format!("operandValue := {replacement}");
            let message = if !super::advice::checked_filter_edit("", 0..0, &assignment) {
                format!("{prefix} Put spaces around the operators and use numeric operands.")
            } else if field_argument {
                format!(
                    "{prefix} Calculate the value first with `{assignment}`, then pass operandValue as the field."
                )
            } else {
                format!("{prefix} Put spaces around {operator}: {replacement}.")
            };
            self.advise("CQL_OPERATOR_SPACING", message, false, Some(start..end));
            if field_argument {
                return Ok(Some(Value::String(word.into())));
            }
        } else if let Some((base, _)) = word.split_once('^')
            && base.parse::<f64>().is_ok()
        {
            self.advise(
                "CQL_OPERATOR_SPACING",
                format!("{word} is one field name here. Write math:pow() with a literal exponent to calculate a power."),
                false,
                Some(start..end),
            );
        }
        Ok(Some(Value::Word(word.into())))
    }

    fn ipv6_word(&mut self) -> Option<Value> {
        let len = self
            .rest()
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
            .count();
        let word = &self.input[self.pos..self.pos + len];
        if !word.contains(':')
            || !self.rest()[len..]
                .chars()
                .next()
                .is_none_or(bare_pattern_delimiter)
            || word.parse::<std::net::Ipv6Addr>().is_err()
        {
            return None;
        }
        self.pos += len;
        Some(Value::Word(word.into()))
    }

    fn expression_with_word_negation(
        &mut self,
        min: u8,
        context: ExpressionContext,
    ) -> Result<(Value, bool)> {
        let inner_context = match context {
            ExpressionContext::Aggregate | ExpressionContext::InlineCondition => {
                ExpressionContext::Value
            }
            ExpressionContext::ListField => ExpressionContext::Name,
            _ => context,
        };
        self.nested(|p| {
            p.saved_call()?;
            if p.pos == p.input.len() || p.rest().starts_with([',', ')', ']', '}', ';', '|']) {
                return p.fail("Expected an expression.", false);
            }
            let start = p.pos;
            let mut word_negation = false;
            let mut left = if p.eat("!") {
                Value::Unary {
                    op: "!".into(),
                    value: Box::new(p.expression_in_context(9, inner_context)?),
                }
            } else if p.expression_not() {
                let call_start = p.pos;
                let Some(name) = p.unquoted_identifier().ok().filter(|_| p.probe(p.pos, |p| p.eat("("))) else {
                    return p.fail("Use ! to negate an expression, as in !(a > 1). The word not must be followed by a function call.", false);
                };
                let call = p.call(name, call_start)?;
                if matches!(context, ExpressionContext::InlineCondition) {
                    let range = start..call.end;
                    Value::Query {
                        label: None,
                        pipeline: Pipeline {
                            steps: vec![Step::Filter(Filter::Not(Box::new(Filter::Call(call))))],
                            step_ranges: vec![range],
                            ..Pipeline::default()
                        },
                        attributes: vec![],
                    }
                } else {
                    word_negation = true;
                    Value::Unary {
                        op: "!".into(),
                        value: Box::new(Value::Call(call)),
                    }
                }
            } else if p.eat("-") {
                let separated = matches!(context, ExpressionContext::IntervalEndpoint)
                    && (p.rest().starts_with(query_space)
                        || p.rest().starts_with("//")
                        || p.rest().starts_with("/*"));
                let signed = if context.calculation() || matches!(context, ExpressionContext::Name | ExpressionContext::ListField) {
                    p.negative_word(start, context)?
                } else {
                    None
                };
                if let Some(value) = signed {
                    value
                } else {
                p.space();
                if p.rest().starts_with('!') {
                    return Err(syntax_failure(
                        p.input,
                        start..p.pos + 1,
                        "The negation after '-' gives a Boolean. Use if() to choose a number before applying '-', as in `x := -if(!a, then=1, else=0)`.".into(),
                    ));
                }
                let value = p.expression_in_context(9, inner_context)?;
                if separated
                    && (matches!(value, Value::Number(_))
                        || value.text().is_some_and(|text| super::plan::duration(text)
                            || super::validate::anchored_time_point(text)))
                {
                    p.pos = start + 1;
                    let message = format!(
                        "Remove the minus sign and write {}. A time without a sign looks back.",
                        value.render()
                    );
                    return p.fail(&message, false);
                }
                Value::Unary {
                    op: "-".into(),
                    value: Box::new(value),
                }
                }
            } else if p.rest().starts_with('+') {
                p.positive_atom(context)?
            } else if p.eat("(") {
                let paren_context = if matches!(context, ExpressionContext::InlineCondition | ExpressionContext::ListField) {
                    context
                } else {
                    inner_context
                };
                let (v, negated) = p.expression_with_word_negation(0, paren_context)?;
                p.expect(")")?;
                word_negation = negated;
                v
            } else if p.eat("[") {
                let mut xs = Vec::new();
                if !p.eat("]") {
                    loop {
                        p.reject_comma()?;
                        let start = p.pos;
                        let mut item = if matches!(context, ExpressionContext::Aggregate) {
                            p.aggregate_list_item()?
                        } else {
                            p.expression_in_context(0, inner_context)?
                        };
                        if matches!(context, ExpressionContext::ListField) {
                            p.join_signed_field_number(start, &mut item);
                            normalize_list_field(&mut item);
                        }
                        p.reject_array_suffix(start, &item, None)?;
                        xs.push(item);
                        if p.eat("]") {
                            break;
                        }
                        p.list_separator(']')?;
                    }
                }
                Value::Array(xs)
            } else if p.eat("{") {
                let q = p.pipeline(PipelineKind::Subquery)?;
                p.expect("}")?;
                Value::Query {
                    label: None,
                    pipeline: q,
                    attributes: p.query_attributes()?,
                }
            } else if p.rest().starts_with('"') {
                if matches!(p.named_query_kind, PipelineKind::MandatoryCorrelation | PipelineKind::AggregationCorrelation) {
                    p.reject_quoted_query_name()?;
                }
                let usage = if matches!(context, ExpressionContext::Compared) {
                    StringUse::Compared
                } else {
                    StringUse::Text
                };
                Value::String(p.string_used_as(usage)?)
            } else if p.rest().starts_with('*') {
                let pattern = p
                    .rest()
                    .split(|c: char| bare_pattern_delimiter(c) || "[]?$".contains(c))
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                if let Some(quote) = pattern.find(['\'', '`', '“', '”']) {
                    p.pos += quote;
                    return p.fail("Use double quotes around this pattern.", false);
                }
                if pattern.ends_with("//") {
                    return p.fail(
                        "Put a space before a comment or put the pattern in double quotes.",
                        false,
                    );
                }
                p.pos += pattern.len();
                Value::String(pattern)
            } else if p.eat("?") {
                p.parameter_starts.push(p.pos - 1);
                if p.rest().starts_with('{') {
                    p.pos += 1;
                    let name = p.parameter_default_start()?;
                    let bare = p
                        .rest()
                        .split(bare_pattern_delimiter)
                        .next()
                        .unwrap_or_default();
                    let value = if bare.contains(['*', '-', '/', '+', '%', ':'])
                        && !bare.parse::<f64>().is_ok_and(f64::is_finite)
                    {
                        match p.nested(|p| p.pattern(true))? {
                            Pattern::Text(text) => Value::String(text),
                            Pattern::Parameter(name) => Value::Parameter(Parameter {
                                name,
                                default: None,
                            }),
                            _ => {
                                return p
                                    .fail("Put the parameter default in double quotes.", false);
                            }
                        }
                    } else {
                        let start = p.pos;
                        let default_context = if bare.parse::<f64>().is_ok() {
                            ExpressionContext::Text
                        } else {
                            inner_context
                        };
                        let value = p.expression_in_context(0, default_context)?;
                        if matches!(value, Value::Call(_) | Value::Binary { .. }) {
                            p.rewind(start);
                            return p.fail(PARAMETER_DEFAULT, false);
                        }
                        value
                    };
                    p.expect("}")?;
                    match (p.bound_parameter(&name)?, value) {
                        (Some(text), default) if !matches!(default, Value::Parameter(_)) => {
                            Value::String(text.into())
                        }
                        _ if p.mask_defaults => Value::Parameter(Parameter {
                            name: String::new(),
                            default: None,
                        }),
                        (_, default) => default,
                    }
                } else {
                    let name = p.parameter_name()?;
                    match p.bound_parameter(&name)? {
                        Some(text) => Value::String(text.into()),
                        None => Value::Parameter(Parameter {
                            name,
                            default: None,
                        }),
                    }
                }
            } else if context.calculation() && let Some(address) = p.ipv6_word() {
                address
            } else if let Some(number) = p.number_atom() {
                match number {
                    Value::Number(number) if context.calculation() && signed_exponent(&number) => Value::Word(number),
                    value => value,
                }
            } else {
                p.space();
                let before = p.pos;
                let word = match p.unquoted_identifier() {
                    Err(_) if matches!(context, ExpressionContext::Text | ExpressionContext::Compared)
                        && p.rest().starts_with(|c: char| !c.is_ascii() && !"‘’“”".contains(c))
                    => {
                        return p.fail("Put the argument value in double quotes.", true);
                    }
                    result => result?,
                };
                let word = if matches!(
                    context,
                    ExpressionContext::Field | ExpressionContext::Value | ExpressionContext::InlineCondition
                ) {
                    p.glued_power_field(before, word)
                } else {
                    word
                };
                let adjacent_call = p.rest().starts_with('(');
                if matches!(
                    context,
                    ExpressionContext::Field
                        | ExpressionContext::Name
                        | ExpressionContext::ListField
                        | ExpressionContext::Value
                ) && word.contains('%')
                {
                    if p.probe(p.pos, |p| {
                        p.space();
                        p.rest()
                            .starts_with(|c: char| c.is_alphanumeric() || "_@#(\"".contains(c))
                    }) {
                        p.rewind(before);
                        return p.fail(
                            "Without a space before it, % belongs to the word it follows. Put spaces around % to calculate a remainder, as in a % b.",
                            false,
                        );
                    }
                    p.advise_modulo_name(
                        before,
                        &word,
                        !matches!(context, ExpressionContext::Name | ExpressionContext::ListField),
                    );
                }
                if matches!(context, ExpressionContext::Aggregate) && p.eat(":=") {
                    return p.fail(AGGREGATE_ALIAS_LIST, false);
                } else if p.eat(":") {
                    p.expect("{")?;
                    let q = p.pipeline(p.named_query_kind)?;
                    p.expect("}")?;
                    Value::Query {
                        label: Some(word),
                        pipeline: q,
                        attributes: p.query_attributes()?,
                    }
                } else if adjacent_call {
                    Value::Call(p.call(word, before)?)
                } else if p.rest().starts_with('(') {
                    return p.fail(
                        "A function name must be followed immediately by '('.",
                        false,
                    );
                } else if word == "true" || word == "false" {
                    Value::Bool(word == "true")
                } else if word.parse::<serde_json::Number>().is_ok() {
                    Value::Number(word)
                } else {
                    p.check_operand_word(before, &word, context)?;
                    Value::Word(word)
                }
            };
            if matches!(context, ExpressionContext::Compared)
                && p.input[start..].starts_with(['"', '?'])
                && p.rest().strip_prefix('*').is_some_and(|tail| {
                    tail.trim_start_matches(query_space).starts_with([',', ']', ')'])
                })
            {
                return p.fail(
                    "Put the wildcard inside the double quotes or include it in the parameter's value or default.",
                    false,
                );
            }
            if p.depth + value_depth(&left) > MAX_DEPTH {
                return p.fail("CQL nesting or node budget exceeded.", true);
            }
            loop {
                p.space();
                if p.rest().starts_with("<=>") {
                    return p.fail(
                        "Use '==' for equality. '<=>' links correlation queries.",
                        false,
                    );
                }
                p.reject_borrowed_operator(min, start, &left)?;
                let mut found = None;
                for (op, prec) in [
                    ("==", 2),
                    ("!=", 2),
                    ("<=", 2),
                    (">=", 2),
                    ("<", 2),
                    (">", 2),
                    ("+", 4),
                    ("-", 4),
                    ("*", 6),
                    ("/", 6),
                    ("%", 6),
                ] {
                    if prec >= min && p.rest().starts_with(op) {
                        found = Some((op, prec));
                        break;
                    }
                }
                let Some((op, prec)) = found else {
                    break;
                };
                let comparison = matches!(op, "==" | "!=" | "<=" | ">=" | "<" | ">");
                if comparison {
                    p.mark_compared_string(&left, start);
                }
                p.pos += op.len();
                let right_start = p.pos;
                let right = p.expression_in_context(prec + 1, inner_context)?;
                if comparison {
                    p.mark_compared_string(&right, right_start);
                }
                if p.depth + 1 + value_depth(&left).max(value_depth(&right)) > MAX_DEPTH {
                    return p.fail("CQL nesting or node budget exceeded.", true);
                }
                left = Value::Binary {
                    left: Box::new(left),
                    op: op.into(),
                    right: Box::new(right),
                    range: Some(start..p.end()),
                };
                word_negation = false;
            }
            Ok((left, word_negation))
        })
    }
}

fn plain_list_item(value: &Value, kind: &str) -> bool {
    match kind {
        "F" | "A" => matches!(
            value,
            Value::Word(_) | Value::String(_) | Value::Parameter(_)
        ),
        _ => !matches!(value, Value::Array(_)),
    }
}

fn normalize_list_field(value: &mut Value) {
    *value = match value {
        Value::Number(number) => Value::Word(std::mem::take(number)),
        Value::Bool(value) => Value::Word(value.to_string()),
        _ => return,
    };
}

fn coerce_quoted_number(value: &mut Value) {
    if let Value::String(text) = value
        && let Some(number) = super::validate::quoted_number(text)
    {
        *value = Value::Number(number.into());
    }
}

fn call_depth(call: &Call) -> usize {
    1 + call
        .args
        .iter()
        .map(|arg| value_depth(&arg.value))
        .max()
        .unwrap_or(0)
}

fn value_depth(value: &Value) -> usize {
    match value {
        Value::Binary { left, right, .. } => 1 + value_depth(left).max(value_depth(right)),
        Value::Unary { value, .. } => 1 + value_depth(value),
        Value::Array(values) => 1 + values.iter().map(value_depth).max().unwrap_or(0),
        Value::Call(call) => call_depth(call),
        Value::Query {
            pipeline,
            attributes,
            ..
        } => {
            1 + pipeline_depth(pipeline).max(
                attributes
                    .iter()
                    .map(|arg| value_depth(&arg.value))
                    .max()
                    .unwrap_or(0),
            )
        }
        _ => 1,
    }
}

fn filter_depth(filter: &Filter) -> usize {
    match filter {
        Filter::And(filters) | Filter::Or(filters) => {
            1 + filters.iter().map(filter_depth).max().unwrap_or(0)
        }
        Filter::Not(filter) => 1 + filter_depth(filter),
        Filter::Call(call) => call_depth(call),
        _ => 1,
    }
}

fn pipeline_depth(pipeline: &Pipeline) -> usize {
    1 + pipeline
        .steps
        .iter()
        .map(|step| match step {
            Step::Assign { value, .. } => value_depth(value),
            Step::Call(call) => call_depth(call),
            Step::Filter(filter) => filter_depth(filter),
            Step::Case(branches) => 1 + branches.iter().map(pipeline_depth).max().unwrap_or(0),
            Step::Match { arms, .. } => {
                1 + arms
                    .iter()
                    .map(|(pattern, pipeline)| {
                        let depth = pipeline_depth(pipeline);
                        match pattern {
                            Pattern::Predicate { call, .. } => depth.max(call_depth(call)),
                            _ => depth,
                        }
                    })
                    .max()
                    .unwrap_or(0)
            }
            Step::Link { .. } => 1,
        })
        .max()
        .unwrap_or(0)
}

fn hex_prefix(text: &str, width: usize) -> Option<u16> {
    let digits = text.get(..width)?;
    if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(digits, 16).ok()
}

fn quoted_regex_escape(raw: &str) -> Option<char> {
    let mut chars = raw.chars();
    while chars.find(|&ch| ch == '\\').is_some() {
        let escape = chars.next()?;
        if !"tnrbf\\\"xu".contains(escape) {
            return Some(escape);
        }
    }
    None
}

fn control_escape_advice(raw: &str, usage: StringUse) -> Option<String> {
    let regex = usage == StringUse::Regex;
    if !raw.contains(['\\', '\n', '\r']) {
        return None;
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i + 1 < chars.len() {
        if usage == StringUse::Compared && matches!(chars[i], '\n' | '\r') {
            let after = i + if chars[i] == '\r' && chars[i + 1] == '\n' {
                2
            } else {
                1
            };
            if chars.get(after).is_some_and(char::is_ascii_alphanumeric) {
                return Some(
                    "This line break is part of the comparison value. To continue the query on a new line, put the line break after the closing quote."
                        .into(),
                );
            }
        }
        if chars[i] != '\\' {
            i += 1;
            continue;
        }
        let escape = chars[i + 1];
        let path_prefix = || {
            super::validate::is_drive_prefix(&chars, i)
                || super::validate::is_path_segment_prefix(&chars, i)
        };
        let backslash = if regex { r"\\\\" } else { r"\\" };
        if escape == 'x'
            && let (Some(high), Some(low)) = (chars.get(i + 2), chars.get(i + 3))
            && let (Some(high), Some(low)) = (high.to_digit(16), low.to_digit(16))
            && (path_prefix()
                || (chars.get(i + 4) == Some(&'\\')
                    && matches!(chars.get(i + 5), Some('*' | '\\'))))
        {
            return Some(format!(
                "The escape writes U+{:04X} in this Windows path. Write {backslash} for a backslash.",
                high * 16 + low
            ));
        }
        if "tnrbf".contains(escape) {
            let path = chars.get(i + 2).is_some_and(char::is_ascii_alphanumeric)
                && (usage == StringUse::Compared || path_prefix());
            if path {
                let name = match escape {
                    't' => "tab",
                    'n' => "newline",
                    'r' => "carriage return",
                    'b' => "backspace",
                    _ => "form feed",
                };
                return Some(format!(
                    "The escape writes a {name} control character. If you meant a path separator, write {backslash} for a backslash."
                ));
            }
            if regex && escape == 'b' {
                return Some(
                    r"In a quoted string \b is a backspace character, not a regex word boundary; write \\b for a word boundary."
                        .into(),
                );
            }
        }
        i += 2;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn or_binds_tighter_and_comments_are_not_code() {
        let q = parse("a=1 AND b=2 OR c=3 // count(foo=1)\n | count()").unwrap();
        let Step::Filter(Filter::And(xs)) = &q.steps[0] else {
            panic!("wrong grouping")
        };
        assert!(matches!(xs[1], Filter::Or(_)));
    }
    #[test]
    fn distinct_filter_and_expression_contexts() {
        assert!(parse("a=b | test(a == b) | x := a / 2").is_ok());
        assert!(parse("groupBy(").is_err());
        assert!(parse("count() garbage").is_err());
        assert!(parse("x=/[a-z]+/i | count()").is_ok());
    }
    #[test]
    fn control_escape_advice_follows_the_committed_parse() {
        let advice = |q: &str| {
            parse(q)
                .unwrap()
                .advisories
                .iter()
                .filter(|(_, advice)| advice.code == "CQL_STRING_ESCAPE_CONTROL")
                .count()
        };
        // An unnamed argument is first read as a possible argument name, then as a value.
        assert_eq!(advice(r#"regex("a\tb")"#), 0);
        assert_eq!(advice(r#"format("a\tb")"#), 0);
        assert_eq!(advice(r#"in(p, values=["C:\temp"])"#), 1);
        assert_eq!(advice(r#"regex(?{re="a\tb"})"#), 0);
        // A string inside another expression is not itself the regular expression.
        assert_eq!(advice(r#"regex(lower("a\bb"))"#), 0);
    }
    #[test]
    fn nested_queries_and_links() {
        assert!(
            parse("correlate(A: { x=1 }, B: { y=2 | aid <=> A.aid }, sequence=true, within=10m)")
                .is_ok()
        );
    }
    #[test]
    fn depth_is_bounded() {
        assert!(parse(&format!("{}a=1{}", "(".repeat(90), ")".repeat(90))).is_err());
    }
    #[test]
    fn expression_depth_includes_binary_spines_and_containers() {
        let chain = |count| vec!["a"; count].join("+");
        assert!(parse("x := a * (b + c)").is_ok());
        assert!(parse(&format!("x := {}", chain(MAX_DEPTH - 2))).is_ok());
        assert!(parse(&format!("x := {}", chain(MAX_DEPTH - 1))).is_err());
        assert!(parse(&format!("x := [{}]", chain(MAX_DEPTH - 3))).is_ok());
        for query in [
            format!("x := [{}]", chain(MAX_DEPTH - 2)),
            format!("x := min({})", chain(MAX_DEPTH - 2)),
            format!("x := 1 + ({})", chain(MAX_DEPTH - 2)),
        ] {
            assert!(parse(&query).is_err(), "{query}");
        }
    }
}
