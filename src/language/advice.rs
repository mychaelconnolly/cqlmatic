//! What to write instead, where a query uses a form that CQL does not have.
//!
//! Every form that a message suggests is read and checked first. Where the reader's own text does
//! not pass, the message shows a general example.
use super::{
    ast::*,
    parser::{
        self, AGGREGATE_ALIAS_LIST, BRACKETS, COLON_CALL, EMPTY_STAGE, Failure, NO_NAME, NO_VALUE,
        OPEN_REGEX, PAREN_FILTER_CALL, REGEX_LINES, Stop, UNREAD,
    },
    plan,
};
use crate::{
    catalog::{self, Effect, Function},
    contracts::{Diagnostic, DiagnosticClass},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    ops::Range,
};

mod arguments;
mod brackets;
mod commands;
pub(super) mod filter_scope;
pub(super) mod missing_fields;
pub(super) mod names;
pub(super) mod operands;
pub(super) mod quoted_patterns;
pub(super) mod row_order;
pub(super) mod silent_arguments;
pub(super) mod slips;

pub(super) use arguments::{ArgumentForm, argument_form};

pub(super) use commands::{
    CommandRepairs, FILTER_STEP, MISSING_TOP_PERCENT, QUOTE_COMMAND, QUOTE_PHRASE, add_example,
    aggregate_phrase, command_effect, delta_phrase, filter_command, limit_sorted_rows,
    message as step_command, rare_phrase, recognizes_step, repair_failure, replacement_ready,
};

pub(super) fn amend_step_failure(input: &str, stage: usize, mut failure: Failure) -> Failure {
    if !matches!(
        failure.diagnostic.code.as_str(),
        "CQL_SYNTAX" | "CQL_UNSUPPORTED_SYNTAX" | "CQL_RESERVED_WORD"
    ) {
        return failure;
    }
    if let Some(tail) = input.get(stage..) {
        let len = command_stage_length(tail);
        if let Some(message) = names::indexed_split(input, stage..stage + len) {
            failure.diagnostic.message = message;
            failure.diagnostic.span = Some(Box::new(span(input, stage, stage + len)));
        } else if recognizes_step(input, stage..stage + len)
            && let Some(ranges) = command_stage_ranges(input, stage)
            && let Some(message) = repair_failure(input, stage, &ranges)
        {
            failure.diagnostic.message = message;
            failure.diagnostic.span = Some(Box::new(span(input, stage, stage + len)));
        } else if let Some(mut message) =
            step_command(input, stage..stage + len, None, None, false, &mut None)
        {
            add_example(&tail[..len], &mut message);
            failure.diagnostic.message = message;
            failure.diagnostic.span = Some(Box::new(span(input, stage, stage + len)));
        }
    }
    failure
}

fn command_stage_ranges(input: &str, stage: usize) -> Option<Vec<Range<usize>>> {
    let mut ranges = parser::read_query(&input[..stage])?.step_ranges;
    let mut rest = &input[stage..];
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '|');
        if let Some(length) = comment(rest) {
            rest = &rest[length..];
            continue;
        }
        if rest.is_empty() {
            return Some(ranges);
        }
        let start = input.len() - rest.len();
        let length = command_stage_length(rest);
        if length == 0 {
            return None;
        }
        ranges.push(start..start + length);
        rest = &rest[length..];
    }
}

/// The length of the step that starts `source`, without the space and the comments behind it.
fn command_stage_length(source: &str) -> usize {
    clause_length(source, true)
}

pub(super) fn clause_length(source: &str, single_line: bool) -> usize {
    let (mut depth, mut quoted, mut escaped) = (0_usize, false, false);
    let mut end = 0;
    let mut chars = source.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        if !quoted {
            match ch {
                '|' | '}' | ';' if depth == 0 => return end,
                ')' | ']' if depth == 0 && !single_line => return end,
                '\n' if depth == 0 && single_line => return end,
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                '/' => {
                    let rest = &source[index..];
                    let before = &source[..index];
                    let trivia = before.is_empty()
                        || before.ends_with(char::is_whitespace)
                        || before.ends_with(['(', '{', '[', ',']);
                    let comment = trivia.then(|| comment(rest)).flatten();
                    let skip = comment.or_else(|| {
                        let before = before.trim_end();
                        if before.is_empty() || before.ends_with(['=', '(']) {
                            parser::regex_delimiter(&rest[1..]).ok().map(|end| end + 2)
                        } else {
                            None
                        }
                    });
                    if let Some(skip) = skip {
                        while chars.peek().is_some_and(|(next, _)| *next < index + skip) {
                            chars.next();
                        }
                        if comment.is_none() {
                            end = index + skip;
                        }
                        continue;
                    }
                }
                _ => {}
            }
        }
        if ch == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = quoted && ch == '\\' && !escaped;
        if !ch.is_whitespace() {
            end = index + ch.len_utf8();
        }
    }
    end
}

/// The wrong part and the message.
type Advice = (Range<usize>, String);

/// The longest text of the reader's own that a message repeats.
const LONGEST: usize = 120;
/// How many terms of a stage are searched for the wrong part. A stage can have thousands.
const TERMS: usize = 32;
pub(super) const FIXED_FILTER_VALUE: &str = "A filter compares with a fixed value.";
const FIXED: &str = "A filter compares a field with a fixed value.";
const CALCULATED: &str = "test(length(CommandLine) > 100)";
const SUCH: &str = "a form such as ";
const OWN_STEP: &str = " as a step of its own, between pipes.";
const CONDITION: &str =
    "CQL has no ? operator. Write a call such as if(a > 5, then=\"x\", else=\"y\").";
const OUTPUT_NAME: &str = "An aggregate names its output with as=.";
const RESULTS: &str =
    "if() takes both results as arguments, as in if(a > 5, then=\"x\", else=\"y\").";
const BOTH: &str = "A calculation has no and. For both conditions, write a call such as if(a > 1, then=b > 2, else=false).";
const EITHER: &str = "A calculation has no or. For either condition, write a call such as if(a > 1, then=true, else=b > 2). For a default value, write a call such as coalesce([a, b]).";
const TEST_BOTH: &str = "test() takes one comparison. For both, write a step for each, as in test(a > 1) | test(b > 2).";
const TEST_EITHER: &str = "test() takes one comparison. For either, write a branch for each, as in case { test(a > 1); test(b > 2) }.";

/// The signs of a comparison as people write them, in a filter and in an expression.
const SIGNS: [(&str, &str, &str); 17] = [
    ("===", "=", "=="),
    ("!==", "!=", "!="),
    ("!~", "!=", "!="),
    ("~", "=", "=="),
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

pub(super) fn bracket_failure(input: &str, stop: &Stop) -> Option<Failure> {
    if !matches!(
        stop.failure.diagnostic.code.as_str(),
        "CQL_SYNTAX" | "CQL_UNSUPPORTED_SYNTAX" | "CQL_RESERVED_WORD"
    ) {
        return None;
    }
    let (range, message) = brackets::repair(input, stop)?;
    Some(super::parser::syntax_failure(input, range, message))
}

pub(super) fn slip_failure(input: &str, stop: &Stop) -> Option<Failure> {
    let (range, mut message) = commands::slips::repair(input, stop)?;
    if stop.failure.diagnostic.message == AGGREGATE_ALIAS_LIST {
        message.insert_str(0, &format!("{AGGREGATE_ALIAS_LIST} "));
    }
    let mut diagnostic = Diagnostic::error("CQL_SYNTAX", message);
    diagnostic.span = Some(Box::new(span(input, range.start, range.end)));
    Some(Failure {
        diagnostic,
        unsupported: false,
    })
}

pub(super) use commands::filter_tail;

pub(super) fn checked_filter_edit(input: &str, range: Range<usize>, replacement: &str) -> bool {
    matches!(filter_edit(input, range, replacement), FilterEdit::Exact)
}

pub(super) enum FilterEdit {
    Exact,
    ForbiddenRows,
    Blocked,
}

thread_local! {
    static CHECKING_EDIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the query at hand only tries out an edit, so that nobody reads advice about it.
pub(super) fn checking_edit() -> bool {
    CHECKING_EDIT.get()
}

pub(super) fn filter_edit(input: &str, range: Range<usize>, replacement: &str) -> FilterEdit {
    if !short(replacement) || input.get(range.clone()).is_none() {
        return FilterEdit::Blocked;
    }
    let mut repaired = input.to_owned();
    repaired.replace_range(range.clone(), replacement);
    CHECKING_EDIT.with(|checking| {
        if checking.replace(true) {
            return FilterEdit::Blocked;
        }
        struct Reset<'a>(&'a std::cell::Cell<bool>);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _reset = Reset(checking);
        let check = |query| {
            crate::app::check(
                crate::contracts::CheckRequest {
                    schema_version: 1,
                    id: None,
                    query,
                    parameters: Default::default(),
                    context: Default::default(),
                },
                None,
            )
        };
        let after = check(repaired);
        let start = range.start;
        if super::validate::replacement_preserves_blockers(
            &after.diagnostics,
            || Some(check(input.to_owned()).diagnostics),
            range,
            replacement.len(),
            true,
        ) {
            FilterEdit::Exact
        } else if after.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "CQL_FILTER_QUERY_REQUIRED" | "CQL_BRANCH_FUNCTION"
            ) && diagnostic
                .span
                .as_ref()
                .is_some_and(|span| span.start < start + replacement.len() && start < span.end)
        }) {
            FilterEdit::ForbiddenRows
        } else {
            FilterEdit::Blocked
        }
    })
}
pub(super) use commands::slips::{aggregate_division, aggregate_stage_alias};

pub(super) fn row_clause_failure(input: &str, stop: &Stop) -> Option<Failure> {
    for &start in stop
        .terms
        .iter()
        .rev()
        .take(TERMS)
        .filter(|&&start| start >= stop.stage)
    {
        if !input[start..]
            .split_whitespace()
            .next()
            .is_some_and(|word| {
                ["group", "order", "sort", "limit"]
                    .iter()
                    .any(|head| word.eq_ignore_ascii_case(head))
            })
        {
            continue;
        }
        let before = input[stop.stage..start].trim_end();
        let inline = !before.is_empty();
        if inline
            && !parser::read_query(before).is_some_and(|p| {
                matches!(
                    p.steps.as_slice(),
                    [Step::Filter(
                        Filter::Compare { .. } | Filter::And(_) | Filter::Or(_)
                    )]
                )
            })
        {
            continue;
        }
        let end = start + clause_length(&input[start..], false);
        if !(start..end).contains(&stop.pos) {
            continue;
        }
        let Some(tail) = filter_tail(&input[start..end], inline) else {
            continue;
        };
        let range = start..end;
        let mut message = if inline {
            let word = input[start..end].split_whitespace().next()?;
            format!("{word} is searched as event text.")
        } else {
            tail.opening().to_owned()
        };
        if !tail.assumption.is_empty() {
            message.push(' ');
            message.push_str(tail.assumption);
        }
        if let Some(form) = &tail.form {
            let form = if inline {
                format!("| {form}")
            } else {
                form.clone()
            };
            match filter_edit(input, range.clone(), &form) {
                FilterEdit::Exact => message.push_str(&format!(" Write {form}.")),
                FilterEdit::ForbiddenRows => message = tail.forbidden_rows(),
                FilterEdit::Blocked => {}
            }
        }
        return Some(parser::syntax_failure(input, range, message));
    }
    None
}

pub(super) fn comparison_call_failure(input: &str, stop: &Stop) -> Option<Failure> {
    if !matches!(
        stop.failure.diagnostic.code.as_str(),
        "CQL_SYNTAX" | "CQL_UNSUPPORTED_SYNTAX"
    ) {
        return None;
    }
    stop.terms.iter().rev().take(TERMS).find_map(|&start| {
        if start < stop.stage || start > stop.pos {
            return None;
        }
        let (range, message) = comparison_call(input, stop.stage, start)?;
        range
            .contains(&stop.pos)
            .then(|| parser::syntax_failure(input, range, message))
    })
}

pub(super) fn predicate_edit(
    input: &str,
    stage: usize,
    start: usize,
    terms: &[usize],
) -> Option<Advice> {
    let reader = Reader::at(input, &(stage..start), start);
    let (name, end) = parser::read_name(input, start)?;
    let at = reader.skip(end);
    let (op, _, _) = reader.sign(at)?;
    if !matches!(op, "=" | "!=") {
        return None;
    }
    let rhs = reader.skip(at + op.len());
    let (function, end) = parser::read_name(input, rhs)?;
    let spec = catalog::function(&function)?;
    let parameter = match spec.name {
        "cidr" => "subnet",
        "regex" => "regex",
        "wildcard" => "pattern",
        _ => return None,
    };
    let open = reader.skip(end);
    if !reader.rest(open).starts_with('(') {
        return None;
    }
    let separated = open != end;
    let literal = parser::read_value(input, open + 1)
        .filter(|(value, _)| matches!(value, Pattern::Regex { .. }));
    let close = literal
        .as_ref()
        .map(|(_, end)| reader.skip(*end))
        .filter(|&end| reader.rest(end).starts_with(')'))
        .or_else(|| reader.closing(open))?;
    let mut values = BTreeMap::new();
    for argument in parts(&input[open + 1..close]) {
        let (key, value) = parser::read_name(argument, 0)
            .and_then(|(key, end)| {
                Some((
                    key,
                    argument[end..].trim_start().strip_prefix('=')?.trim_start(),
                ))
            })
            .unwrap_or_else(|| (parameter.into(), argument));
        if values.insert(key, value).is_some() {
            return None;
        }
    }
    let argument = values.remove(parameter)?;
    if separated && (spec.name != "cidr" || !argument.starts_with(['"', '['])) {
        return None;
    }
    let (stage_form, form) = match spec.name {
        "cidr" if values.is_empty() => {
            let prefix = if op == "!=" { "!" } else { "" };
            (
                true,
                format!("{prefix}cidr({}, subnet={argument})", field(&name)),
            )
        }
        "regex" => {
            let (pattern, end) = parser::read_value(argument, 0)?;
            if end != argument.len() {
                return None;
            }
            let explicit_flags = values.remove("flags");
            let regex = match pattern {
                Pattern::Regex { pattern, flags }
                    if values.is_empty() && explicit_flags.is_none() =>
                {
                    if flags.is_empty() {
                        format!("/{pattern}/")
                    } else {
                        format!("/{pattern}/{flags}")
                    }
                }
                Pattern::Text(pattern) => {
                    let pattern = parser::regex_text(&pattern)?;
                    let flags = match explicit_flags {
                        Some(flags) => match parser::read_value(flags, 0)? {
                            (Pattern::Text(flags), _) => flags,
                            _ => return None,
                        },
                        None if pattern.contains(['^', '$']) => "m".into(),
                        None => String::new(),
                    };
                    format!("/{pattern}/{flags}")
                }
                _ => return None,
            };
            if !values.is_empty() {
                return None;
            }
            (false, format!("{}{op}{regex}", field(&name)))
        }
        "wildcard" => {
            let (Pattern::Text(pattern), end) = parser::read_value(argument, 0)? else {
                return None;
            };
            if end != argument.len() {
                return None;
            }
            if let Some(ignore_case) = values.remove("ignoreCase") {
                if !values.is_empty() || !matches!(ignore_case, "true" | "false") {
                    return None;
                }
                let negation = if op == "!=" { "!" } else { "" };
                (
                    true,
                    format!(
                        "{negation}wildcard(field={}, pattern={}, ignoreCase={ignore_case})",
                        field(&name),
                        quote(&pattern)
                    ),
                )
            } else {
                if !values.is_empty() {
                    return None;
                }
                (false, format!("{}{op}{}", field(&name), quote(&pattern)))
            }
        }
        _ => return None,
    };
    let scope = filter_scope::surrounding_filter(input, stage, start..close + 1)?;
    let mut range = scope.range;
    let written = form;
    let mut form = if scope.negated {
        filter_scope::negate_filter(&written)?
    } else {
        written.clone()
    };
    if spec.name == "cidr"
        && let Some((range, form)) = predicate_disjunction(&reader, &range, &form, terms)
    {
        return Some((range, format!("{FIXED_FILTER_VALUE} Write {form}.")));
    }
    if ["where", "having"]
        .iter()
        .any(|word| reader.is_word(stage, word) && reader.skip(stage + word.len()) == range.start)
    {
        range.start = stage;
    }
    if stage_form && range.start != stage {
        form = format!("| {form}");
    }
    if checked_filter_edit(input, range.clone(), &form) {
        Some((range, format!("{FIXED_FILTER_VALUE} Write {form}.")))
    } else if stage_form && passes(&written) {
        let step = sentence(&reader.write_step(&(start..close + 1), &written));
        Some((range, format!("{FIXED_FILTER_VALUE} {step}")))
    } else {
        Some((
            range,
            format!(
                "{FIXED_FILTER_VALUE} Use {}() or a field predicate for this condition.",
                spec.name
            ),
        ))
    }
}

fn predicate_disjunction(
    reader: &Reader<'_>,
    range: &Range<usize>,
    form: &str,
    terms: &[usize],
) -> Option<(Range<usize>, String)> {
    let start = range.start;
    let candidates = std::iter::once(start).chain(
        terms
            .iter()
            .copied()
            .rev()
            .filter(|&at| (reader.stage..start).contains(&at))
            .take(TERMS),
    );
    let end = start + clause_length(reader.rest(start), false);
    for at in candidates {
        let mut condition = reader.text(at..end).to_owned();
        condition.replace_range(start - at..range.end - at, form);
        let Some(parsed) = parser::read_query(&condition) else {
            continue;
        };
        let [Step::Filter(filter @ Filter::Or(_))] = parsed.steps.as_slice() else {
            continue;
        };
        let (composed, _) = composition_pipeline(filter)?;
        let start = terms
            .iter()
            .copied()
            .rev()
            .filter(|&start| (reader.stage..at).contains(&start))
            .find(|&start| {
                ["where", "having"].iter().any(|word| {
                    reader.is_word(start, word) && reader.skip(start + word.len()) == at
                })
            })
            .unwrap_or(at);
        let form = if start == reader.stage {
            composed
        } else {
            format!("| {composed}")
        };
        let range = start..end;
        if checked_filter_edit(reader.input, range.clone(), &form) {
            return Some((range, form));
        }
    }
    None
}

pub(super) fn comparison_call(input: &str, stage: usize, start: usize) -> Option<Advice> {
    if let Some(advice) = predicate_edit(input, stage, start, &[]) {
        return Some(advice);
    }
    let reader = Reader::at(input, &(stage..start), start);
    let (name, end) = parser::read_name(input, start)?;
    let at = reader.skip(end);
    let (written, _, _) = reader.sign(at)?;
    if !matches!(written, "=" | "!=") {
        return None;
    }
    let right = reader.skip(at + written.len());
    let (function, open) = parser::read_name(input, right)?;
    let spec = catalog::function(&function)?;
    if spec.name == "in" || !reader.rest(open).starts_with('(') {
        return None;
    }
    let comparison = reader.compare(start)?;
    let Value::Call(call) = &comparison.right_value else {
        return None;
    };
    if call.start != right {
        return None;
    }
    let range = comparison.left.start..comparison.right.end;
    let message = {
        let left = reader.text(comparison.left.clone());
        let right = reader.text(comparison.right.clone());
        let test = format!("test({} {} {right})", field_operand(&name), comparison.sign);
        if passes(&test) {
            let note = folded_text_note(&test);
            let placement = sentence(&reader.write_step(&range, &test));
            let assignment = format!("{left} := {right}");
            if comparison.written == "="
                && start == stage
                && placement == format!("Write {test}.")
                && passes(&assignment)
            {
                format!(
                    "To calculate the value, write {assignment}. To compare, use {test} in its own stage.{note}"
                )
            } else {
                placement + &note
            }
        } else {
            "To compare a calculated value, calculate it in a step before this filter.".into()
        }
    };
    Some(reader.filter_advice(range, format!("{FIXED_FILTER_VALUE} {message}")))
}

/// `host !~ /^\d+$/`, whose regex cannot be read as search text.
pub(super) fn match_operator_failure(input: &str, stop: &Stop) -> Option<Failure> {
    let reader = Reader::stopped(input, stop);
    let (range, message) = reader.starts.iter().find_map(|start| {
        let start = reader.name(*start)?.start;
        let c = reader.compare(start).filter(|c| c.written.ends_with('~'))?;
        let range = c.left.start..c.right.end;
        let message = range.contains(&stop.pos).then(|| reader.compared(&c))??;
        Some(reader.filter_advice(range, message))
    })?;
    Some(parser::syntax_failure(input, range, message))
}

/// The failure with a message that says what to write, where the text shows the form without doubt.
pub(super) fn explain(input: &str, stop: &Stop) -> Option<Failure> {
    let mut diagnostic = stop.failure.diagnostic.clone();
    let reader = Reader::stopped(input, stop);
    let (range, message) = match diagnostic.message.as_str() {
        _ if diagnostic.code == "CQL_RESERVED_WORD" => {
            reader.membership().or_else(|| reader.value_list())
        }
        COLON_CALL => reader.colon_filter(),
        EMPTY_STAGE => reader.double_pipe(),
        BRACKETS => reader
            .colon_filter()
            .or_else(|| reader.array_element())
            .or_else(|| reader.value_list()),
        PAREN_FILTER_CALL => reader.parenthesized_call(),
        OPEN_REGEX | REGEX_LINES => reader
            .quoted_regex()
            .or_else(|| reader.slash(diagnostic.message == REGEX_LINES)),
        NO_NAME => reader.regex_argument(),
        message
            if matches!(message, UNREAD | parser::TRAILING | NO_VALUE)
                || message.starts_with("Expected '") =>
        {
            reader
                .colon_filter()
                .or_else(|| reader.quoted_regex())
                .or_else(|| reader.question_mark())
                .or_else(|| reader.unread())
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

pub(super) fn literal_number(value: &Value) -> bool {
    (matches!(value, Value::Number(_))
        || matches!(value, Value::Unary { value, .. } if matches!(value.as_ref(), Value::Number(_))))
        && super::validate::numeric_literal(value).is_some()
        || matches!(value, Value::String(text) if super::validate::quoted_number(text).is_some())
}

fn unused_calculation_field(query: &str, name: &str) -> String {
    if !query.contains(name) {
        return name.into();
    }
    (2..)
        .map(|suffix| format!("{name}_{suffix}"))
        .find(|name| !query.contains(name))
        .expect("a finite query cannot contain every suffix")
}

fn calculated_operand(query: &str, value: &Value, stem: &str) -> (String, String, String) {
    if matches!(value, Value::Call(call) if catalog::function(&call.name).is_some_and(|spec| spec.effect == Effect::Transform))
        && super::validate::numeric_expression(value)
    {
        let temporary = unused_calculation_field(query, stem);
        (
            String::new(),
            format!("{temporary} := {} | ", value.render()),
            temporary,
        )
    } else if !matches!(value, Value::Call(_) | Value::String(_))
        && super::validate::numeric_expression(value)
        && !matches!(value, Value::Word(name) if !bare_field(name))
    {
        (String::new(), String::new(), value.render())
    } else {
        let temporary = unused_calculation_field(query, stem);
        (
            format!("Put the numeric operand in {temporary}. "),
            String::new(),
            temporary,
        )
    }
}

pub(super) fn remainder_steps(query: &str, input: &str, divisor: &Value, output: &str) -> String {
    let (instruction, prepare, divisor) = calculated_operand(query, divisor, "divisor_value");
    let input = if bare_field(input) {
        input.to_owned()
    } else {
        format!("getField({})", quote(input))
    };
    format!(
        "{instruction}For a remainder with a numeric divisor, write {prepare}{} := {input} % {divisor}.",
        field(output)
    )
}

pub(super) fn power_steps(query: &str, input: &str, exponent: &Value, output: &str) -> String {
    let log = unused_calculation_field(query, "log_base");
    let product = unused_calculation_field(query, "scaled_exponent");
    let (instruction, prepare, exponent) = calculated_operand(query, exponent, "exponent_value");
    format!(
        "{instruction}For a positive base and a numeric exponent, write {prepare}{log} := math:log({}) | {product} := {log} * {exponent} | {} := math:exp({product}). The result can have floating-point rounding.",
        field(input),
        field(output)
    )
}

/// The field that a step assigns `query[start..end]` to, if that is its whole value.
pub(super) fn assigned_field(query: &str, stage: usize, start: usize, end: usize) -> Option<&str> {
    let name = query.get(stage..start)?.trim().strip_suffix(":=")?;
    let rest = filter_scope::trivia(query.get(end..)?);
    let name = name.trim_end();
    (bare_field(name) && (rest.is_empty() || rest.starts_with(['|', ';', '}']))).then_some(name)
}

/// The repair of a power. `assigned` is the field that takes its value.
pub(super) fn power_operator(
    query: &str,
    base: &Value,
    exponent: &Value,
    assigned: Option<&str>,
) -> String {
    let (prepare, input) = if let Value::Word(name) = base {
        (String::new(), name.clone())
    } else {
        let name = unused_calculation_field(query, "power_base");
        (format!("{} := {} | ", name, base.render()), name)
    };
    let unused = || unused_calculation_field(query, "power_result");
    let output = assigned.map_or_else(unused, str::to_owned);
    if literal_number(exponent) {
        let power = format!(
            "math:pow({}, exponent={})",
            field(&input),
            exponent.render()
        );
        if prepare.is_empty() {
            format!("Write {power}.")
        } else {
            format!("Write {prepare}{} := {power}.", field(&output))
        }
    } else {
        let steps = power_steps(query, &input, exponent, &output);
        if prepare.is_empty() {
            steps
        } else {
            format!(
                "First calculate the base with {}. {steps}",
                prepare.trim_end_matches(" | ")
            )
        }
    }
}

/// The length of the comment that starts `text`.
fn comment(text: &str) -> Option<usize> {
    if text.starts_with("//") {
        return Some(text.find('\n').unwrap_or(text.len()));
    }
    Some(text.strip_prefix("/*")?.find("*/")? + 4)
}

/// Whether a message can suggest `cql`: it is one short line that the checker accepts.
pub(super) fn passes(cql: &str) -> bool {
    short(cql) && parser::read_query(cql).is_some_and(|query| super::validate::accepts(&query, cql))
}

fn short(cql: &str) -> bool {
    !cql.is_empty() && cql.len() <= LONGEST && !cql.contains(['\n', '\r'])
}

/// One call with the order of `producer` and at most `limit` rows. `kind` is the later step that
/// asks for them, or `last` for the last rows with the columns of a table() that `producer` is.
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
        "table" | "tail" | "last" => {
            let columns = match (kind, name) {
                ("table", _) => Some(consumer.arguments.get("fields")?),
                ("last", "table") => Some(args.get("fields")?),
                _ => None,
            };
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
            let mut arguments = match columns {
                Some(columns) => vec![unnamed((**columns).clone()), named("sortby", key)],
                None => vec![unnamed(key)],
            };
            let reverse = kind != "table";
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
            Call::new(if columns.is_some() { "table" } else { "sort" }, arguments)
        }
        _ => return None,
    };
    call.args.push(named("limit", limit));
    let cql = call.render();
    (short(&cql)
        && parser::read_query(&cql)
            .is_some_and(|query| super::validate::ready_for_advice(&query, &cql)))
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

pub(super) fn ready(cql: &str) -> bool {
    !cql.is_empty()
        && cql.len() <= LONGEST
        && !cql.contains(['\n', '\r'])
        && parser::read_query(cql)
            .is_some_and(|query| super::validate::ready_for_advice(&query, cql))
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

/// A field name inside an expression, where a name in quotes is a text.
fn field_operand(name: &str) -> String {
    if field(name) == name && !name.starts_with('#') {
        name.into()
    } else {
        format!("getField({})", quote(name))
    }
}

/// `lower("BOB")` reads a field named BOB. A fixed text needs no function.
fn folded_text_note(form: &str) -> String {
    structure(form)
        .filter(|(_, c)| *c == '(')
        .find_map(|(at, _)| {
            let word = |c: char| c.is_alphanumeric() || "_:".contains(c);
            let name = &form[form[..at].trim_end_matches(word).len()..at];
            let argument = form[at + 1..].starts_with('"').then_some(at + 1)?;
            let (text, end) = parser::read_name(form, argument)?;
            let folded = match name {
                "lower" => text.to_lowercase(),
                "upper" => text.to_uppercase(),
                _ => return None,
            };
            (form[end..].starts_with(')')
                && folded != text
                && !parser::field_like_identifier(&text))
            .then(|| {
                format!(
                    " {name}({}) reads a field of that name. For the text, write {}.",
                    quote(&text),
                    quote(&folded)
                )
            })
        })
        .unwrap_or_default()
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

/// How many bytes `10MB`, `1.5 GiB` without the space or `5k` is.
fn size(text: &str) -> Option<String> {
    let unit = text.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    let number: f64 = text[..text.len() - unit.len()].parse().ok()?;
    let unit = unit.to_ascii_lowercase();
    let mut letters = unit.chars();
    let power = "kmgt".find(letters.next()?)?;
    let base: f64 = match letters.as_str() {
        "" | "b" => 1000.0,
        "ib" => 1024.0,
        _ => return None,
    };
    let bytes = number * base.powi(i32::try_from(power).ok()? + 1);
    (!plan::duration(text)).then(|| format!("{bytes:.0}"))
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
        Value::Word(word) => plan::duration_millis(word.strip_prefix('-')?),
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

/// The argument that takes the aggregates of `groupBy()`, `stats()` and the like.
fn aggregate_argument(spec: &Function) -> Option<&'static str> {
    let (name, _) = spec.arguments.iter().find(|(_, kind)| *kind == "g")?;
    Some(name)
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

/// The grouping call that comes first, with the other calls behind the ones in its `function=`.
fn with_functions(calls: &[String]) -> Option<String> {
    let (first, others) = calls.split_first()?;
    let (name, arguments) = first.strip_suffix(')')?.split_once('(')?;
    let name = catalog::function(name)?.name;
    if !matches!(name, "groupBy" | "bucket" | "timeChart") {
        return None;
    }
    let mut functions = Vec::new();
    let mut arguments = parts(arguments);
    arguments.retain(|part| match part.split_once('=') {
        Some((name, value)) if name.trim() == "function" => {
            let list = value.trim().strip_prefix('[');
            functions.push(list.and_then(|v| v.strip_suffix(']')).unwrap_or(value));
            false
        }
        _ => true,
    });
    functions.extend(others.iter().map(String::as_str));
    let list = functions.join(", ");
    let list = match functions.len() {
        1 => format!("function={list}"),
        _ => format!("function=[{list}]"),
    };
    arguments.push(&list);
    Some(format!("{name}({})", arguments.join(", ")))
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
        .replace(QUOTE_COMMAND, "")
}

/// The message for a stage behind an aggregate that searches text. `advice` is what the parser says
/// about its words, and `fields` are the fields that the aggregate left.
pub(super) fn late_text(
    input: &str,
    range: Range<usize>,
    advice: &str,
    fields: Option<&BTreeSet<String>>,
) -> Option<(String, bool)> {
    let stage = input.get(range.clone())?;
    let follows = |own: &String| passes(&format!("count() | {own}"));
    let Some(mut own) = command(stage).filter(follows) else {
        let advice = without_quotes(advice);
        return (!advice.is_empty()).then(|| {
            (
                format!("A text search cannot follow an aggregate. {advice}"),
                true,
            )
        });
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
    if !replacement_ready(input, range, &own) {
        return if let Some((name, _)) = own.split_once('(') {
            Some((
                format!(
                    "A text search cannot follow an aggregate. Use {name}() with the available fields and a free output name if it writes a field."
                ),
                false,
            ))
        } else {
            Some(("A text search cannot follow an aggregate. Filter on a field that survived the aggregate.".into(), false))
        };
    }
    Some((
        format!(
            "{word} is searched as text, and a text search cannot follow an aggregate. Write {own}."
        ),
        false,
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
    /// The end of what was read.
    end: usize,
    stage: usize,
    /// Where the stage and its last terms start, in order.
    starts: Vec<usize>,
    call: Range<usize>,
}

pub(super) fn comparison_placement(
    input: &str,
    stage: usize,
    range: Range<usize>,
    call: &str,
) -> String {
    let reader = Reader::at(input, &(stage..range.end), range.end);
    sentence(&reader.write_step(&range, call))
}

impl<'a> Reader<'a> {
    fn stopped(input: &'a str, stop: &Stop) -> Self {
        let mut starts = vec![stop.stage];
        let recent = stop.terms.len().saturating_sub(TERMS);
        starts.extend(stop.terms[recent..].iter().filter(|at| **at > stop.stage));
        Self {
            input,
            pos: stop.pos,
            end: stop.end,
            stage: stop.stage,
            starts,
            call: stop.call.clone(),
        }
    }
    fn at(input: &'a str, stage: &Range<usize>, pos: usize) -> Self {
        Self {
            input,
            pos,
            end: input.get(..pos).unwrap_or_default().trim_end().len(),
            stage: stage.start,
            starts: vec![pos],
            call: 0..0,
        }
    }
    fn unread(&self) -> Option<Advice> {
        self.placeholder()
            .or_else(|| self.count_conjunction())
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
    fn colon_filter(&self) -> Option<Advice> {
        self.starts.iter().rev().find_map(|&start| {
            let filter_scope::ColonFilter {
                range,
                form,
                inline,
            } = filter_scope::colon_filter(self.input, start)?;
            let scope = filter_scope::surrounding_filter(self.input, self.stage, range.clone());
            let (form, is_step) = match inline {
                Some(inline)
                    if scope.as_ref().is_some_and(|scope| {
                        !filter_scope::colon_list_can_be_stage(self.input, self.stage, &scope.range)
                    }) =>
                {
                    (inline, false)
                }
                Some(_) => (form, true),
                None => (form, false),
            };
            if range.end < self.pos || !passes(&form) {
                return None;
            }
            let repair = if is_step {
                sentence(&self.write_step(&range, &form))
            } else if let Some(form) = self.scoped_form(range.clone(), form) {
                format!("Write {form}.")
            } else {
                "Use a field comparison. The negation applies to the whole group.".into()
            };
            Some(self.filter_advice(
                range,
                format!("A colon is not a field comparison. {repair}"),
            ))
        })
    }
    fn count_conjunction(&self) -> Option<Advice> {
        let source = self.rest(self.stage);
        let bounded = source.get(..source.floor_char_boundary(source.len().min(LONGEST)))?;
        for (open, ch) in structure(bounded) {
            if ch != '(' || self.stage + open >= self.pos {
                continue;
            }
            let range = self.name_before(self.stage + open);
            if !matches!(
                normalized_name(self.text(range.clone())).as_str(),
                "count" | "countif"
            ) {
                continue;
            }
            let nested = range.start != self.stage;
            let arguments = bounded.get(open + 1..)?;
            let mut depth = 0_usize;
            let end = structure(arguments).find_map(|(at, c)| match c {
                '(' | '{' | '[' => {
                    depth += 1;
                    None
                }
                ')' if depth == 0 => Some(at),
                ')' | '}' | ']' => {
                    depth = depth.saturating_sub(1);
                    None
                }
                _ => None,
            })?;
            let parts = parts(&arguments[..end]);
            let (condition, output) = match parts.as_slice() {
                [condition] => (*condition, ""),
                [condition, output] if output.starts_with("as=") => (*condition, *output),
                _ => continue,
            };
            let pipeline = parser::read_query(condition)?;
            let [Step::Filter(Filter::And(clauses))] = pipeline.steps.as_slice() else {
                continue;
            };
            if !clauses
                .iter()
                .all(|part| matches!(part, Filter::Compare { .. }))
            {
                continue;
            }
            let comparisons = condition.split_whitespace().collect::<Vec<_>>();
            let filter = if !condition.contains('"') {
                comparisons
                    .into_iter()
                    .filter(|word| !word.eq_ignore_ascii_case("and"))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                condition.to_owned()
            };
            let message = conditional_pipeline(
                format!("{filter} | count({output})"),
                nested,
                None,
                "To count matching events",
            )?;
            return Some((range.start..self.stage + open + end + 2, message));
        }
        None
    }
    /// The text in `range`. A form that is not the expected one can end before it starts.
    fn text(&self, range: Range<usize>) -> &'a str {
        self.input.get(range).unwrap_or_default()
    }
    fn rest(&self, at: usize) -> &'a str {
        self.input.get(at..).unwrap_or_default()
    }
    /// The first byte from `at` that is neither space nor comment.
    fn skip(&self, at: usize) -> usize {
        let mut rest = self.rest(at).trim_start();
        while let Some(length) = comment(rest) {
            rest = rest[length..].trim_start();
        }
        self.input.len() - rest.len()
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
        let Some(scope) = filter_scope::surrounding_filter(self.input, self.stage, range.clone())
        else {
            let name = cql.split_once('(').map_or_else(
                || "a field comparison".into(),
                |(name, _)| format!("{}()", name.trim_start_matches('!')),
            );
            return format!(
                "use {name} for this condition. The negation applies to the whole group."
            );
        };
        let negative;
        let cql = if scope.negated {
            let Some(form) = filter_scope::negate_filter(cql) else {
                return "use a filter that preserves the negation.".into();
            };
            negative = form;
            &negative
        } else {
            cql
        };
        let wrapped = scope.range.end > range.end;
        let range = &scope.range;
        let before = self.text(self.stage..range.start).trim_end();
        let after = self.rest(self.skip(range.end));
        let last = before.rsplit([' ', '\t', '\n', '(']).next();
        if last.is_some_and(|word| word.eq_ignore_ascii_case("or"))
            || self.is_word(self.skip(range.end), "or")
        {
            format!(
                "write a branch of case for each, as in case {{ a=1; {} }}.",
                cql.trim_start_matches(SUCH)
            )
        } else if !wrapped
            && (matches!(before, "" | "!") || before.eq_ignore_ascii_case("not"))
            && (after.is_empty() || after.starts_with(['|', '}', ';']))
        {
            format!("write {cql}.")
        } else {
            format!("write {cql}{OWN_STEP}")
        }
    }
    fn filter_advice(&self, range: Range<usize>, message: String) -> Advice {
        let scope = filter_scope::surrounding_filter(self.input, self.stage, range.clone());
        (scope.map_or(range, |scope| scope.range), message)
    }
    fn scoped_form(&self, range: Range<usize>, form: String) -> Option<String> {
        let scope = filter_scope::surrounding_filter(self.input, self.stage, range)?;
        if scope.negated {
            filter_scope::negate_filter(&form)
        } else {
            Some(form)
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
        } else if written.ends_with('~') {
            return None;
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
        let left = match &c.left_value {
            Value::String(name) if field(name) != *name => Some(field_operand(name)),
            value => self.operand(&c.left, value),
        };
        let right = self.operand(&c.right, &c.right_value);
        let own = left
            .zip(right)
            .map(|(left, right)| format!("test({left} {} {right})", c.sign))
            .unwrap_or_default();
        let note = folded_text_note(&own);
        self.write_step(&(c.left.start..c.right.end), &passing(own, general)) + &note
    }
    fn comparison(&self) -> Option<Advice> {
        self.starts.iter().find_map(|start| {
            // The term behind a negation has a start of its own.
            if self.is_word(*start, "not") || self.rest(*start).starts_with('!') {
                return None;
            }
            if let Some((range, message)) =
                predicate_edit(self.input, self.stage, *start, &self.starts)
                && range.contains(&self.pos)
            {
                return Some((range, message));
            }
            let c = self.compare(*start)?;
            let (end, message) = self
                .range(&c)
                .or_else(|| Some((c.right.end, self.compared(&c)?)))?;
            (*start..end)
                .contains(&self.pos)
                .then(|| self.filter_advice(*start..end, message))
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
        let cql = passing(
            self.scoped_form(c.left.start..end, own)?,
            "(bytes>5 bytes<10)",
        );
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
                let form = presence_filter(name, c.filter == "=");
                let replacement = self
                    .scoped_form(range.clone(), form.clone())
                    .unwrap_or(form);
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
        if let Some((_, message)) =
            predicate_edit(self.input, self.stage, c.left.start, &self.starts)
        {
            return Some(message);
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
                let Some(cql) =
                    self.scoped_form(range.clone(), format!("{left}{}{right}", c.filter))
                else {
                    return Some("Use a field comparison or test(). The negation applies to the whole group.".into());
                };
                let cql = passing(cql, "user=\"bob\"");
                let test = self.test(c, "test(a == b)");
                Some(format!(
                    "{FIXED} For the text {right}, write {cql}. For another field, {test}"
                ))
            }
            Value::Word(word) if let Some(bytes) = size(word) => {
                let cql = passing(format!("{left}{}{bytes}", c.filter), "bytes>10000000");
                Some(format!(
                    "{FIXED} A number takes no unit of size. If {left} counts bytes, write {cql}."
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
                let cql = passing(
                    self.scoped_form(range, format!("{left}{}{right}", c.filter))?,
                    "user=\"bob\"",
                );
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
    fn count_in_self_join(&self, call: &Call, c: &Comparison) -> Option<String> {
        if call.name != "count" || !call.args.is_empty() || !short(self.input) {
            return None;
        }
        let mut braces = Vec::new();
        for (at, ch) in structure(self.text(0..self.stage)) {
            match ch {
                '(' | '[' | '{' => braces.push((at, ch)),
                ')' | ']' | '}' => {
                    braces.pop();
                }
                _ => {}
            }
        }
        let function = braces.iter().rev().find_map(|&(at, ch)| {
            let range = self.name_before(at);
            (ch == '(' && matches!(self.text(range.clone()), "selfJoin" | "selfJoinFilter"))
                .then_some(range)
        })?;
        let (_, editable) = self.edited(&function, c.left.start..c.right.end, "*")?;
        let pipeline = parser::read_query(&editable)?;
        let [Step::Call(outer)] = pipeline.steps.as_slice() else {
            return None;
        };
        let resolved = catalog::resolve(outer)?;
        let keys = resolved
            .arguments
            .get("field")?
            .items()
            .iter()
            .map(|item| catalog::static_field_name(item).map(field))
            .collect::<Option<Vec<_>>>()?;
        let key = match keys.as_slice() {
            [key] => key.clone(),
            [] => return None,
            _ => format!("[{}]", keys.join(", ")),
        };
        let compared = self.text(c.right.clone());
        let form = format!("groupBy({key}, limit=max) | _count{}{compared}", c.filter);
        passes(&form).then_some(format!(
            "where= takes event filters. To count by the join key and filter the count, write {form}."
        ))
    }

    /// `count() > 5`: the result exists only in the next step.
    fn aggregate_result(&self, call: &Call, c: &Comparison) -> String {
        if let Some(message) = self.count_in_self_join(call, c) {
            return message;
        }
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
            let cql = passing(
                self.scoped_form(name.start..searched.end, own)?,
                "user=\"*x*\"",
            );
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
        Some(self.filter_advice(range, format!("CQL has no in operator. {message}")))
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
            let Some(own) = self.scoped_form(range.clone(), own) else {
                return Some(
                    "Use two comparisons for a range. The negation applies to the whole group."
                        .into(),
                );
            };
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
            Some(self.filter_advice(
                range,
                format!("A filter compares a field with one value. {message}"),
            ))
        })
    }
    fn list_operator(&self, name: Range<usize>) -> Option<Advice> {
        let at = self.skip(name.end);
        let (negated, operator_start) = if self.is_word(at, "not") {
            (true, self.skip(at + 3))
        } else if self.rest(at).starts_with('!') {
            (true, self.skip(at + 1))
        } else {
            (false, at)
        };
        let operator = self
            .rest(operator_start)
            .split(|ch: char| ch.is_whitespace() || "([)".contains(ch))
            .next()?;
        let open = self.skip(operator_start + operator.len());
        let field = self.text(name.clone());
        let op = operator.to_ascii_lowercase();
        if op == "like" && negated {
            let (value, end) = parser::read_value(self.input, open)?;
            let range = name.start..end;
            let form = self.scoped_form(
                range.clone(),
                format!("not {field} like {}", value.render()),
            )?;
            return passes(&form).then(|| {
                self.filter_advice(
                    range,
                    format!("Put the negation before the field. Write {form}."),
                )
            });
        }
        if !matches!(op.as_str(), "in~" | "has_any" | "has_all")
            || !self.rest(open).starts_with(['(', '['])
        {
            return None;
        }
        let close = self.closing(open)?;
        let range = name.start..close + 1;
        let values = list_values(self.text(open + 1..close))?;
        let cql = if op == "in~" {
            let not = if negated { "!" } else { "" };
            let list = Value::Array(values).render();
            let call = format!("{not}in({field}, values={list}, ignoreCase=true)");
            if !passes(&call) {
                return None;
            }
            sentence(&self.write_step(&range, &call))
        } else {
            let parts = values
                .iter()
                .map(|value| {
                    let text = value.text()?;
                    let boundary = |c: Option<char>| {
                        if c.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                            r"\b"
                        } else {
                            ""
                        }
                    };
                    let (start, end) =
                        (boundary(text.chars().next()), boundary(text.chars().last()));
                    let pattern = filter_scope::escaped_regex_text(text);
                    Some(format!("{field}=/{start}{pattern}{end}/i"))
                })
                .collect::<Option<Vec<_>>>()?;
            let join = if op == "has_any" { " or " } else { " " };
            let form = format!("({})", parts.join(join));
            let form = if negated { format!("not {form}") } else { form };
            match self.scoped_form(range.clone(), form) {
                Some(form) if passes(&form) => format!("Write {form}."),
                _ => "Use regex comparisons for these terms. The negation applies to the whole group.".into(),
            }
        };
        Some(self.filter_advice(range, format!("CQL has no {operator} operator. {cql}")))
    }
    /// `port=80,443`
    fn comma_list(&self) -> Option<Advice> {
        let start = *self.starts.last()?;
        let (name, sign, value) = self.filter(start)?;
        if value.end != self.end || !matches!(sign, "=" | "!=") {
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
        let form = command(stage)?;
        let range = self.stage..self.stage + stage.len();
        let mut message = if replacement_ready(self.input, range.clone(), &form) {
            format!("A step is a function call. Write {form}.")
        } else {
            let function = form.split_once('(')?.0;
            format!("Use {function}() with the fields that are available here.")
        };
        add_example(stage, &mut message);
        Some((range, message))
    }
    /// `lookup a, b`
    fn command_word(&self) -> Option<Advice> {
        let word = self.word(self.stage);
        let end = self.stage + word.len();
        let next = self.skip(end);
        let hint = parser::bare_command_word_hint(word)
            .filter(|_| next > end && !self.rest(next).starts_with([':', '=', '!', '<', '>']))?;
        let hint = without_quotes(hint);
        let mut message = format!("{word} is not a query-language command here.{hint}");
        add_example(word, &mut message);
        Some((self.stage..end, message))
    }
    /// `eval x := 5`, `eval(x := 5)`, `let x = a / 2`
    fn eval(&self) -> Option<Advice> {
        let word = self.word(self.stage);
        let known = ["let", "var", "const", "eval", "extend", "set"];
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
        if let Some((function, argument)) = self.enclosing()
            && argument == name.start
            && let Some(spec) = catalog::function(self.text(function.clone()))
            && let Some(aggregates) = aggregate_argument(spec)
            && let Some((Value::Call(call), _)) = parser::read_expression(value, 0, 9)
            && aggregate(&call.name).is_some()
        {
            let named = named(value, target)?;
            let (range, own) =
                self.edited(&function, name.start..end, &format!("{aggregates}={named}"))?;
            let cql = passing(own, "groupBy(user, function=count(as=n))");
            return Some((range, format!("{OUTPUT_NAME} Write {cql}.")));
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
        let end = self.end;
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
        let (exponent, next_end) = parser::read_expression(self.input, next, 9)?;
        let (base, next) = (self.text(start..base), self.text(next..next_end));
        // A longer calculation has an order that the text alone does not show.
        let own = |own: String| if bare_field(base) { own } else { String::new() };
        let message = if sign == "." {
            let own = own(format!("format(\"%s%s\", field=[{base}, {next}])"));
            let cql = passing(own, "format(\"%s%s\", field=[a, b])");
            format!("A dot does not join text. Write {cql}.")
        } else {
            let (base, _) = parser::read_expression(base, 0, 0)?;
            let assigned = assigned_field(self.input, self.stage, start, next_end);
            let repair = power_operator(self.input, &base, &exponent, assigned);
            format!("CQL has no {sign} operator. {repair}")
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
        let end = self.end;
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
        let (names, end) = self.names(by)?;
        let function = match name {
            Some(name) => named(text, self.text(name))?,
            None => text.into(),
        };
        let own = format!("groupBy([{names}], function={function})");
        let cql = passing(own, "groupBy(user, function=count())");
        Some((
            call.start..end,
            format!("CQL groups with groupBy(). Write {cql}."),
        ))
    }
    /// The names from `start` on with commas between them, and their end.
    fn names(&self, start: usize) -> Option<(String, usize)> {
        let mut names = vec![self.name(self.skip(start))?];
        while let end = self.skip(names.last()?.end)
            && self.rest(end).starts_with(',')
        {
            names.push(self.name(self.skip(end + 1))?);
        }
        let end = names.last()?.end;
        let names: Vec<_> = names.into_iter().map(|name| self.text(name)).collect();
        Some((names.join(", "), end))
    }
    /// The aggregate at `start`, with the name in `n := count()` as its argument, and its end.
    fn aggregate(&self, start: usize) -> Option<(String, usize)> {
        let (end, comparison) = self.step(start)?;
        let name = self.name(start)?;
        let sign = self.skip(name.end);
        let call = match self.rest(sign).starts_with(":=") {
            true => named(self.text(self.skip(sign + 2)..end), self.text(name))?,
            false => self.text(start..end).into(),
        };
        aggregate(call.split('(').next()?)?;
        (!comparison).then_some((call, end))
    }
    /// Aggregates with only `sign` between them: `count(), sum(bytes) by host`,
    /// `groupBy(host), sum(bytes)`, `function={count(), sum(bytes)}`.
    fn side_by_side(&self, start: usize, sign: &str) -> Option<Advice> {
        let single = |call: &String| {
            parser::read_expression(call, 0, 9)
                .is_some_and(|(call, _)| super::validate::single_aggregate(&call))
        };
        let (first, mut end) = self.aggregate(start)?;
        let mut calls = vec![first];
        while let next = self.skip(end)
            && self.rest(next).starts_with(sign)
            && let Some((call, call_end)) = self.aggregate(self.skip(next + sign.len()))
        {
            calls.push(call);
            end = call_end;
        }
        if calls.len() == 1 || !calls[1..].iter().all(single) {
            return None;
        }
        let list = format!("[{}]", calls.join(", "));
        let mut range = start..end;
        let mut next = self.skip(end);
        let mut step = format!("stats(function={list})");
        let brace = self.text(0..start).trim_end().strip_suffix('{');
        let (fact, general) = if !single(&calls[0]) {
            step = with_functions(&calls)?;
            (
                "groupBy(), bucket() and timeChart() take aggregates in function=.",
                "groupBy(user, function=[count(as=n), sum(a, as=total)])",
            )
        } else if self.is_word(next, "by") {
            let (names, names_end) = self.names(next + 2)?;
            range.end = names_end;
            next = self.skip(names_end);
            step = format!("groupBy([{names}], function={list})");
            (
                "CQL groups with groupBy().",
                "groupBy(user, function=[count(as=n), sum(a, as=total)])",
            )
        } else if let Some(before) = brace
            && before.trim_end().ends_with(['=', '(', ','])
            && self.rest(next).starts_with('}')
        {
            let cql = if ready(&step) {
                &list
            } else {
                "[count(as=n), sum(a, as=total)]"
            };
            let message = format!("A list of functions stands in brackets. Write {cql}.");
            return Some((before.len()..next + 1, message));
        } else {
            (
                "Aggregates over the same events stand in one list.",
                "stats(function=[count(as=n), sum(a, as=total)])",
            )
        };
        let rest = self.rest(next);
        let cql = if (rest.is_empty() || rest.starts_with(['|', '}'])) && ready(&step) {
            step
        } else {
            format!("{SUCH}{general}")
        };
        Some((range, format!("{fact} Write {cql}.")))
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
        if left_end != self.end {
            return None;
        }
        let mut left = self.text(start..left_end).to_owned();
        let right = self.text(next..right_end);
        // let x = 5; y=6
        if self.is_word(self.stage, "let") && start > self.stage {
            left = left.replacen('=', ":=", 1);
        } else if left_filter && right_filter && sign == ',' {
            let equality = |at| {
                let (name, sign, _) = self.filter(at)?;
                (sign == "=").then(|| self.text(name))
            };
            let how = if equality(start).is_some() && equality(start) == equality(next) {
                let cql = example(format!("{left} or {right}"), "user=\"bob\" or user=\"eve\"");
                format!("For either value, write or, as in {cql}.")
            } else {
                let cql = example(format!("{left} {right}"), "user=\"bob\" host=\"x\"");
                format!("Write a space or and, as in {cql}.")
            };
            return Some((
                range,
                format!("A comma does not stand between filters. {how}"),
            ));
        }
        let fact = format!("A {name} does not stand between steps.");
        if let Some((range, advice)) = self.side_by_side(start, self.text(range.clone())) {
            return Some((range, format!("{fact} {advice}")));
        }
        let piped = Some(format!("{left} | {right}")).filter(|own| ready(own));
        let cql = piped.as_deref().unwrap_or("x := 5 | y := 6");
        Some((range, format!("{fact} Write a pipe, as in {cql}.")))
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
        let end = self.end;
        let (next, _) = self.step(self.pos)?;
        // The platform can read another name in front of a parenthesis as text.
        let name = self.text(self.stage..end).split('(').next()?;
        let known = name.contains(":=") || catalog::function(name).is_some();
        if !known || self.enclosing().is_some() {
            return None;
        }
        let (step, following) = (self.text(self.stage..end), self.text(self.pos..next));
        let (range, advice) = self.side_by_side(self.stage, "").unwrap_or_else(|| {
            let piped = Some(format!("{step} | {following}")).filter(|own| ready(own));
            let cql = piped.as_deref().unwrap_or("count(as=n) | n>5");
            let advice = format!("Write a pipe between the two, as in {cql}.");
            (self.pos..next, advice)
        });
        let mut message = format!("A step ends before this. {advice}");
        if self.text(end..self.pos).contains('\n') {
            message += " Check two separate queries one at a time.";
        }
        Some((range, message))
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
    fn parenthesized_where_call(&self, range: Range<usize>, step: &Step) -> Option<Advice> {
        let scope = filter_scope::surrounding_filter(self.input, self.stage, range)?;
        let prefix = self.text(self.stage..scope.range.start).trim_end();
        let (before, word) = prefix.rsplit_once(char::is_whitespace)?;
        if !["where", "having"]
            .iter()
            .any(|keyword| word.eq_ignore_ascii_case(keyword))
        {
            return None;
        }
        let before = before.trim_end();
        let pipeline = parser::read_query(before)?;
        let [Step::Filter(filter)] = pipeline.steps.as_slice() else {
            return None;
        };
        let last = match filter {
            Filter::And(parts) => parts.last()?,
            filter => filter,
        };
        if !matches!(last, Filter::Compare { .. }) && !before.ends_with(')') {
            return None;
        }
        let filter_call = |call: &Call| {
            catalog::resolve(call).is_some_and(|resolved| {
                resolved.function.resolved_effect(&resolved.arguments) == Effect::Filter
            })
        };
        let form = match step {
            Step::Call(call) | Step::Filter(Filter::Call(call)) if filter_call(call) => {
                call.render()
            }
            Step::Filter(Filter::Not(inner)) if matches!(inner.as_ref(), Filter::Call(call) if filter_call(call)) =>
            {
                format!("!{}", inner.render())
            }
            Step::Filter(filter) if !scope.negated => composition_pipeline(filter)?.0,
            _ => return None,
        };
        let form = if scope.negated {
            filter_scope::negate_filter(&form)?
        } else {
            form
        };
        let range = self.stage + prefix.len() - word.len()..scope.range.end;
        let form = format!("| {form}");
        let mut message = format!("Leave out {word} and use the condition as a pipeline step.");
        if checked_filter_edit(self.input, range.clone(), &form) {
            message.push_str(&format!(" Write {form}."));
        }
        Some((range, message))
    }

    fn parenthesized_call(&self) -> Option<Advice> {
        let end = self.end;
        if !self.rest(self.skip(end)).starts_with(['|', ';', '}'])
            && self.skip(end) != self.input.len()
        {
            return None;
        }
        self.starts.iter().find_map(|&start| {
            let inside = self
                .input
                .get(start..end)?
                .strip_prefix('(')?
                .strip_suffix(')')?;
            let pipeline = parser::read_query(inside)?;
            let [step] = pipeline.steps.as_slice() else {
                return None;
            };
            if let Some(advice) = self.parenthesized_where_call(start..end, step) {
                return Some(advice);
            }
            if let Step::Call(call) | Step::Filter(Filter::Call(call)) = step {
                let range = start + 1 + call.start..start + 1 + call.end;
                if filter_scope::foreign_predicate(&call.name) {
                    let site = names::FunctionSite {
                        query: inside,
                        stage: None,
                        assigned: None,
                        scalar: false,
                        nested: false,
                    };
                    let mut message = names::unknown(&site, call);
                    filter_scope::predicate_message(
                        self.input,
                        self.stage,
                        range.clone(),
                        call,
                        &mut message,
                    );
                    return Some(self.filter_advice(range, message.trim().to_owned()));
                }
                if catalog::resolve(call).is_some_and(|call| {
                    call.function.resolved_effect(&call.arguments) == Effect::Filter
                }) && filter_scope::surrounding_filter(self.input, self.stage, range.clone())
                    .is_some_and(|scope| scope.range.start < start)
                {
                    let message = self.write_step(&range, &call.render());
                    return Some(self.filter_advice(
                        range,
                        format!(
                            "Call a filter function in its own step. {}",
                            sentence(&message)
                        ),
                    ));
                }
            }
            let (cql, why) = match step {
                Step::Filter(filter) if filter.has_call() => composition_pipeline(filter)?,
                Step::Call(call) => (call.render(), "Call a function in its own step.".into()),
                _ => return None,
            };
            let before = self.text(self.stage..start).trim_end();
            let cql = if before.is_empty() {
                cql
            } else {
                let before = before
                    .rsplit_once(char::is_whitespace)
                    .filter(|(_, word)| word.eq_ignore_ascii_case("and"))
                    .map_or(before, |(prefix, _)| prefix);
                let pipeline = parser::read_query(before)?;
                let [Step::Filter(prefix)] = pipeline.steps.as_slice() else {
                    return None;
                };
                if prefix.has_call() {
                    return None;
                }
                format!("{} | {cql}", prefix.render())
            };
            passes(&cql).then(|| (self.stage..end, format!("{why} Write {cql}.")))
        })
    }

    /// In `host=web? user=x`, user would be the name of a parameter.
    fn question_mark(&self) -> Option<Advice> {
        let name = self.text(0..self.pos).trim_end_matches(parameter_name_char);
        let mark = name.trim_end().strip_suffix('?')?.len();
        (mark + 1 < name.len() && self.rest(self.pos).starts_with('='))
            .then(|| (mark..mark + 1, parser::QUESTION_MARK.into()))
    }

    fn quoted_regex(&self) -> Option<Advice> {
        self.starts.iter().rev().find_map(|&start| {
            let value = if self.rest(start).starts_with('"') {
                start
            } else {
                let name = self.name(start)?;
                let after = self.skip(name.end);
                let op = ["!=", "="]
                    .into_iter()
                    .find(|op| self.rest(after).starts_with(op))?;
                self.skip(after + op.len())
            };
            if !self.rest(value).starts_with('"') {
                return None;
            }
            let (Pattern::Text(pattern), close) = parser::read_value(self.input, value)? else {
                return None;
            };
            if close > self.pos {
                return None;
            }
            let suffix = self.rest(close).strip_prefix('/')?;
            let flag_len = suffix.bytes().take_while(u8::is_ascii_alphabetic).count();
            let (flags, after) = suffix.split_at(flag_len);
            if flags.is_empty()
                || !parser::valid_literal_regex_flags(flags)
                || !after.starts_with(|c: char| c.is_whitespace() || "|;)}".contains(c))
                    && !after.is_empty()
            {
                return None;
            }
            let pattern = pattern
                .strip_prefix('*')
                .and_then(|s| s.strip_suffix('*'))
                .unwrap_or(&pattern);
            if pattern.is_empty() {
                return None;
            }
            let regex = format!(
                "/{}/{flags}",
                escape_regex_delimiter(&pattern.replace('\\', "\\\\"))
            );
            passes(&regex).then(|| {
                (
                    value..close + 1 + flag_len,
                    format!("Regex flags follow the closing slash. Write {regex}."),
                )
            })
        })
    }
    /// `bytes / 1024 > 10`, `path=/usr/bin/bash`
    fn slash(&self, line_break: bool) -> Option<Advice> {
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
            let regex = parser::read_value(self.input, value);
            if line_break && regex.is_none() {
                return None;
            }
            let (range, message) = path(self.input, name?, literal_path_sign(sign), value)?;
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
            .text(argument..self.end)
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

pub(super) fn filter_composition(filter: &Filter) -> Option<String> {
    let (cql, why) = composition_pipeline(filter)?;
    passes(&cql).then(|| format!("{why} Write {cql}."))
}

pub(super) fn composition_pipeline(filter: &Filter) -> Option<(String, String)> {
    let (terms, separator, problem) = match filter {
        Filter::And(terms) => (terms, " | ", "Function calls each need a pipeline step."),
        Filter::Or(terms) => (terms, "; ", "OR cannot combine function calls."),
        _ => return None,
    };
    let is_or = matches!(filter, Filter::Or(_));
    let mut stages = Vec::new();
    let mut transform = None;
    for (index, term) in terms.iter().enumerate() {
        if let Filter::Call(call) = term {
            let resolved = catalog::resolve(call)?;
            if resolved.function.resolved_effect(&resolved.arguments) != Effect::Filter {
                let effect = resolved.function.effect;
                if is_or
                    || !(effect == Effect::Transform
                        || effect == Effect::Aggregate && index + 1 == terms.len())
                {
                    return None;
                }
                transform = Some((resolved.function.name, index == 0));
            }
        } else if !is_or && matches!(term, Filter::Or(_)) && term.has_call() {
            stages.push(composition_pipeline(term)?.0);
            continue;
        } else if term.has_call()
            && !matches!(term, Filter::Not(inner) if matches!(inner.as_ref(), Filter::Call(_)))
        {
            return None;
        }
        stages.push(term.render());
    }
    let cql = stages.join(separator);
    let cql = if is_or {
        format!("case {{ {cql} }}")
    } else {
        cql
    };
    let why = match transform {
        Some((name, first)) => {
            let side = if first { "after" } else { "before" };
            format!("{name}() is a pipeline step. Put a | {side} {name}().")
        }
        None => problem.into(),
    };
    Some((cql, why))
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
pub(super) fn unnamed_arguments(
    spec: &Function,
    call: &Call,
    has_form: bool,
    typed: bool,
) -> (String, bool) {
    let allowed = match spec.positional {
        [] => format!("Every argument of {}() needs its name.", spec.name),
        names => format!(
            "In {}(), only {} can stand without a name.",
            spec.name,
            names.join(" and ")
        ),
    };
    if has_form {
        return (allowed, false);
    }
    let mut unnamed = call.args.iter().filter(|arg| arg.name.is_none());
    if spec.name == "round" && unnamed.next().is_some_and(|arg| calculated(&arg.value)) {
        let form = r#"x := a / b | x := format("%.2f", field=x)"#;
        let message = format!(
            "round() gives a whole number. For decimal places, write a form such as {form}."
        );
        return (message, true);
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
        let message = if typed {
            format!("{allowed} Pass {name} as one array in a typed plan.")
        } else {
            format!("{allowed} Pass {name} as one bracketed list.")
        };
        return (message, false);
    }
    (allowed + &other_arguments(spec), false)
}

pub(super) fn other_arguments(spec: &Function) -> String {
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
    if !quoted && plan::duration(value) {
        let mut names = spec.arguments.iter().filter(|(name, _)| {
            matches!(*name, "maxpause" | "maxduration") && !given.contains(name)
        });
        return Some(match (names.next(), names.next()) {
            (Some((name, _)), None) => ListOption::Named(name),
            _ => ListOption::Unassignable,
        });
    }
    let rules = catalog::parameter_rules(spec.name);
    if spec.name == "sort" && value == "any" && !given.contains("type") {
        let rule = rules.iter().find(|rule| rule.name == "type")?;
        return Some(ListOption::UnsupportedSortType(&rule.choices));
    }
    let mut choices = rules.iter().filter(|rule| {
        !given.contains(rule.name.as_str())
            && (rule.choices.iter().any(|choice| choice == value)
                // A single letter is more likely a short field name than an order.
                || rule.name == "order" && value.len() >= 3 && order_spelling(value))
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
        _ => return None,
    };
    Some(format!(" Write {}.", passing(own, general)))
}

// The replacement name also accounts for a required argument the original call omitted.
pub(super) fn argument_repair(
    spec: &Function,
    query: &str,
    call: &Call,
    name: &str,
    stage: Option<(usize, usize)>,
) -> Option<(String, Vec<&'static str>)> {
    let mut corrected = call.clone();
    remove_implicit_alias(query, &mut corrected);
    let outputs = move_output_names(spec, &mut corrected);
    if matches!(spec.name, "if" | "test") {
        let i = corrected
            .args
            .iter()
            .position(|a| a.name.as_deref() == Some(name))?;
        let arg = &mut corrected.args[i];
        let wildcard = spec.name == "if"
            && matches!(&arg.value, Value::String(pattern) if pattern.contains('*'));
        let condition = if wildcard {
            format!(
                "wildcard(field={}, pattern={})",
                field(name),
                arg.value.render()
            )
        } else {
            format!("{} == {}", field(name), arg.value.render())
        };
        arg.name = None;
        arg.value = Value::Word(condition);
        if spec.name == "if"
            && i == 0
            && corrected.args.len() == 3
            && corrected.args[1..].iter().all(|a| a.name.is_none())
        {
            corrected.args[1].name = Some("then".into());
            corrected.args[2].name = Some("else".into());
        }
        if wildcard {
            return Some(if let Some(cql) = wildcard_case(query, stage, &corrected) {
                (
                    format!("To match a wildcard pattern, use a case step. Write {cql}."),
                    vec!["condition"],
                )
            } else {
                (r#"Use wildcard() in a case branch. For example, case { wildcard(field=path, pattern="*.txt") | result := 1; * | result := 0 }."#.into(), Vec::new())
            });
        }
        let cql = corrected.render();
        let rule = "To compare, write == instead of =.";
        if passes(&cql) {
            let argument = if spec.name == "if" {
                "condition"
            } else {
                "expression"
            };
            return Some((format!("{rule} Write {cql}."), vec![argument]));
        }
        let example = match spec.name {
            "if" => "if(a == 5, then=1, else=0)",
            _ => "test(a == 5)",
        };
        return Some((format!("{rule} For example, {example}."), Vec::new()));
    }
    let mut renames = Vec::new();
    let mut borrowed = false;
    for arg in &mut corrected.args {
        let Some(old) = arg.name.as_deref() else {
            continue;
        };
        if spec.argument_kind(old).is_some() {
            continue;
        }
        let next = match (spec.name, old) {
            ("join", "on") => "field",
            ("join", "type") => "mode",
            ("sort", "sort" | "direction") => "order",
            ("array:eval", "as") => "asArray",
            ("array:dedup" | "array:sort", "as") => {
                let spelling = arg.value.text()?;
                arg.value = Value::String(super::validate::suffixed_array_path(spelling)?);
                "asArray"
            }
            ("parseUri", "as") => {
                let prefix = arg.value.text()?;
                arg.value = Value::String(prefix.strip_suffix('.').unwrap_or(prefix).to_owned());
                "prefix"
            }
            ("correlate", "field") => "globalConstraints",
            ("match" | "matchAsArray", "rows") => "nrows",
            ("in" | "match" | "matchAsArray", "case") => {
                let Some(sensitive) = arg.value.boolean() else {
                    return Some((
                        "The argument is ignoreCase. Use true for case-insensitive matching."
                            .into(),
                        Vec::new(),
                    ));
                };
                arg.value = Value::Bool(!sensitive);
                "ignoreCase"
            }
            _ => {
                if let Some(next) = borrowed_argument(spec, old, &mut arg.value) {
                    borrowed = true;
                    next
                } else {
                    abbreviated_argument(spec, old)?
                }
            }
        };
        if spec.name == "correlate" && !matches!(arg.value, Value::Array(_)) {
            arg.value = Value::Array(vec![arg.value.clone()]);
        }
        renames.push((old.to_owned(), next, arg.value.render()));
        arg.name = Some(next.into());
    }
    let cql = corrected.render();
    let probe = |form: &str| {
        if borrowed || matches!(spec.name, "array:dedup" | "array:sort" | "parseUri") {
            ready(form)
        } else {
            passes(form)
        }
    };
    let assignment = stage
        .filter(|(_, end)| *end == call.end)
        .and_then(|(start, _)| query.get(start..call.start))
        .filter(|prefix| prefix.trim_end().ends_with(":="));
    let accepted = assignment
        .map_or_else(|| probe(&cql), |prefix| probe(&format!("{prefix}{cql}")))
        || spec.name == "match" && query.len() <= LONGEST && {
            query
                .get(..call.start)
                .zip(query.get(call.end..))
                .is_some_and(|(before, after)| probe(&format!("{before}{cql}{after}")))
        };
    if outputs > 0 {
        let general = if spec.name == "groupBy" {
            "groupBy(user, function=count(as=n))".into()
        } else {
            format!("{}(function=count(as=n))", spec.name)
        };
        let form = if accepted {
            cql
        } else {
            format!("{SUCH}{general}")
        };
        let repaired = renames.into_iter().map(|(_, name, _)| name);
        let target = aggregate_argument(spec)?;
        return Some((
            format!("{OUTPUT_NAME} Write {form}."),
            repaired.chain(vec![target; outputs]).collect(),
        ));
    }
    if !accepted {
        return None;
    }
    let message = match renames.as_slice() {
        [(old, next, value)] => format!(
            "{}() has no '{old}' argument. Write {next}={value} instead of {old}=.",
            spec.name
        ),
        [_, _, ..] => format!(
            "These arguments have other names in {}(). Write {cql}.",
            spec.name
        ),
        [] => return None,
    };
    Some((
        message,
        renames.into_iter().map(|(_, name, _)| name).collect(),
    ))
}

/// Moves the output names of `groupBy(user, n=count())` into the aggregates and counts them.
fn move_output_names(spec: &Function, call: &mut Call) -> usize {
    let Some(target) = aggregate_argument(spec) else {
        return 0;
    };
    let mut outputs = Vec::new();
    call.args.retain_mut(|arg| {
        let Some(name) = arg.name.as_deref() else {
            return true;
        };
        let Value::Call(aggregates) = &mut arg.value else {
            return true;
        };
        let known = catalog::function(&aggregates.name);
        if spec.argument_kind(name).is_some()
            || borrowed_argument(spec, name, &mut Value::Bool(true)) == Some(target)
            || known.is_some_and(|spec| spec.effect != Effect::Aggregate)
            || aggregates
                .args
                .iter()
                .any(|arg| arg.name.as_deref() == Some("as"))
        {
            return true;
        }
        aggregates.args.push(Arg {
            name: Some("as".into()),
            value: Value::Word(field(name)),
        });
        outputs.push(arg.value.clone());
        false
    });
    let count = outputs.len();
    let value = match count {
        0 => return 0,
        1 => outputs.remove(0),
        _ => Value::Array(outputs),
    };
    let name = (!spec.positional.contains(&target)).then(|| target.to_owned());
    call.args.push(Arg { name, value });
    count
}

fn normalized_name(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn borrowed_argument(spec: &Function, name: &str, value: &mut Value) -> Option<&'static str> {
    let name = normalized_name(name);
    let key = match (spec.name, name.as_str()) {
        ("correlate", "on" | "by" | "key" | "keys" | "join") => "globalConstraints",
        ("groupBy", "groupby") => "field",
        ("timeChart", "by" | "on" | "key" | "keys" | "group" | "fields" | "field") => "series",
        (
            "groupBy" | "sort" | "top" | "join" | "match" | "count" | "bucket",
            "by" | "on" | "key" | "keys" | "group" | "fields",
        ) => "field",
        (
            "head" | "tail" | "top" | "sort" | "table" | "groupBy",
            "n" | "num" | "count" | "rows" | "size" | "max",
        ) => "limit",
        ("timeChart" | "bucket", "interval" | "bin" | "step" | "period" | "every" | "window") => {
            "span"
        }
        ("table" | "select" | "drop", "columns" | "cols" | "field") => "fields",
        ("match" | "readFile", "table" | "lookup" | "path" | "name") => "file",
        ("splitString", "sep" | "delim" | "delimiter") => "by",
        ("collect" | "concatArray", "sep" | "delim" | "delimiter") => "separator",
        (_, "agg" | "aggregate" | "aggregates" | "metrics" | "func" | "functions") => "function",
        (_, "p" | "percentile" | "quantile" | "quantiles" | "q") => "percentiles",
        (_, "alias" | "name" | "output" | "out" | "into") => "as",
        (_, "tz" | "timezone" | "zone") => "timezone",
        (_, "caseinsensitive" | "ignorecase" | "nocase") => "ignoreCase",
        (_, "desc" | "asc" | "ascending" | "descending") => {
            spec.argument_kind("order")?;
            let Value::Bool(enabled) = value else {
                return None;
            };
            let descending = matches!(name.as_str(), "desc" | "descending");
            *value = Value::Word(
                if descending == *enabled {
                    "desc"
                } else {
                    "asc"
                }
                .into(),
            );
            "order"
        }
        _ => return None,
    };
    spec.argument_kind(key).map(|_| key)
}

fn wildcard_case(query: &str, stage: Option<(usize, usize)>, corrected: &Call) -> Option<String> {
    let (start, end) = stage?;
    if corrected.end != end {
        return None;
    }
    let prefix = query.get(start..corrected.start)?.trim_end();
    let resolved = catalog::resolve(corrected)?;
    if !resolved.diagnostics.is_empty() {
        return None;
    }
    let alias = resolved.arguments.get("as");
    let target = if prefix.is_empty() {
        match alias {
            Some(alias) => field(catalog::static_field_name(alias)?),
            None => "_if".into(),
        }
    } else {
        if alias.is_some() {
            return None;
        }
        prefix.strip_suffix(":=")?.trim().to_owned()
    };
    let test = resolved.arguments.get("condition")?.render();
    let yes = resolved.arguments.get("then")?.render();
    let no = resolved.arguments.get("else")?.render();
    let cql = format!("case {{ {test} | {target} := {yes}; * | {target} := {no} }}");
    passes(&cql).then_some(cql)
}

fn abbreviated_argument(spec: &Function, name: &str) -> Option<&'static str> {
    let needle = name.to_ascii_lowercase();
    if needle.len() < 3 || needle == "case" {
        return None;
    }
    let mut names = spec.arguments.iter().filter_map(|&(key, _)| {
        let lower = key.to_ascii_lowercase();
        let words = key
            .char_indices()
            .skip(1)
            .filter_map(|(i, c)| c.is_ascii_uppercase().then_some(i));
        let mut boundary = 0;
        let whole_word = needle.len() >= 4
            && words.chain([key.len()]).any(|end| {
                let start = std::mem::replace(&mut boundary, end);
                key[start..end].eq_ignore_ascii_case(&needle)
            });
        (lower.starts_with(&needle) || needle.starts_with(&lower) || whole_word).then_some(key)
    });
    let key = names.next()?;
    names.next().is_none().then_some(key)
}

fn remove_implicit_alias(query: &str, call: &mut Call) {
    if !call
        .args
        .last()
        .is_some_and(|arg| arg.name.as_deref() == Some("as"))
    {
        return;
    }
    if let Some(pipeline) = query.get(call.start..call.end).and_then(parser::read_query)
        && let [Step::Call(written)] = pipeline.steps.as_slice()
        && written.args.len() + 1 == call.args.len()
    {
        call.args.pop();
    }
}

pub(super) fn ordered_sequence(call: &Call, nested: bool) -> Option<String> {
    let cql = format!("sort(@timestamp, order=asc, limit=max) | {}", call.render());
    passes(&cql).then(|| if nested { format!("{{{cql}}}") } else { cql })
}

pub(super) fn sequence_list_repair(items: &[Value]) -> String {
    let form = match items {
        [Value::Call(a), Value::Call(b)] => {
            let (sort, next) = if a.name.eq_ignore_ascii_case("sort") {
                (a, b)
            } else {
                (b, a)
            };
            if sort.name.eq_ignore_ascii_case("sort")
                && catalog::function(&next.name)
                    .is_some_and(|spec| super::validate::list_sequence(spec.name))
            {
                let mut sort = sort.clone();
                for (name, value) in [("order", "asc"), ("limit", "max")] {
                    if !sort.args.iter().any(|arg| {
                        arg.name
                            .as_deref()
                            .is_some_and(|arg| arg == name || (name == "order" && arg == "reverse"))
                    }) {
                        sort.args.push(Arg {
                            name: Some(name.into()),
                            value: Value::Word(value.into()),
                        });
                    }
                }
                let pipeline = format!("{} | {}", sort.render(), next.render());
                passes(&pipeline).then(|| format!("To sort first, write {{{pipeline}}}."))
            } else {
                None
            }
        }
        _ => None,
    };
    let form = form.unwrap_or_else(|| {
        let sequence = items.iter().find_map(|item| match item {
            Value::Call(call) => catalog::function(&call.name)
                .filter(|spec| super::validate::list_sequence(spec.name)),
            _ => None,
        });
        sequence.map_or_else(
            || "Put the ordering step before the sequence function in a pipeline in braces.".into(),
            |spec| {
                format!(
                    "Put the ordering step before {}() in a pipeline in braces.",
                    spec.name
                )
            },
        )
    });
    format!("Functions in a list run side by side on the same events. {form}")
}

pub(super) fn array_name_repair(
    query: &str,
    call: &Call,
    argument: &str,
    path: String,
) -> Option<String> {
    let mut corrected = call.clone();
    remove_implicit_alias(query, &mut corrected);
    let spec = catalog::function(&corrected.name)?;
    let mut positional = spec.positional.iter();
    let array = corrected
        .args
        .iter_mut()
        .find(|arg| arg.name.as_deref().or_else(|| positional.next().copied()) == Some(argument))?;
    array.value = Value::String(path);
    let cql = corrected.render();
    ready(&cql).then_some(cql)
}

pub(super) fn field_argument(spec: &Function, call: &Call, value: &Value) -> Option<String> {
    if spec.name == "lower"
        && let Value::Array(values) = value
    {
        if call.args.len() != 1 {
            return Some(
                "lower() takes one field. Use separate calls to lowercase several fields.".into(),
            );
        }
        let mut steps = Vec::new();
        for v in values {
            let name = catalog::static_field_name(v)?;
            steps.push(format!(
                "lower({}, as={})",
                field(name),
                field(&format!("{name}_lower"))
            ));
        }
        let cql = steps.join(" | ");
        return passes(&cql).then(|| {
            format!("lower() takes one field. To lowercase several fields, write {cql}.")
        });
    }
    if spec.name != "groupBy" {
        return None;
    }
    let [Value::Call(time)] = value.items() else {
        return None;
    };
    let span = match (
        time.name.to_ascii_lowercase().as_str(),
        time.args.as_slice(),
    ) {
        ("bucket", [span]) if matches!(span.name.as_deref(), None | Some("span")) => span,
        ("bin", [timestamp, span])
            if timestamp.name.is_none() && timestamp.value.text() == Some("@timestamp") =>
        {
            span
        }
        _ => return None,
    };
    let span = span.value.text()?;
    let functions = match call.args.as_slice() {
        [_] => "count()".into(),
        [_, functions] if functions.name.as_deref() == Some("function") => functions.value.render(),
        _ => return None,
    };
    let cql = format!("bucket(span={span}, function={functions})");
    passes(&cql).then(|| {
        format!("groupBy() groups by fields. To group events into time buckets, write {cql}.")
    })
}

pub(super) fn neighbor_repair(call: &Call, nested: bool, after_aggregate: bool) -> Option<String> {
    let mut corrected = call.clone();
    let mut changed = false;
    let mut direction_changed = false;
    for arg in &mut corrected.args {
        match arg.name.as_deref() {
            Some("field") => {
                arg.name = Some("include".into());
                changed = true;
            }
            Some("as") => {
                arg.name = Some("prefix".into());
                changed = true;
            }
            Some("direction") => {
                let direction = match arg.value.text() {
                    Some("previous") => "preceding",
                    Some("next") => "succeeding",
                    _ => continue,
                };
                arg.value = Value::Word(direction.into());
                direction_changed = true;
            }
            _ => {}
        }
    }
    if !changed {
        return None;
    }
    if corrected
        .args
        .first()
        .is_some_and(|a| a.name.as_deref() == Some("include"))
    {
        corrected.args[0].name = None;
    }
    let ordered_form = ordered_sequence(&corrected, nested)?;
    let prefix = corrected
        .args
        .iter()
        .find(|a| a.name.as_deref() == Some("prefix"))
        .and_then(|a| a.value.text());
    let input = corrected
        .args
        .iter()
        .find(|a| matches!(a.name.as_deref(), None | Some("include")))
        .and_then(|a| a.value.text());
    let output = prefix.zip(input).map_or_else(
        || "neighbor() names results with a prefix.".into(),
        |(prefix, input)| format!("neighbor() names the result {prefix}.{input}."),
    );
    let direction = if direction_changed {
        " Use preceding or succeeding for direction."
    } else {
        ""
    };
    if after_aggregate {
        Some(format!(
            "{output}{direction} Use include for the fields and prefix for their new names. Sort by the field that orders the rows."
        ))
    } else {
        Some(format!("{output}{direction} Write {ordered_form}."))
    }
}

pub(super) fn conditional_aggregate(
    query: &str,
    call: &Call,
    condition: &Arg,
    nested: bool,
    assigned: Option<&str>,
) -> Option<String> {
    let cql = conditional_aggregate_form(query, call, condition, nested, assigned)?;
    Some(if assigned.is_some() {
        format!("To count matching events, replace the assignment with {cql}.")
    } else {
        format!("To count matching events, write {cql}.")
    })
}

fn conditional_aggregate_form(
    query: &str,
    call: &Call,
    condition: &Arg,
    nested: bool,
    assigned: Option<&str>,
) -> Option<String> {
    let mut aggregate = call.clone();
    remove_implicit_alias(query, &mut aggregate);
    if assigned.is_some()
        && aggregate
            .args
            .iter()
            .any(|a| a.name.as_deref() == Some("as"))
    {
        return None;
    }
    let at = call
        .args
        .iter()
        .position(|arg| std::ptr::eq(arg, condition))?;
    aggregate.args.remove(at);
    if !call.name.eq_ignore_ascii_case("count")
        && aggregate
            .args
            .iter()
            .any(|arg| arg.name.as_deref() != Some("as"))
    {
        return None;
    }
    aggregate.name = "count".into();
    let literal = |value: &Value| match value {
        Value::Number(_) | Value::Bool(_) => true,
        Value::String(s) => !s.contains('*'),
        _ => false,
    };
    let filter = match (condition.name.as_deref(), &condition.value) {
        (
            None | Some("field"),
            Value::Binary {
                left, op, right, ..
            },
        ) if comparison_operator(op) => {
            let comparison = if matches!(left.as_ref(), Value::Word(_)) && literal(right) {
                Some((left.text()?, op.as_str(), right.as_ref()))
            } else if matches!(right.as_ref(), Value::Word(_))
                && matches!(left.as_ref(), Value::Number(_))
            {
                let reversed = match op.as_str() {
                    "<" => ">",
                    ">" => "<",
                    "<=" => ">=",
                    ">=" => "<=",
                    other => other,
                };
                Some((right.text()?, reversed, left.as_ref()))
            } else {
                None
            };
            comparison.map_or_else(
                || format!("test({})", condition.value.render()),
                |(name, op, value)| {
                    let op = if op == "==" { "=" } else { op };
                    format!("{}{op}{}", field(name), value.render())
                },
            )
        }
        (Some(name), value) if literal(value) || matches!(value, Value::String(_)) => {
            format!("{}={}", field(name), value.render())
        }
        (None | Some("field"), Value::Call(predicate))
            if catalog::resolve(predicate)
                .is_some_and(|r| r.function.resolved_effect(&r.arguments) == Effect::Filter) =>
        {
            predicate.render()
        }
        _ => return None,
    };
    let target = assigned.map_or_else(String::new, |name| format!("{name} := "));
    let pipeline = format!("{filter} | {target}{}", aggregate.render());
    let (cql, check) = if nested {
        (
            format!("{{{pipeline}}}"),
            format!("stats(function={{{pipeline}}})"),
        )
    } else {
        (pipeline.clone(), pipeline)
    };
    passes(&check).then_some(cql)
}

pub(super) fn comparison_operator(op: &str) -> bool {
    matches!(op, "==" | "!=" | ">" | ">=" | "<" | "<=")
}

pub(super) fn bare_aggregate(name: &str, value: &Value) -> Option<String> {
    let mut needs_field = false;
    let calls = value
        .items()
        .iter()
        .filter_map(|item| {
            let text = match item {
                Value::Word(text) | Value::String(text) => text,
                _ => return None,
            };
            let spec = catalog::function(text).filter(|spec| spec.effect == Effect::Aggregate)?;
            let args = spec
                .required
                .iter()
                .map(|required| {
                    matches!(spec.argument_kind(required), Some("f" | "F")).then(|| {
                        if spec.required.len() == 1 && spec.positional.first() == Some(required) {
                            "FIELD".into()
                        } else {
                            format!("{required}=FIELD")
                        }
                    })
                })
                .collect::<Option<Vec<String>>>()?;
            let call = format!("{}({})", spec.name, args.join(", "));
            if !ready(&call) {
                return None;
            }
            needs_field |= !args.is_empty();
            Some(format!("`{call}`"))
        })
        .collect::<Vec<_>>();
    if calls.is_empty() {
        return None;
    }
    let field_hint = if needs_field {
        " Replace FIELD with the field to use."
    } else {
        ""
    };
    Some(format!(
        "Argument '{name}' takes an aggregate call. Write {}.{field_hint}",
        calls.join(" or "),
    ))
}

/// `sort(-_count)`, `sort(desc(_count))`
pub(super) fn sort_order(query: &str, call: &Call, value: &Value) -> Option<String> {
    let (key, order) = match value {
        Value::Unary { value, .. } => (value.as_ref(), "desc"),
        Value::Call(call) => (&call.args.first()?.value, call.name.as_str()),
        _ => return None,
    };
    let order = ["asc", "desc"]
        .into_iter()
        .find(|known| order.eq_ignore_ascii_case(known))?;
    let at = (call.args.iter()).position(|arg| std::ptr::eq(&arg.value, value))?;
    let mut own = call.clone();
    own.args[at].value = key.clone();
    let order = Arg {
        name: Some("order".into()),
        value: Value::Word(order.into()),
    };
    own.args.insert(at + 1, order);
    let own = if row_order::takes_parameters(query, [call]) {
        String::new()
    } else {
        own.render()
    };
    let cql = passing(own, "sort(_count, order=desc)");
    Some(format!(
        "sort() takes the names of fields, and the order as an argument of its own. Write {cql}."
    ))
}

/// The CQL form of a function that other languages have, and an example. `{0}` and `{1}` stand for
/// the arguments. A filter or a step has no value, so `scalar` places get none.
fn counterpart(name: &str, scalar: bool) -> Option<(&'static str, &'static str)> {
    Some(match name {
        "substr" | "substring" | "mid" | "left" | "right" => {
            ("", "text:substring(a, begin=2, end=5)")
        }
        "strftime" => ("", "formatTime(\"%H:%M\", field=@timestamp, as=time)"),
        "strptime" | "totimestamp" | "todatetime" | "dateparse" => (
            "",
            "parseTimestamp(\"yyyy-MM-dd\", field=a, timezone=\"UTC\")",
        ),
        "dateformat" | "formatdatetime" => {
            ("", "formatTime(\"%Y-%m-%d\", field=a, as=formatted_time)")
        }
        "nvl" | "ifnull" | "fillnull" => ("", "coalesce([a, b])"),
        "regexpreplace" | "regexreplace" => ("", "replace(\"quay\", with=\"pier\", field=a)"),
        "splitpart" => ("", "splitString(a, by=\",\", index=0)"),
        "base64decode" => ("base64Decode({0})", "base64Decode(a)"),
        "urldecode" => ("urlDecode({0})", "urlDecode(a)"),
        "unixtimestamp" => ("", "clock := now() / 1000 | clock := math:floor(clock)"),
        "datediff" => ("", "elapsed := end - start"),
        "dateadd" => ("", "later := start + 3600000"),
        "strcat" => ("", "format(\"%s%s\", field=[a, b])"),
        "ago" => ("", "test(@timestamp > now() - 3600000)"),
        _ if scalar => return None,
        "countdistinct"
        | "distinctcount"
        | "approxcountdistinct"
        | "dcount"
        | "dc"
        | "estdc"
        | "uniq"
        | "nunique" => ("", "count(a, distinct=true)"),
        "distinct" | "unique" => ("", "groupBy(a, function=[], limit=max)"),
        "last" | "latest" | "lastvalue" => ("selectLast({0})", "selectLast(a)"),
        "first" | "earliest" | "firstvalue" => (
            "selectFromMin(field=@timestamp, include=[{0}])",
            "selectFromMin(field=@timestamp, include=[a])",
        ),
        "makeset" | "collectset" => ("", "collect(a)"),
        "makelist" | "collectlist" | "arrayagg" | "groupconcat" | "stringagg" | "listagg" => {
            ("", "collect(a)")
        }
        "p50" => ("", "percentile(a, percentiles=[50])"),
        "p90" => ("", "percentile(a, percentiles=[90])"),
        "p95" | "perc95" | "percentile95" | "quantile" | "approxpercentile" | "approxquantile" => {
            ("", "percentile(a, percentiles=[95])")
        }
        "p99" => ("", "percentile(a, percentiles=[99])"),
        "zn" => (
            "default(field={0}, value=\"0\")",
            "default(field=a, value=\"0\")",
        ),
        "case" => ("", "case { a>5 | x := \"x\"; * | x := \"y\" }"),
        "mvexpand" => ("split({0})", "split(a)"),
        "unnest" | "explode" => ("split({0})", "split(a)"),
        "endswith" | "startswith" | "contains" | "like" => ("", "a=\"*pier*\""),
        "regexpextract" => ("", "regex(\"(?<code>[0-9]+)\", field=a, strict=false)"),
        "datetrunc" | "startofday" | "startofhour" | "floortime" => {
            ("", "bucket(span=1h, function=count())")
        }
        "transaction" => ("", "groupBy(a, function=session(maxpause=15m, count()))"),
        "lag" | "prev" => (
            "",
            "sort(@timestamp, order=asc, limit=max) | neighbor(a, direction=preceding)",
        ),
        "lead" => (
            "",
            "sort(@timestamp, order=asc, limit=max) | neighbor(a, direction=succeeding)",
        ),
        "runningsum" => (
            "",
            "sort(@timestamp, order=asc, limit=max) | accumulate(sum(a))",
        ),
        "topk" | "topn" => ("", "top(a, limit=5)"),
        "rare" => (
            "",
            "groupBy(a, limit=max) | sort(_count, order=asc, limit=5)",
        ),
        "rex" | "extract" => ("", "regex(\"id=(?<id>[0-9]+)\", field=a)"),
        "countif" => ("", "a>5 | count()"),
        "sumif" => ("", "a>5 | sum(b)"),
        "avgif" => ("", "a>5 | avg(b)"),
        _ => return None,
    })
}

pub(super) fn is_foreign_function(name: &str) -> bool {
    names::is_foreign_function(name)
}

fn foreign_repair(
    query: &str,
    call: &Call,
    name: &str,
    scalar: bool,
    nested: bool,
    assigned: Option<&str>,
) -> Option<String> {
    let (_, raw) = query.get(call.start..call.end)?.split_once('(')?;
    let raw = raw.strip_suffix(')')?;
    let mut args = parts(raw);
    let mut without_alias = call.clone();
    let mut alias = None;
    if matches!(
        name,
        "countif"
            | "sumif"
            | "avgif"
            | "p50"
            | "p90"
            | "p95"
            | "p99"
            | "perc95"
            | "percentile95"
            | "quantile"
            | "approxquantile"
            | "approxpercentile"
            | "makeset"
            | "collectset"
            | "unique"
            | "distinct"
            | "dedup"
            | "last"
            | "lastvalue"
            | "strptime"
            | "totimestamp"
            | "todatetime"
            | "dateparse"
            | "strftime"
            | "dateformat"
            | "formatdatetime"
            | "splitpart"
            | "regexpreplace"
            | "regexreplace"
            | "base64decode"
            | "urldecode"
            | "latest"
            | "values"
            | "list"
            | "mean"
            | "variance"
            | "indexof"
            | "text:indexof"
            | "strpos"
            | "instr"
            | "position"
            | "array:join"
            | "mvjoin"
            | "levenshtein"
            | "editdistance"
            | "geodistance"
            | "geo:distance"
            | "haversine"
            | "entropy"
    ) && let Some(index) = call
        .args
        .iter()
        .position(|arg| arg.name.as_deref() == Some("as"))
    {
        if assigned.is_some() || args.len() != call.args.len() {
            return None;
        }
        args.remove(index);
        alias = Some(without_alias.args.remove(index).value.render());
    }
    let output = |default: &str| {
        alias
            .as_deref()
            .or_else(|| (!scalar && !default.is_empty()).then_some(default))
            .map_or_else(String::new, |name| format!(", as={name}"))
    };
    let (cql, why) = match (name, args.as_slice()) {
        (
            "values" | "list" | "makeset" | "collectset" | "dedup" | "distinct" | "unique",
            [input],
        ) if !scalar && (nested || !matches!(name, "dedup" | "distinct" | "unique")) => {
            let collect = format!("collect({input})");
            let cql = if let Some(alias) = &alias {
                let input = catalog::static_field_name(&without_alias.args.first()?.value)?;
                let pipeline = format!("{collect} | rename(field={}, as={alias})", field(input));
                if nested {
                    format!("{{{pipeline}}}")
                } else {
                    pipeline
                }
            } else {
                collect
            };
            let explanation = match name {
                "dedup" | "distinct" | "unique" => {
                    "Use collect() for distinct values. For their number, use count() with distinct=true."
                }
                "list" => {
                    "For distinct values, use collect(). It keeps each value once and does not guarantee order."
                }
                _ => "Use collect() to gather field values.",
            };
            (cql, explanation)
        }
        ("mean", [input]) => (
            format!("avg({input}{})", output("")),
            "Use avg() to calculate the mean.",
        ),
        ("variance", [input]) if !scalar || assigned.is_some() => {
            let field_name = catalog::static_field_name(&without_alias.args.first()?.value)?;
            let result = if let Some(assignment) = assigned {
                assignment.to_owned()
            } else if let Some(index) = call
                .args
                .iter()
                .position(|a| a.name.as_deref() == Some("as"))
            {
                catalog::static_field_name(&call.args[index].value)?.to_owned()
            } else {
                format!("{field_name}_variance")
            };
            if !bare_field(&result) {
                return None;
            }
            let pipeline =
                format!("stdDev({input}, as={result}) | {result} := {result} * {result}");
            let cql = if nested {
                format!("{{{pipeline}}}")
            } else {
                pipeline
            };
            let probe = if nested {
                format!("stats(function={cql})")
            } else {
                cql.clone()
            };
            return passes(&probe).then(|| {
                let target = if assigned.is_some() {
                    "Replace the assignment with"
                } else {
                    "Write"
                };
                format!("Variance is the square of the standard deviation. {target} {cql}.")
            });
        }
        ("contains" | "startswith" | "endswith", [input, _]) if !scalar && !nested => {
            let Value::String(text) = &call.args.get(1)?.value else {
                return None;
            };
            if catalog::static_field_name(&call.args.first()?.value)
                .is_some_and(|name| name.ends_with("[]"))
            {
                if name != "contains" {
                    return None;
                }
                let cql = format!("array:contains({input}, value={})", quote(text));
                return passes(&cql).then(|| format!("To match a whole element, write {cql}."));
            }
            (
                literal_text_filter(input, name, text)?,
                "Use a field filter to match literal text.",
            )
        }
        ("dedup", [input]) if !scalar && !nested && alias.is_none() => (
            format!("groupBy({input}, function=tail(1), limit=max)"),
            "To keep the last event for each key, group by the key.",
        ),
        ("distinct" | "unique", [input]) if !scalar && !nested && alias.is_none() => (
            format!("groupBy({input}, function=[], limit=max)"),
            "Group by the field to return each value once.",
        ),
        ("last" | "latest" | "lastvalue", [input]) if !scalar => (
            format!("selectLast({input}{})", output("")),
            "Use selectLast() to select the latest value.",
        ),
        ("countif" | "sumif" | "avgif", _) if !scalar || assigned.is_some() => {
            return foreign_conditional(
                query,
                &without_alias,
                name,
                alias.as_deref(),
                nested,
                assigned,
            );
        }
        ("nvl" | "ifnull" | "isnull" | "fillnull", [input, _]) => {
            let value = &call.args.get(1)?.value;
            match value {
                Value::Word(_) => (
                    format!("coalesce([{input}, {}])", value.render()),
                    "Use coalesce() to choose the first field with a value.",
                ),
                Value::String(_) | Value::Bool(_) | Value::Number(_) if !scalar && !nested => (
                    format!(
                        "default(field={input}, value={})",
                        quote(&value.string_value()?)
                    ),
                    "Use default() to fill a missing field with a literal.",
                ),
                _ => return None,
            }
        }
        ("nvl" | "ifnull" | "isnull" | "fillnull", _) => return None,
        ("tostring" | "tonumber" | "toint" | "cast", _) => {
            return Some("Fields hold text. Numeric text can be used directly in arithmetic. Use round() if you need to round a number.".into());
        }
        ("left", [input, length])
        | ("substr" | "substring" | "mid", [input, "0" | "1", length]) => {
            let length = length.parse::<u32>().ok().filter(|length| *length > 0)?;
            if (!scalar || assigned.is_some())
                && let Some(name) = catalog::static_field_name(&call.args[0].value)
            {
                (
                    format!("format(\"%.{length}s\", field={})", field(name)),
                    "format() shortens long texts and keeps short ones.",
                )
            } else {
                (
                    format!("text:substring({input}, end={length})"),
                    "text:substring() gives no result for a text shorter than end.",
                )
            }
        }
        ("right", [input, length]) | ("substr" | "substring" | "mid", [input, length])
            if name == "right" || length.starts_with('-') =>
        {
            let length = length.trim_start_matches('-').parse::<u32>().ok()?;
            if length == 0 {
                return None;
            }
            (
                format!("text:substring({input}, begin=text:length({input}) - {length})"),
                "text:substring() counts from the start and gives no result for a text with fewer characters.",
            )
        }
        ("substr" | "substring" | "mid", [input, begin] | [input, begin, _]) => {
            let begin = begin.parse::<u32>().ok()?.checked_sub(1)?;
            let end = match args.get(2) {
                Some(length) => {
                    format!(", end={}", begin.checked_add(length.parse::<u32>().ok()?)?)
                }
                None => String::new(),
            };
            (
                format!("text:substring({input}, begin={begin}{end})"),
                if end.is_empty() {
                    "text:substring() uses zero-based positions."
                } else {
                    "text:substring() uses zero-based positions, excludes the end position and gives no result for a text shorter than end."
                },
            )
        }
        ("like", [input, _]) if !scalar && !nested => {
            let Value::String(pattern) = &call.args[1].value else {
                return None;
            };
            if pattern.contains(['*', '?', '_', '\\']) {
                return None;
            }
            (
                format!("{input}={}", quote(&pattern.replace('%', "*"))),
                "A CQL wildcard uses * to match any stretch of text.",
            )
        }
        ("strptime" | "totimestamp" | "todatetime" | "dateparse", [input, _]) => {
            let Value::String(pattern) = &without_alias.args[1].value else {
                return None;
            };
            let pattern = match pattern.as_str() {
                "%Y-%m-%d" | "yyyy-MM-dd" => "yyyy-MM-dd",
                "%Y-%m-%d %H:%M:%S" | "yyyy-MM-dd HH:mm:ss" => "yyyy-MM-dd HH:mm:ss",
                _ => return None,
            };
            (
                format!(
                    "parseTimestamp({}, field={input}, timezone=\"UTC\"{})",
                    quote(pattern),
                    output("parsed_time")
                ),
                "Parse a date string with its timestamp format, and name the time zone of the text.",
            )
        }
        ("strftime" | "dateformat" | "formatdatetime", [input, _]) => {
            let Value::String(pattern) = &without_alias.args[1].value else {
                return None;
            };
            if !matches!(pattern.as_str(), "%Y-%m-%d" | "%Y-%m-%d %H:%M:%S" | "%H:%M") {
                return None;
            }
            (
                format!(
                    "formatTime({}, field={input}{})",
                    quote(pattern),
                    output("formatted_time")
                ),
                "Use formatTime() to display an epoch timestamp.",
            )
        }
        ("splitpart", [input, _, index]) => {
            let Value::String(separator) = &without_alias.args[1].value else {
                return None;
            };
            let index = index.parse::<u32>().ok()?.checked_sub(1)?;
            if separator.is_empty() {
                return None;
            }
            (
                format!(
                    "splitString({input}, by={}, index={index}{})",
                    quote(&regex_literal_text(separator)),
                    output("")
                ),
                "splitString() uses a zero-based index.",
            )
        }
        ("regexpreplace" | "regexreplace", [input, pattern, _]) => {
            let Value::String(replacement) = &without_alias.args[2].value else {
                return None;
            };
            if replacement.contains(['$', '\\']) {
                return None;
            }
            (
                format!(
                    "replace({pattern}, with={}, field={input}{})",
                    quote(replacement),
                    output("")
                ),
                "Use replace() with a regex and the replacement text.",
            )
        }
        ("base64decode" | "urldecode", [input]) => {
            let function = if name == "base64decode" {
                "base64Decode"
            } else {
                "urlDecode"
            };
            (
                format!("{function}({input}{})", output("")),
                "Use the corresponding CQL decoder.",
            )
        }
        ("unixtimestamp", []) if assigned.is_some() => {
            let field = assigned?;
            let form = format!("{field} := now() / 1000 | {field} := math:floor({field})");
            return ready(&form).then(|| format!("now() returns epoch milliseconds. For whole seconds, replace the assignment with {form}."));
        }
        ("unnest" | "explode" | "mvexpand", _) if nested => return None,
        ("lag" | "lead" | "prev" | "runningsum", [input]) if !scalar && !nested => {
            let operation = if name == "runningsum" {
                format!("accumulate(sum({input}))")
            } else {
                let direction = if name == "lead" {
                    "succeeding"
                } else {
                    "preceding"
                };
                format!("neighbor({input}, direction={direction})")
            };
            let general = format!("sort(@timestamp, order=asc, limit=max) | {operation}");
            return ready(&general).then(|| format!("Sort by the field that defines row order first. For timestamp order, write a form such as {general}."));
        }
        ("topk", [limit, input]) | ("topn", [input, limit])
            if !scalar && !nested && limit.parse::<u32>().is_ok() =>
        {
            (
                format!("top({input}, limit={limit})"),
                "Use top() for the most frequent field values.",
            )
        }
        ("rare", [input, limit]) if !scalar && !nested && limit.parse::<u32>().is_ok() => (
            format!("groupBy({input}, limit=max) | sort(_count, order=asc, limit={limit})"),
            "Count each value, then sort by the lowest counts.",
        ),
        ("concatws", [_, fields @ ..]) if !fields.is_empty() => {
            let Value::String(separator) = &call.args.first()?.value else {
                return None;
            };
            (
                joined_fields(separator, fields.len(), &format!("[{}]", fields.join(", "))),
                "format() can join fields with a separator.",
            )
        }
        ("indexof" | "text:indexof" | "strpos" | "instr" | "position", [input, ch]) => (
            format!("text:positionOf({input}, character={ch}{})", output("at")),
            "Use text:positionOf() to find a character.",
        ),
        ("array:join" | "mvjoin", [_, _]) => (
            array_join(&without_alias, &output("joined"))?,
            "concatArray() takes the array name without brackets.",
        ),
        ("levenshtein" | "editdistance", [input, reference]) => (
            format!(
                "text:editDistance(target={input}, reference={reference}, maxDistance=3{}{})",
                if name == "levenshtein" {
                    ", allowTranspositions=false"
                } else {
                    ""
                },
                output("d")
            ),
            "Choose a limit for text:editDistance(). It returns the limit for distances above the limit.",
        ),
        ("geodistance" | "geo:distance" | "haversine", [a, b, c, d]) => (
            format!(
                "geography:distance(lat1={a}, lon1={b}, lat2={c}, lon2={d}{})",
                output("metres")
            ),
            "geography:distance() returns the distance in metres.",
        ),
        ("entropy", [input]) => (
            format!("shannonEntropy({input}{})", output("e")),
            "Use shannonEntropy() to measure text entropy.",
        ),
        ("round2", [input]) => (format!("round({input})"), "Use round() to round a field."),
        ("greatest" | "least" | "math:max" | "math:min", [a, b]) if !nested => (
            compare_fields(name, a, b),
            "Use if() to choose between two field values.",
        ),
        ("antijoin", [query, _]) if !scalar && !nested => (
            format!(
                "!join({}, {})",
                query.strip_prefix("query=").unwrap_or(query),
                args[1]
            ),
            "Negate join() to keep events without a match.",
        ),
        ("eventstats", _) if !scalar && !nested => {
            let grouped = call
                .args
                .iter()
                .any(|arg| arg.name.as_deref() == Some("by"));
            let form = match event_total(call) {
                Some(cql) => cql,
                None if grouped => format!("a form such as {TOTAL_PER_KEY}"),
                None => format!("a form such as {TOTAL}"),
            };
            let left_out = if grouped {
                " Events that have none of the group fields are left out."
            } else {
                ""
            };
            return Some(format!("{EVERY_ROW}{left_out} Write {form}."));
        }
        ("streamstats" | "windowstats", _) if !scalar && !nested => {
            return Some("This function has no direct counterpart. For a running total, write sort(@timestamp, order=asc, limit=max) | accumulate(sum(value)).".into());
        }
        ("coalesceempty", [_, _, ..]) => (
            format!("coalesce([{}], ignoreEmpty=true)", args.join(", ")),
            "coalesce() can skip empty values.",
        ),
        ("array:reduce", [_, ..]) if !scalar => (
            format!("array:reduceAll({raw})"),
            "Use array:reduceAll() to aggregate array elements across events.",
        ),
        ("array:map", [_, ..]) if !scalar => (
            format!("array:eval({raw})"),
            "Use array:eval() to compute a value for each element.",
        ),
        _ => return None,
    };
    let probe = if scalar {
        format!("result := {cql}")
    } else if nested {
        format!("stats(function={cql})")
    } else {
        cql.clone()
    };
    ready(&probe).then(|| format!("{why} Write {cql}."))
}

fn fraction_to_percentile(fraction: &str) -> Option<u32> {
    match fraction {
        "0" => Some(0),
        "1" => Some(100),
        _ => {
            let fraction = fraction
                .strip_prefix("0.")
                .or_else(|| fraction.strip_prefix('.'))?;
            let digits = fraction.trim_end_matches('0');
            match digits.len() {
                0 => Some(0),
                1 => Some(digits.parse::<u32>().ok()? * 10),
                2 => digits.parse().ok(),
                _ => None,
            }
        }
    }
}

fn foreign_conditional(
    query: &str,
    call: &Call,
    name: &str,
    alias: Option<&str>,
    nested: bool,
    assigned: Option<&str>,
) -> Option<String> {
    let [field, condition] = call.args.as_slice() else {
        if name == "avgif" {
            return None;
        }
        let mut count = call.clone();
        count.name = "count".into();
        if let Some(alias) = alias {
            count.args.push(Arg {
                name: Some("as".into()),
                value: Value::Word(alias.into()),
            });
        }
        return conditional_aggregate(query, &count, count.args.first()?, nested, assigned);
    };
    let aggregate = match name {
        "sumif" => "sum",
        "avgif" => "avg",
        _ => return None,
    };
    if field.name.is_some() || !matches!(condition.value, Value::Binary { .. }) {
        return None;
    }
    let filter = match &condition.value {
        Value::Binary {
            left, op, right, ..
        } if matches!(left.as_ref(), Value::Word(_))
            && matches!(right.as_ref(), Value::Number(_) | Value::Bool(_)) =>
        {
            let op = if op == "==" { "=" } else { op };
            format!("{}{op}{}", left.render(), right.render())
        }
        _ => format!("test({})", condition.value.render()),
    };
    let input = field.value.render();
    let output = alias.map_or_else(String::new, |name| format!(", as={name}"));
    let target = assigned.map_or_else(String::new, |name| format!("{name} := "));
    let pipeline = format!("{filter} | {target}{aggregate}({input}{output})");
    conditional_pipeline(pipeline, nested, assigned, "To aggregate matching events")
}

fn conditional_pipeline(
    pipeline: String,
    nested: bool,
    assigned: Option<&str>,
    description: &str,
) -> Option<String> {
    let (cql, probe) = if nested {
        (
            format!("{{{pipeline}}}"),
            format!("stats(function={{{pipeline}}})"),
        )
    } else {
        (pipeline.clone(), pipeline)
    };
    let action = if assigned.is_some() {
        "replace the assignment with"
    } else {
        "write"
    };
    ready(&probe).then(|| format!("{description}, {action} {cql}."))
}

/// What to write for the first conversion of `format` that formatTime() does not have.
pub(super) fn time_conversion(mut format: &str) -> Option<String> {
    while let Some((_, rest)) = format.split_once('%') {
        let letter = rest.trim_start_matches(|c: char| c.is_ascii_digit() || "-_#".contains(c));
        let kind = *letter.as_bytes().first()?;
        if letter.len() == rest.len()
            && (kind == b'%' || super::validate::TIME_FORMAT_MODIFIERS.contains(&kind))
        {
            format = &rest[1..];
            continue;
        }
        let advice = match kind {
            b'u' => "Use time:dayOfWeek(), which returns 1 for Monday to 7 for Sunday.",
            b'w' => {
                "Use the remainder after dividing the result of time:dayOfWeek() by 7. Sunday is 0."
            }
            b'V' => "Use time:weekOfYear(), which returns the ISO week number.",
            b'U' | b'W' => {
                "CQL has no function for this week numbering. time:weekOfYear() gives the ISO week number, which uses a different convention."
            }
            b'f' | b'N' => "Write %L for milliseconds or %N for nanoseconds.",
            b'P' => "Write %p for am or pm.",
            b'x' => "Write %D for month/day/year or %F for year-month-day.",
            b'X' => "Write %T for the time of day.",
            b'd' | b'e' => "Write %e for the day without a leading zero.",
            b'H' | b'k' => "Write %k for the hour without a leading zero.",
            b'I' | b'l' => "Write %l for the 12-hour clock without a leading zero.",
            b'm' => "Use time:month() for the month without a leading zero.",
            _ => return None,
        };
        let written = &rest[..=rest.len() - letter.len()];
        return Some(format!(
            "formatTime() does not support %{written}. {advice}"
        ));
    }
    None
}

pub(super) fn sunday_zero(
    args: &std::collections::BTreeMap<String, &Value>,
    assigned: Option<&str>,
) -> Option<String> {
    if args
        .keys()
        .any(|key| !matches!(key.as_str(), "format" | "field" | "timezone" | "as"))
    {
        return None;
    }
    let output = assigned.or_else(|| args.get("as").and_then(|value| value.text()))?;
    let input = args
        .get("field")
        .map_or_else(|| "@timestamp".into(), |value| value.render());
    let zone = args.get("timezone").map_or_else(String::new, |value| {
        format!(", timezone={}", value.render())
    });
    Some(format!(
        "{} := time:dayOfWeek({input}{zone}) % 7",
        field(output)
    ))
}

const EVERY_ROW: &str = "A list of functions returns every row together with a total.";
const TOTAL: &str = "[sum(value, as=total), sort(value, limit=max)]";
const TOTAL_PER_KEY: &str =
    "groupBy(key, function=[sum(value, as=total), sort(value, limit=max)], limit=max)";

/// Every row with one value over all of them, or over the rows with the same `keys`. `order`
/// names a field to sort by when the aggregate reads none.
fn beside_every_row(aggregate: &Call, keys: Option<&str>, order: Option<&str>) -> Option<String> {
    let resolved = catalog::resolve(aggregate)?;
    let input = resolved
        .arguments
        .get("field")
        .and_then(|value| catalog::static_field_name(value))
        .or(order)?;
    let mut aggregate = aggregate.clone();
    match resolved.arguments.get("as") {
        // The rows still hold the field, so the total needs a name of its own.
        Some(output) if output.text() == Some(input) => return None,
        Some(_) => {}
        None => aggregate.args.push(Arg {
            name: Some("as".into()),
            value: Value::Word(
                match resolved.function.name {
                    "sum" | "count" => "total",
                    _ => "overall",
                }
                .into(),
            ),
        }),
    }
    let list = format!(
        "[{}, sort({}, limit=max)]",
        aggregate.render(),
        field(input)
    );
    let cql = match keys {
        Some(keys) => format!("groupBy({keys}, function={list}, limit=max)"),
        None => list,
    };
    ready(&cql).then_some(cql)
}

fn event_total(call: &Call) -> Option<String> {
    let (mut function, mut keys) = (None, None);
    for arg in &call.args {
        match arg.name.as_deref() {
            None | Some("function") if function.is_none() => function = Some(&arg.value),
            Some("by") if keys.is_none() => keys = Some(arg.value.render()),
            _ => return None,
        }
    }
    let Value::Call(aggregate) = function? else {
        return None;
    };
    beside_every_row(aggregate, keys.as_deref(), None)
}

fn joined_fields(separator: &str, count: usize, fields: &str) -> String {
    let separator = separator.replace('%', "%%");
    let format = vec!["%s"; count].join(&separator);
    format!("format({}, field={fields})", quote(&format))
}

fn array_join(call: &Call, output: &str) -> Option<String> {
    let [field, separator] = call.args.as_slice() else {
        return None;
    };
    if !matches!(field.name.as_deref(), None | Some("field" | "array"))
        || !matches!(separator.name.as_deref(), None | Some("separator"))
    {
        return None;
    }
    let field = catalog::static_field_name(&field.value)?;
    let field = field.strip_suffix("[]").unwrap_or(field);
    let Value::String(separator) = &separator.value else {
        return None;
    };
    Some(format!(
        "concatArray({}, separator={}{output})",
        quote(field),
        quote(separator)
    ))
}

fn compare_fields(name: &str, left: &str, right: &str) -> String {
    let op = if matches!(name, "min" | "least" | "math:min") {
        "<"
    } else {
        ">"
    };
    format!("if({left} {op} {right}, then={left}, else={right})")
}

pub(super) fn borrowed_call(
    spec: &Function,
    query: &str,
    call: &Call,
    assigned: bool,
    after_aggregate: bool,
) -> Option<String> {
    let mut corrected = call.clone();
    remove_implicit_alias(query, &mut corrected);
    let call = &corrected;
    let named = |name| {
        call.args
            .iter()
            .find(|arg| arg.name.as_deref() == Some(name))
            .map(|arg| &arg.value)
    };
    let positional = || {
        call.args
            .iter()
            .find(|arg| arg.name.is_none())
            .map(|arg| &arg.value)
    };
    let (why, cql) = match spec.name {
        "join" if !matches!(positional()?, Value::Query { .. }) => (
            "To join array elements into text, pass the array name without brackets.",
            array_join(call, if assigned { "" } else { ", as=joined" })?,
        ),
        "min" | "max" => {
            let [left, right] = call.args.as_slice() else {
                return None;
            };
            if left.name.is_some() || right.name.is_some() {
                return None;
            }
            let left = field(catalog::static_field_name(&left.value)?);
            let right = field(catalog::static_field_name(&right.value)?);
            (
                "Use if() to choose between two field values.",
                compare_fields(spec.name, &left, &right),
            )
        }
        "round" | "split" => {
            let [input, option] = call.args.as_slice() else {
                return None;
            };
            if input.name.is_some() || option.name.is_some() {
                return None;
            }
            let input = field(catalog::static_field_name(&input.value)?);
            match (spec.name, &option.value) {
                ("round", Value::Number(precision)) if precision.parse::<u8>().ok()? <= 16 => {
                    let output = if assigned {
                        String::new()
                    } else {
                        format!(", as={input}")
                    };
                    (
                        "round() rounds to a whole number. Use format() to display decimal places.",
                        format!("format(\"%.{precision}f\", field={input}{output})"),
                    )
                }
                ("split", Value::String(separator)) if !separator.is_empty() => (
                    "split() expands an array. To split text at a separator, use splitString().",
                    format!(
                        "splitString({input}, by={})",
                        quote(&regex_literal_text(separator))
                    ),
                ),
                _ => return None,
            }
        }
        "concat" => {
            if call.args.iter().any(|arg| {
                !matches!(
                    arg.name.as_deref(),
                    None | Some("field" | "separator" | "as")
                )
            }) || call.args.iter().filter(|arg| arg.name.is_none()).count() > 1
            {
                return None;
            }
            let Value::String(separator) = named("separator")? else {
                return None;
            };
            let fields = named("field").or_else(positional)?;
            let mut cql = joined_fields(separator, fields.items().len(), &fields.render());
            if let Some(alias) = named("as") {
                cql.pop();
                cql.push_str(&format!(", as={})", alias.render()));
            }
            ("format() can join fields with a separator.", cql)
        }
        "partition" | "accumulate" => {
            if after_aggregate {
                return None;
            }
            let allowed: &[&str] = if spec.name == "partition" {
                &["by", "order", "orderby", "sortby", "function"]
            } else {
                &["groupBy", "current", "function"]
            };
            if call.args.iter().any(|a| {
                a.name
                    .as_deref()
                    .is_some_and(|name| !allowed.contains(&name))
            }) || call.args.iter().filter(|a| a.name.is_none()).count() > 1
                || named("orderby").is_some() && named("sortby").is_some()
                || named("function").is_some() && positional().is_some()
            {
                return None;
            }
            if spec.name == "partition" && named("condition").is_some() {
                return None;
            }
            let key = named(if spec.name == "partition" {
                "by"
            } else {
                "groupBy"
            })?;
            let sort = named("sortby")
                .or_else(|| named("orderby"))
                .map_or_else(|| "@timestamp".into(), Value::render);
            let order = named("order").map_or_else(|| "asc".into(), Value::render);
            let aggregate = named("function").or_else(positional)?;
            let function = if spec.name == "partition" {
                aggregate.render()
            } else {
                let mut accumulate = call.clone();
                accumulate
                    .args
                    .retain(|arg| arg.name.as_deref() != Some("groupBy"));
                accumulate.render()
            };
            let why = if spec.name == "partition" {
                "partition() splits at a condition. To run a function in order for each key, group by the key."
            } else {
                "accumulate() has no groupBy argument. To accumulate for each key, group by the key."
            };
            (
                why,
                format!(
                    "groupBy({}, function={{sort({sort}, order={order}, limit=max) | {function}}})",
                    key.render()
                ),
            )
        }
        "transpose" if call.args.len() == 2 => {
            let header = named("header")?.render();
            let Value::Call(function) = named("function")? else {
                return None;
            };
            (
                "transpose() works on the rows it gets. Aggregate first.",
                format!(
                    "groupBy({header}, function={}) | transpose(header={header})",
                    function.render()
                ),
            )
        }
        _ => return None,
    };
    let probe = if assigned {
        format!("result := {cql}")
    } else {
        cql.clone()
    };
    let accepted = if matches!(spec.name, "round" | "split") {
        ready(&probe)
    } else {
        passes(&cql)
    };
    accepted.then(|| format!("{why} Write {cql}."))
}

fn regex_literal_text(text: &str) -> String {
    let mut escaped = String::new();
    for ch in text.chars() {
        if "\\.^$|?*+()[]{}".contains(ch) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

pub(super) fn computed_field(
    query: &str,
    stage: (usize, usize),
    call: &Call,
    value: &Value,
    nested: bool,
) -> Option<String> {
    if is_aggregate(value)
        && catalog::function(&call.name)
            .and_then(aggregate_argument)
            .is_some()
    {
        return None;
    }
    let expression = computed_expression(query, value)?;
    let temporary = "calculated_value";
    if query.contains(temporary) || expression.is_empty() {
        return None;
    }
    let mut corrected = call.clone();
    let index = call
        .args
        .iter()
        .position(|arg| std::ptr::eq(&arg.value, value))?;
    corrected.args[index].value = Value::Word(temporary.into());
    let before = if nested {
        ""
    } else {
        let before = query.get(stage.0..call.start)?;
        if stage.1 != call.end || !before.is_empty() && !before.trim_end().ends_with(":=") {
            return None;
        }
        if !before.is_empty() {
            remove_implicit_alias(query, &mut corrected);
        }
        before
    };
    let pipeline = format!(
        "{temporary} := {expression} | {before}{}",
        corrected.render()
    );
    let (cql, probe) = if nested {
        (
            format!("{{{pipeline}}}"),
            format!("stats(function={{{pipeline}}})"),
        )
    } else {
        (pipeline.clone(), pipeline)
    };
    passes(&probe).then(|| format!("Assign the value to a field first. Write {cql}."))
}

fn computed_expression(query: &str, value: &Value) -> Option<String> {
    Some(match value {
        value if super::validate::sum_has_text(value) => super::validate::joined_text(value)?,
        Value::Binary {
            range: Some(range), ..
        } => query.get(range.clone())?.trim().to_owned(),
        Value::Call(call) => query.get(call.start..call.end)?.to_owned(),
        _ => value.render(),
    })
}

fn literal_text_filter(input: &str, op: &str, text: &str) -> Option<String> {
    if text.contains(['?', '\\']) {
        return filter_scope::text_operator(input, op, text, false);
    }
    Some(format!("{input}={}", parser::text_at(op, text, true)?))
}

/// The advice for a function that CQL does not have, as the end of a message.
fn foreign_function(
    query: &str,
    call: &Call,
    name: &str,
    scalar: bool,
    nested: bool,
) -> Option<String> {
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
        let cql = literal_text_filter(&field(name), &method.to_ascii_lowercase(), text)?;
        return passes(&cql).then(|| format!(" For literal text, write {cql}."));
    }
    let lead = match name {
        "datediff" => " Epoch timestamps are in milliseconds. To subtract two such fields,",
        "dateadd" => " To add a fixed span to an epoch timestamp, use milliseconds.",
        "unixtimestamp" => " now() returns epoch milliseconds. For whole seconds,",
        "makelist" | "collectlist" | "arrayagg" | "groupconcat" | "stringagg" | "listagg" => {
            " CQL's collect() gathers distinct values and does not guarantee order."
        }
        "distinct" | "unique" | "dedup" if nested => {
            return Some(" For distinct values, write a form such as collect(a). For their number, set distinct=true in count().".into());
        }
        "countif" if nested => {
            return ready("stats(function={depth>5 | count()})").then(|| {
                " Put the condition in an aggregate pipeline. Write a form such as {depth>5 | count()}.".into()
            });
        }
        "datetrunc" | "startofday" | "startofhour" | "floortime" => {
            " To aggregate events into time intervals,"
        }
        _ => " In CQL,",
    };
    let lead = if name == "dateadd" {
        format!("{lead} For one hour,")
    } else if lead.ends_with('.') {
        format!("{lead} To gather distinct values,")
    } else {
        lead.into()
    };
    let (own, general) = counterpart(name, scalar)?;
    let (_, arguments) = query.get(call.start..call.end)?.split_once('(')?;
    let arguments = parts(arguments.strip_suffix(')')?);
    let own = match (own.split_once("{0}"), arguments.as_slice()) {
        (Some((before, after)), [argument]) => Some(format!("{before}{argument}{after}")),
        _ => None,
    };
    let check = |cql: &str| {
        if scalar && !cql.contains(" := ") {
            ready(&format!("result := {cql}"))
        } else if nested {
            ready(&format!("stats(function={cql})"))
        } else {
            ready(cql)
        }
    };
    if let Some(own) = own.filter(|own| check(own)) {
        Some(format!("{lead} write {own}."))
    } else if check(general) {
        Some(format!("{lead} write a form such as {general}."))
    } else {
        None
    }
}
