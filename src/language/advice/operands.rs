use super::{super::ast::*, checked_filter_edit, comparison_operator, filter_scope::trivia};
use std::ops::Range;

const TRUTH: &str = "CQL_TRUTH_OPERAND";
const TEXT_ORDER: &str = "CQL_TEXT_ORDER";

fn truth(value: &Value) -> bool {
    matches!(value, Value::Bool(_))
        || matches!(value, Value::Unary { op, .. } if op == "!")
        || matches!(value, Value::Binary { op, .. } if comparison_operator(op))
}

fn arithmetic_uses_truth(value: &Value) -> bool {
    matches!(value, Value::Binary { left, op, right, .. } if !comparison_operator(op)
        && (truth(left) || truth(right) || arithmetic_uses_truth(left) || arithmetic_uses_truth(right)))
}

fn incompatible_with_truth(value: &Value) -> bool {
    match value {
        Value::String(text) => !matches!(text.as_str(), "true" | "false"),
        Value::Number(_) => true,
        Value::Unary { .. } | Value::Binary { .. } => !truth(value),
        Value::Call(call) => crate::catalog::function(&call.name).is_some_and(|spec| {
            spec.effect == crate::catalog::Effect::Transform && spec.name.starts_with("math:")
                || matches!(
                    spec.name,
                    "array:length"
                        | "concat"
                        | "duration"
                        | "format"
                        | "formatTime"
                        | "length"
                        | "lower"
                        | "now"
                        | "parseInt"
                        | "round"
                        | "text:length"
                        | "text:substring"
                        | "upper"
                )
        }),
        _ => false,
    }
}

fn explicit_truth(query: &str, range: &Range<usize>, truth_on_left: bool, operator: &str) -> bool {
    let start = if truth_on_left {
        range.start
    } else {
        // The other operand is a bare field. Find the spelling of the right operand.
        let Some((_, left_end)) = super::super::parser::read_expression(query, range.start, 3)
        else {
            return true;
        };
        return trivia(&query[left_end..])
            .strip_prefix(operator)
            .is_none_or(|tail| trivia(tail).starts_with('('));
    };
    trivia(&query[start..]).starts_with('(')
}

fn checked_form(
    query: &str,
    range: &Range<usize>,
    message: &mut String,
    form: String,
    intro: &str,
) {
    if checked_filter_edit(query, range.clone(), &form) {
        message.push_str(&format!(" {intro} `{form}`."));
    }
}

fn chain_hint(
    query: &str,
    range: &Range<usize>,
    stage: Option<(usize, usize)>,
    left: &Value,
    operator: &str,
    right: &Value,
    message: &mut String,
) {
    let Value::Binary {
        left: first,
        op,
        right: middle,
        ..
    } = left
    else {
        return;
    };
    let (first, middle, last) = (first.render(), middle.render(), right.render());
    if matches!(first.as_str(), "true" | "false") && matches!(op.as_str(), "==" | "!=") {
        checked_form(
            query,
            range,
            message,
            format!("{first} {op} ({middle} {operator} {last})"),
            "To compare the flag with the result of the order comparison, write",
        );
        return;
    }
    let first_comparison = format!("{first} {op} {middle}");
    let second_comparison = format!("{middle} {operator} {last}");
    if let Some((start, end)) = stage
        && query
            .get(start..range.start)
            .is_some_and(|head| head.trim().eq_ignore_ascii_case("test("))
        && query
            .get(range.end..end)
            .is_some_and(|tail| tail.trim() == ")")
        && checked_filter_edit(
            query,
            start..end,
            &format!("test({first_comparison}) | test({second_comparison})"),
        )
    {
        message.push_str(&format!(
            " To require both comparisons, write `test({first_comparison}) | test({second_comparison})`."
        ));
    } else {
        checked_form(
            query,
            range,
            message,
            format!("if({first_comparison}, then=({second_comparison}), else=false)"),
            "To require both comparisons, write",
        );
    }
}

fn truth_warning(
    left: &Value,
    operator: &str,
    right: &Value,
    query: &str,
    range: Option<&Range<usize>>,
    stage: Option<(usize, usize)>,
    advises: bool,
) -> Option<String> {
    if !comparison_operator(operator) {
        return None;
    }
    if arithmetic_uses_truth(left) || arithmetic_uses_truth(right) {
        return Some("Arithmetic takes numbers. Use if() to choose a numeric value from the Boolean operand.".into());
    }
    let truth_on_left = truth(left);
    let equality = matches!(operator, "==" | "!=");
    let (boolean, other) = if truth_on_left {
        (left, right)
    } else {
        (right, left)
    };
    if !truth(boolean) {
        return None;
    }
    let ambiguous = equality
        && matches!(other, Value::Word(_))
        && match boolean {
            Value::Unary { value, .. } => matches!(value.as_ref(), Value::Word(_) | Value::Call(_)),
            Value::Binary { .. } => true,
            _ => false,
        }
        && range.is_some_and(|range| !explicit_truth(query, range, truth_on_left, operator));
    if equality
        && (matches!(boolean, Value::Bool(_)) || !(ambiguous || incompatible_with_truth(other)))
    {
        return None;
    }
    let negation = matches!(boolean, Value::Unary { .. });
    let mut message = if negation {
        "The negation happens before the comparison and gives a Boolean.".to_owned()
    } else if matches!(boolean, Value::Binary { .. }) {
        format!(
            "This expression compares the result of {} with another operand.",
            boolean.render()
        )
    } else {
        "An order comparison takes numbers. A Boolean cannot be used as an ordered operand.".into()
    };
    if let Some(range) = range.filter(|r| advises && r.len() <= 160) {
        if let Value::Unary { value, .. } = boolean {
            let (a, b) = if truth_on_left {
                (value.as_ref(), right)
            } else {
                (left, value.as_ref())
            };
            let (a, b) = (a.render(), b.render());
            let form = match operator {
                "==" => format!("{a} != {b}"),
                "!=" => format!("{a} == {b}"),
                _ => format!("!({a} {operator} {b})"),
            };
            checked_form(
                query,
                range,
                &mut message,
                form,
                "To negate the comparison, write",
            );
        } else if truth_on_left && !equality {
            chain_hint(query, range, stage, left, operator, right, &mut message);
        }
        if ambiguous {
            let form = if truth_on_left {
                format!("({}) {operator} {}", left.render(), right.render())
            } else {
                format!("{} {operator} ({})", left.render(), right.render())
            };
            checked_form(
                query,
                range,
                &mut message,
                form,
                "To compare the Boolean result with a flag field, write",
            );
        }
    }
    Some(message)
}

fn bad_order_text(value: &Value) -> Option<&str> {
    let Value::String(text) = value else {
        return None;
    };
    // Infinite numeric strings can participate in order comparisons. NaN has no order.
    (!text.parse::<f64>().is_ok_and(|number| !number.is_nan())).then_some(text)
}

fn plain_decimal(text: &str) -> Option<String> {
    let text = text.trim();
    if text.parse::<f64>().is_ok_and(f64::is_finite) {
        return Some(text.into());
    }
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let integer = unsigned
        .split_once('.')
        .map_or(unsigned, |(integer, _)| integer);
    let separator = if integer.contains(',') { ',' } else { '_' };
    let mut groups = integer.split(separator);
    let head = groups.next()?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(head) || head.len() > 3 || !groups.all(|part| part.len() == 3 && digits(part)) {
        return None;
    }
    let plain = text.replace(separator, "");
    plain
        .parse::<f64>()
        .is_ok_and(f64::is_finite)
        .then_some(plain)
}

fn order_warning(text: &str, left: bool, operand: &Value, operator: &str, advises: bool) -> String {
    let mut message = format!(
        "Order comparisons in expressions take numbers. {} cannot match in this comparison.",
        quote(text)
    );
    if !advises {
        return message;
    }
    if (text.len() == 10 || text.ends_with('Z'))
        && let Some((_, millis)) = super::super::validate::date_milliseconds(text)
    {
        message.push_str(&format!(
            " Convert dates to epoch milliseconds. This date in UTC is {millis}."
        ));
        if let Value::Word(name) = operand {
            let name = field(name);
            let parsed = if name == "dateMillis" {
                "comparisonMillis"
            } else {
                "dateMillis"
            };
            let comparison = if left {
                format!("{millis} {operator} {parsed}")
            } else {
                format!("{parsed} {operator} {millis}")
            };
            let form = format!(
                "parseTimestamp(\"yyyy-MM-dd\", field={name}, as={parsed}, timezone=\"UTC\") | test({comparison})"
            );
            checked_form(
                "",
                &(0..0),
                &mut message,
                form,
                "If the field holds dates in yyyy-MM-dd format, write",
            );
        }
    } else if let Some(millis) = super::super::plan::duration_millis(text) {
        message.push_str(&format!(" If the field holds milliseconds, use {millis}."));
    } else if let Some(bytes) = super::size(text) {
        message.push_str(&format!(" If the field holds bytes, use {bytes}."));
    } else if let Some(number) = text.strip_suffix('%').and_then(|n| n.parse::<f64>().ok())
        && number.is_finite()
    {
        message.push_str(&format!(
            " If the field holds a fraction, use {}.",
            number / 100.0
        ));
    } else {
        if let Some(plain) = plain_decimal(text) {
            message.push_str(&format!(" For a number, write {plain}."));
        } else {
            message.push_str(" Use == or != to compare text for equality.");
            if let Value::Word(name) = operand {
                checked_form(
                    "",
                    &(0..0),
                    &mut message,
                    format!("sort({}, type=string)", field(name)),
                    "To order rows by that field as text, write",
                );
            }
            if text.split('.').count() >= 3
                && text
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            {
                message.push_str(" Use splitString() to compare version components as numbers.");
            }
        }
    }
    message
}

pub(in crate::language) fn warning(
    value: &Value,
    query: &str,
    stage: Option<(usize, usize)>,
    advises: bool,
) -> Option<(&'static str, String)> {
    let Value::Binary {
        left,
        op,
        right,
        range,
    } = value
    else {
        return None;
    };
    if let Some(message) = truth_warning(left, op, right, query, range.as_ref(), stage, advises) {
        return Some((TRUTH, message));
    }
    if !matches!(op.as_str(), "<" | ">" | "<=" | ">=") {
        return None;
    }
    if let Some(text) = bad_order_text(left) {
        Some((TEXT_ORDER, order_warning(text, true, right, op, advises)))
    } else {
        bad_order_text(right)
            .map(|text| (TEXT_ORDER, order_warning(text, false, left, op, advises)))
    }
}
