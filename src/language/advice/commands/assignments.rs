use super::*;
use crate::language::validate::valid_time_format;

pub(super) fn assignments(source: &str) -> Option<Vec<(String, &str)>> {
    let assignments = parts(source);
    let separators = words_with_commas(source, true)
        .iter()
        .filter(|word| **word == ",")
        .count();
    if assignments.len() != separators + 1 {
        return None;
    }
    assignments
        .into_iter()
        .map(|part| {
            let (target, value) = part.split_once('=')?;
            let value = value.trim();
            if value.is_empty() {
                return None;
            }
            Some((alias_name(target.trim())?, value))
        })
        .collect()
}

pub(super) fn assignment_form(target: &str, source: &str) -> Option<String> {
    let target = field(target);
    if event_time_name(source) {
        return Some(format!("{target} := @timestamp"));
    }
    if let Some((name, arguments)) = source.split_once('(')
        && let Some(arguments) = arguments.strip_suffix(')')
    {
        let name = name.trim().to_ascii_lowercase();
        let arguments = parts(arguments);
        if name == "strftime" {
            let [input, pattern] = arguments.as_slice() else {
                return None;
            };
            let Value::String(pattern) = value(pattern)? else {
                return None;
            };
            return (event_time_name(input) && valid_time_format(&pattern)).then(|| {
                format!(
                    "{target} := formatTime({}, field=@timestamp)",
                    quote(&pattern)
                )
            });
        }
        if matches!(name.as_str(), "if" | "iff") {
            let [condition, yes, no] = arguments.as_slice() else {
                return None;
            };
            let condition = comparison("where", condition)?;
            let yes = branch_value(yes)?;
            let no = branch_value(no)?;
            return Some(format!(
                "case {{ {condition} | {target} := {yes}; * | {target} := {no} }}"
            ));
        }
        if name == "case" {
            return conditional_assignment(&target, &arguments);
        }
        if has_time_operand(source) {
            return None;
        }
        match name.as_str() {
            "len" | "strlen" => {
                let [input] = arguments.as_slice() else {
                    return None;
                };
                return Some(format!("{target} := length({})", safe_field(input)?));
            }
            "coalesce" if arguments.len() > 1 => {
                let values: Vec<_> = arguments
                    .iter()
                    .map(|arg| branch_value(arg))
                    .collect::<Option<_>>()?;
                return Some(format!("{target} := coalesce([{}])", values.join(", ")));
            }
            "round" => {
                let (input, digits) = match arguments.as_slice() {
                    [input] => (*input, 0),
                    [input, digits] => (*input, digits.parse().ok()?),
                    _ => return None,
                };
                value(input)?;
                if digits == 0 {
                    if safe_field(input).is_some() {
                        return Some(format!("{target} := round({input})"));
                    }
                    return Some(format!("{target} := {input} | {target} := round({target})"));
                }
                let factor = 10_u32.checked_pow(digits)?;
                return Some(format!(
                    "{target} := ({input}) * {factor} | {target} := round({target}) | {target} := {target} / {factor}"
                ));
            }
            "extract" => {
                let [pattern, "1", input] = arguments.as_slice() else {
                    return None;
                };
                let pattern = conditions::quoted_value(pattern)?;
                return extract_first(&target, &pattern, safe_field(input)?);
            }
            "bin" => {
                let [input, interval] = arguments.as_slice() else {
                    return None;
                };
                let input = safe_field(input)?;
                let interval: u64 = interval.parse().ok()?;
                if interval == 0 {
                    return None;
                }
                return Some(format!(
                    "{target} := {input} / {interval} | {target} := math:floor({target}) * {interval}"
                ));
            }
            "strcat" => {
                let values: Vec<_> = arguments
                    .iter()
                    .map(|argument| value(argument))
                    .collect::<Option<_>>()?;
                return concatenate(&target, values.iter());
            }
            _ => {}
        }
    }
    if has_time_operand(source) {
        return None;
    }
    let tokens = words(source);
    if tokens.contains(&".") {
        let values: Vec<_> = tokens
            .split(|word| *word == ".")
            .map(|part| {
                let [argument] = part else {
                    return None;
                };
                value(argument)
            })
            .collect::<Option<_>>()?;
        return concatenate(&target, values.iter());
    }
    let expression = value(source)?;
    if let Value::Binary { op, .. } = &expression
        && op == "+"
    {
        let mut operands = Vec::new();
        plus_operands(&expression, &mut operands);
        if operands
            .iter()
            .any(|operand| matches!(operand, Value::String(_)))
        {
            return concatenate(&target, operands);
        }
    }
    Some(format!("{target} := {source}"))
}

fn conditional_assignment(target: &str, arguments: &[&str]) -> Option<String> {
    let (pairs, remainder) = arguments.as_chunks::<2>();
    let fallback = remainder.first().copied();
    let mut arms = Vec::new();
    for (index, [condition, value]) in pairs.iter().enumerate() {
        let condition =
            if condition.eq_ignore_ascii_case("true()") || condition.eq_ignore_ascii_case("true") {
                if fallback.is_some() || index + 1 != pairs.len() {
                    return None;
                }
                "*".to_owned()
            } else {
                comparison("where", condition)?
            };
        arms.push(format!(
            "{condition} | {target} := {}",
            branch_value(value)?
        ));
    }
    if let Some(fallback) = fallback {
        arms.push(format!("* | {target} := {}", branch_value(fallback)?));
    }
    if arms.len() < 2 || !arms.last().is_some_and(|arm| arm.starts_with("* | ")) {
        return None;
    }
    Some(format!("case {{ {} }}", arms.join("; ")))
}

fn extract_first(target: &str, pattern: &str, input: &str) -> Option<String> {
    if !target
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        || !target
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    let (mut escaped, mut class) = (false, false);
    for (index, ch) in pattern.char_indices() {
        if !escaped {
            match ch {
                '[' => class = true,
                ']' => class = false,
                '(' if !class => {
                    let rest = &pattern[index + 1..];
                    if rest.starts_with('?') {
                        return None;
                    }
                    let re = format!("{}(?<{target}>{rest}", &pattern[..index]);
                    return Some(format!(
                        "regex({}, field={input}, strict=false)",
                        quote(&re)
                    ));
                }
                _ => {}
            }
        }
        escaped = ch == '\\' && !escaped;
    }
    None
}

pub(super) fn rescales_own_value(value: &Value, target: &str) -> bool {
    let input_of = |call: &Call| {
        matches!(call.args.as_slice(),
            [Arg { name: None, value: Value::Word(input) }] if input == target)
    };
    match value {
        Value::Call(call) if call.name == "round" => input_of(call),
        Value::Binary {
            op, left, right, ..
        } if matches!(right.as_ref(), Value::Number(_)) => match (op.as_str(), left.as_ref()) {
            ("/", Value::Word(input)) => input == target,
            ("*", Value::Call(call)) if call.name == "math:floor" => input_of(call),
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn elapsed_seconds(source: &str, shifted_fields: &BTreeSet<String>) -> Option<String> {
    let pairs = assignments(source)?;
    let [(target, expression)] = pairs.as_slice() else {
        return None;
    };
    let Value::Binary {
        op, left, right, ..
    } = value(expression)?
    else {
        return None;
    };
    let (Value::Word(start), Value::Word(end)) = (left.as_ref(), right.as_ref()) else {
        return None;
    };
    if op != "-" || !shifted_fields.contains(start) || !shifted_fields.contains(end) {
        return None;
    }
    Some(format!(
        "{} := ({} - {}) / 1000",
        field(target),
        field(start),
        field(end)
    ))
}

fn value(source: &str) -> Option<Value> {
    let (value, end) = parser::read_expression(source, 0, 0)?;
    (end == source.len()).then_some(value)
}

fn branch_value(source: &str) -> Option<String> {
    if has_time_operand(source) {
        return None;
    }
    let value = value(source)?;
    match value {
        Value::Word(_) | Value::Number(_) | Value::String(_) | Value::Bool(_) => {
            Some(value.render())
        }
        _ => None,
    }
}

fn plus_operands<'a>(value: &'a Value, terms: &mut Vec<&'a Value>) {
    if let Value::Binary {
        op, left, right, ..
    } = value
        && op == "+"
    {
        plus_operands(left, terms);
        plus_operands(right, terms);
    } else {
        terms.push(value);
    }
}

fn concatenate<'a>(target: &str, operands: impl IntoIterator<Item = &'a Value>) -> Option<String> {
    let mut format = String::new();
    let mut fields = Vec::new();
    for operand in operands {
        match operand {
            Value::String(text) => format.push_str(&text.replace('%', "%%")),
            Value::Word(name) => {
                fields.push(safe_field(name)?);
                format.push_str("%s");
            }
            _ => return None,
        }
    }
    if fields.is_empty() {
        Some(format!("{target} := {}", quote(&format.replace("%%", "%"))))
    } else {
        Some(format!(
            "{target} := format({}, field=[{}])",
            quote(&format),
            fields.join(", ")
        ))
    }
}
