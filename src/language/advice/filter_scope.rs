use super::{Effect, Filter, Pattern, Step, field, parser, structure};
use std::ops::Range;

pub(in crate::language) struct FilterScope {
    pub range: Range<usize>,
    pub negated: bool,
}

#[derive(Clone, Copy)]
enum Wrapper {
    Negation,
    Open,
}

/// Skip comments and whitespace while looking for a closing parenthesis.
pub(in crate::language) fn trivia(mut tail: &str) -> &str {
    tail = tail.trim_start();
    while let Some(length) = super::comment(tail) {
        tail = tail[length..].trim_start();
    }
    tail
}

/// Find unmatched groups and the tokens that could directly wrap the next term.
fn wrappers(prefix: &str) -> (Vec<bool>, Vec<(usize, Wrapper)>) {
    let mut groups = Vec::new();
    let mut trailing = Vec::new();
    let mut rest = trivia(prefix);
    while let Some(ch) = rest.chars().next() {
        let at = prefix.len() - rest.len();
        let end = if rest.starts_with("!=") {
            trailing.clear();
            at + 2
        } else if matches!(ch, '"' | '/') {
            trailing.clear();
            parser::read_value(prefix, at).map_or(at + 1, |(_, end)| end)
        } else if ch == '!' {
            trailing.push((at, Wrapper::Negation));
            at + 1
        } else if ch == '(' {
            let negations = trailing
                .iter()
                .rev()
                .take_while(|(_, wrapper)| matches!(wrapper, Wrapper::Negation))
                .count();
            groups.push(negations % 2 == 1);
            trailing.push((at, Wrapper::Open));
            at + 1
        } else if ch == ')' {
            groups.pop();
            trailing.clear();
            at + 1
        } else {
            let delimiter = |c: char| c.is_whitespace() || "()[],;{}|=<>!\"".contains(c);
            let length = if delimiter(ch) {
                ch.len_utf8()
            } else {
                rest.find(delimiter).unwrap_or(rest.len())
            };
            let token = &rest[..length];
            let boundary = prefix[..at]
                .chars()
                .next_back()
                .is_none_or(|c| c.is_whitespace() || "(!|;{".contains(c));
            if boundary && token.eq_ignore_ascii_case("not") {
                trailing.push((at, Wrapper::Negation));
            } else {
                trailing.clear();
            }
            at + length
        };
        rest = trivia(&prefix[end..]);
    }
    (groups, trailing)
}

pub(in crate::language) fn surrounding_filter(
    input: &str,
    stage: usize,
    mut range: Range<usize>,
) -> Option<FilterScope> {
    let (mut groups, trailing) = wrappers(input.get(stage..range.start)?);
    let mut negated = false;
    for (start, wrapper) in trailing.into_iter().rev() {
        match wrapper {
            Wrapper::Negation => negated = !negated,
            Wrapper::Open => {
                let Some(after) = trivia(input.get(range.end..)?).strip_prefix(')') else {
                    break;
                };
                groups.pop();
                range.end = input.len() - after.len();
            }
        }
        range.start = stage + start;
    }
    if groups.into_iter().any(|negated| negated) {
        return None;
    }
    Some(FilterScope { range, negated })
}

pub(in crate::language) fn negate_filter(form: &str) -> Option<String> {
    if form.starts_with(super::SUCH) {
        return None;
    }
    if let Some(form) = form.strip_prefix("not ").or_else(|| form.strip_prefix('!')) {
        return Some(form.to_owned());
    }
    let parsed = parser::read_query(form)?;
    let [step] = parsed.steps.as_slice() else {
        return None;
    };
    match step {
        Step::Call(call) | Step::Filter(Filter::Call(call))
            if crate::catalog::resolve(call).is_some_and(|call| {
                call.function.resolved_effect(&call.arguments) == Effect::Filter
            }) =>
        {
            Some(format!("!{form}"))
        }
        Step::Filter(Filter::Compare {
            field: name,
            op,
            value,
            ..
        }) if op == "!=" => {
            let value = if form.ends_with("!=*") {
                "*".into()
            } else {
                value.render()
            };
            Some(format!("{}={value}", field(name)))
        }
        Step::Filter(Filter::Compare {
            field: name,
            op,
            value,
            ..
        }) if op == "="
            && (*value == Pattern::Any
                || matches!(&value, Pattern::Text(text) if text.contains('*'))
                || matches!(&value, Pattern::Regex { .. })) =>
        {
            let value = if form.ends_with("=*") {
                "*".into()
            } else {
                value.render()
            };
            Some(format!("{}!={value}", field(name)))
        }
        Step::Filter(Filter::Compare { .. }) => Some(format!("not {form}")),
        Step::Filter(_) if form.starts_with('(') && form.ends_with(')') => {
            Some(format!("not {form}"))
        }
        Step::Filter(_) => Some(format!("not ({form})")),
        _ => None,
    }
}

/// Whether the preceding filter consists only of a source selector.
pub(in crate::language) fn source_filter(prefix: &str) -> bool {
    let prefix = prefix.trim();
    if prefix == "*" {
        return true;
    }
    let Some((name, end)) = parser::read_name(prefix, 0) else {
        return false;
    };
    if !name.starts_with('#') && !name.eq_ignore_ascii_case("source") {
        return false;
    }
    let Some(after) = prefix[end..].trim_start().strip_prefix('=') else {
        return false;
    };
    parser::read_value(prefix, prefix.len() - after.len())
        .is_some_and(|(_, end)| end == prefix.len())
}

pub(in crate::language) fn colon_list_can_be_stage(
    input: &str,
    stage: usize,
    range: &Range<usize>,
) -> bool {
    let before = input[stage..range.start].trim();
    let after = trivia(&input[range.end..]);
    (before.is_empty() || source_filter(before))
        && (after.is_empty() || after.starts_with(['|', ';', '}']))
}

pub(in crate::language) fn text_operator(
    field: &str,
    op: &str,
    text: &str,
    negated: bool,
) -> Option<String> {
    let (start, end) = match op {
        "contains" => ("", ""),
        "startswith" => (r"\A", ""),
        "endswith" => ("", r"\z"),
        _ => return None,
    };
    let sign = if negated { "!=" } else { "=" };
    let text = escaped_regex_text(text);
    Some(format!("{field}{sign}/{start}{text}{end}/i"))
}

pub(super) fn escaped_regex_text(text: &str) -> String {
    let anchored = super::super::plan::regex_literal(text);
    anchored[2..anchored.len() - 2].to_owned()
}

pub(in crate::language) struct ColonFilter {
    pub range: Range<usize>,
    pub form: String,
    pub inline: Option<String>,
}

/// The written field and value of an unambiguous colon filter.
pub(in crate::language) fn colon_filter(input: &str, start: usize) -> Option<ColonFilter> {
    let source = input.get(start..)?;
    let boundary = source
        .find(|c: char| !(c.is_alphanumeric() || "_@#.-:".contains(c)))
        .unwrap_or(source.len());
    let name_end = if source[boundary..].trim_start().starts_with('(') {
        source[..boundary].strip_suffix(':')?.len()
    } else {
        source[..boundary].find(':')?
    };
    let name = &source[..name_end];
    if name.is_empty() || !name.chars().any(|c| c.is_alphabetic() || c == '_') {
        return None;
    }
    let name = field(name);
    let raw = &source[name_end + 1..];
    let value = raw.trim_start();
    let at = input.len() - value.len();
    let (end, form, inline) = if let Some(list) = value.strip_prefix('(') {
        let mut depth = 0;
        let close = structure(list).find_map(|(at, c)| match c {
            '(' => {
                depth += 1;
                None
            }
            ')' if depth == 0 => Some(at),
            ')' => {
                depth -= 1;
                None
            }
            _ => None,
        })?;
        let values = super::list_values(&list[..close])?;
        if values
            .iter()
            .any(|value| value.text().is_some_and(super::network))
        {
            return None;
        }
        let terms = values
            .iter()
            .map(|value| format!("{name}={}", value.render()))
            .collect::<Vec<_>>();
        let inline = format!("({})", terms.join(" or "));
        let form = format!(
            "in({name}, values={})",
            super::Value::Array(values).render()
        );
        (at + close + 2, form, Some(inline))
    } else if raw.starts_with(['[', '{']) {
        let end = raw.find([']', '}'])?;
        let (low, high) = range_bounds(&raw[1..end])?;
        let lower = if raw.starts_with('[') { ">=" } else { ">" };
        let upper = if raw.as_bytes()[end] == b']' {
            "<="
        } else {
            "<"
        };
        let form = match (low == "*", high == "*") {
            (false, false) => format!("({name}{lower}{low} {name}{upper}{high})"),
            (false, true) => format!("{name}{lower}{low}"),
            (true, false) => format!("{name}{upper}{high}"),
            (true, true) => format!("{name}=*"),
        };
        (at + end + 1, form, None)
    } else if raw.starts_with(['>', '<']) {
        let (sign, digits) = raw.split_at(if raw.as_bytes().get(1) == Some(&b'=') {
            2
        } else {
            1
        });
        let digits = digits.trim_start();
        let end = digits.find(filter_boundary).unwrap_or(digits.len());
        let literal = &digits[..end];
        if !super::number(literal) {
            return None;
        }
        (
            input.len() - digits.len() + end,
            format!("{name}{sign}{literal}"),
            None,
        )
    } else if raw.starts_with('/') {
        let (regex, end) = parser::read_value(input, at)?;
        if !matches!(&regex, Pattern::Regex { pattern, .. } if !pattern.is_empty()) {
            return None;
        }
        let form = format!("{name}={}", regex.render());
        if !super::passes(&form) {
            return None;
        }
        (end, form, None)
    } else {
        if raw.len() != value.len() {
            return None;
        }
        let end = value.find(filter_boundary).unwrap_or(value.len());
        let word = &value[..end];
        if !word.contains('*')
            || !word
                .chars()
                .all(|c| c.is_alphanumeric() || "._-*".contains(c))
        {
            return None;
        }
        let form = if word == "*" {
            format!("{name}=*")
        } else {
            format!("{name}={}", super::quote(word))
        };
        (at + end, form, None)
    };
    if input[end..]
        .chars()
        .next()
        .is_some_and(|c| !filter_boundary(c))
    {
        return None;
    }
    Some(ColonFilter {
        range: start..end,
        form,
        inline,
    })
}

fn filter_boundary(c: char) -> bool {
    c.is_whitespace() || ")|;},]".contains(c)
}

fn range_bounds(range: &str) -> Option<(&str, &str)> {
    let mut words = range.split_whitespace();
    let (low, to, high) = (words.next()?, words.next()?, words.next()?);
    (to.eq_ignore_ascii_case("to")
        && words.next().is_none()
        && [low, high]
            .iter()
            .all(|word| *word == "*" || super::number(word)))
    .then_some((low, high))
}

pub(super) fn text_predicate(name: &str) -> bool {
    ["contains", "startswith", "endswith"]
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

pub(in crate::language) fn foreign_predicate(name: &str) -> bool {
    text_predicate(name.rsplit('.').next().unwrap_or(name))
        || ["isnull", "isnotnull", "isempty", "isnotempty"]
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

/// Puts the negation before a call into the suggested filter. Returns the text that a form with the
/// negation replaces.
pub(in crate::language) fn predicate_message(
    input: &str,
    stage: usize,
    range: Range<usize>,
    call: &super::Call,
    message: &mut String,
) -> Option<Range<usize>> {
    if !foreign_predicate(&call.name) {
        // A form for a step of its own has the negation already.
        return message
            .contains(super::OWN_STEP)
            .then(|| surrounding_filter(input, stage, range))?
            .map(|scope| scope.range);
    }
    let (index, marker) = [" Write ", " write "]
        .into_iter()
        .find_map(|marker| message.find(marker).map(|index| (index, marker)))?;
    let form = message[index + marker.len()..].strip_suffix('.')?;
    let scope = surrounding_filter(input, stage, range);
    let Some(scope) = scope else {
        message.truncate(index);
        message.push_str(" Use a field filter. The negation applies to the whole group.");
        return None;
    };
    if !scope.negated {
        return None;
    }
    let form = if call.name.eq_ignore_ascii_case("isempty")
        && let [arg] = call.args.as_slice()
        && let Some(name) = crate::catalog::static_field_name(&arg.value)
    {
        Some(format!("({}=* {}!=\"\")", field(name), field(name)))
    } else {
        negate_filter(form)
    };
    message.truncate(index);
    if let Some(form) = form {
        message.push_str(&format!("{marker}{form}."));
        Some(scope.range)
    } else {
        message.push_str(" Keep the negation when writing the filter.");
        None
    }
}
