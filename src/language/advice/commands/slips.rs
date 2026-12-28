use super::*;
use crate::language::advice::slips::{checked_replacement, fallback_word, template_format};

/// Repair a refused stage, including failures inside a branch or an argument.
pub(in crate::language::advice) fn repair(input: &str, stop: &Stop) -> Option<Advice> {
    let length = command_stage_length(input.get(stop.stage..)?);
    if let Some(repair) = repair_stage(input, stop.stage..stop.stage + length) {
        return Some(repair);
    }

    let scope = top_level(input, "|");
    let start = scope
        .iter()
        .rfind(|(at, _)| *at < stop.stage)
        .map_or(0, |(i, _)| i + 1);
    let end = scope
        .iter()
        .find(|(at, _)| *at >= stop.stage)
        .map_or(input.len(), |(i, _)| *i);
    let source = input.get(start..end)?.trim();
    let start = start + (input[start..end].len() - input[start..end].trim_start().len());
    if start == stop.stage && source.len() == length {
        return None;
    }
    repair_stage(input, start..start + source.len())
}

fn repair_stage(input: &str, range: Range<usize>) -> Option<Advice> {
    let source = without_comments(input.get(range.clone())?);
    let source = source.trim();

    let (why, form) = control_flow(source)
        .map(|form| {
            let why = if assigned(source, &[":="]).is_some() {
                "A case is a step. Assign the field in each branch."
            } else {
                "Use a case block with a filter and a pipe before each branch's steps."
            };
            (why, form)
        })
        .or_else(|| scalar(source))
        .or_else(|| {
            having(source).map(|form| ("Filter the aggregate result in a separate step.", form))
        })
        .or_else(|| call_arguments(source).map(|form| ("Use CQL argument syntax.", form)))
        .or_else(|| {
            divided_assignment(source).map(|form| ("Use := to assign the calculation.", form))
        })
        .or_else(|| {
            aggregate_stage_alias(source)
                .map(|form| ("An aggregate names its result with as=.", form))
        })?;
    if !checked_replacement(input, range.clone(), &form) {
        return None;
    }
    let mut message = format!("{why} Write {form}.");
    if form.ends_with("; * }") && source.contains(":=") {
        message.push_str(" The last branch keeps unmatched events without setting the field.");
    }
    Some((range, message))
}

/// Separators outside strings, comments, regex literals and nested groups.
fn top_level(text: &str, needles: &str) -> Vec<(usize, char)> {
    let mut found = Vec::new();
    let mut chars = text.char_indices().peekable();
    let (mut depth, mut quote, mut escaped) = (0_usize, None, false);
    while let Some((at, ch)) = chars.next() {
        if let Some(delimiter) = quote {
            if ch == delimiter && !escaped {
                quote = None;
            }
            escaped = ch == '\\' && !escaped;
            continue;
        }
        if matches!(ch, '"' | '`') {
            quote = Some(ch);
            escaped = false;
            continue;
        }
        if ch == '/' {
            let before = &text[..at];
            let tail = &text[at..];
            let skip = if before.is_empty()
                || before.ends_with(char::is_whitespace)
                || before.ends_with(['|', '(', '{', '[', ','])
            {
                comment(tail)
            } else {
                None
            }
            .or_else(|| {
                let before = before.trim_end();
                if before.is_empty() || before.ends_with(['=', '|', '(', '{', '[', ',']) {
                    parser::regex_delimiter(&tail[1..]).ok().map(|end| end + 2)
                } else {
                    None
                }
            });
            if let Some(skip) = skip {
                while chars.peek().is_some_and(|(index, _)| *index < at + skip) {
                    chars.next();
                }
                continue;
            }
        }
        if (depth == 0 || depth == 1 && ch == '}') && needles.contains(ch) {
            found.push((at, ch));
        }
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    found
}

fn split_top<'a>(text: &'a str, separators: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut start = 0;
    for (index, ch) in top_level(text, separators) {
        parts.push(text[start..index].trim());
        start = index + ch.len_utf8();
    }
    parts.push(text[start..].trim());
    parts
}

fn split_keyword<'a>(text: &'a str, keyword: &str) -> Option<(&'a str, &'a str)> {
    let tokens = words(text);
    let token = tokens
        .iter()
        .find(|word| word.eq_ignore_ascii_case(keyword))?;
    let at = token.as_ptr() as usize - text.as_ptr() as usize;
    Some((text[..at].trim_end(), text[at + token.len()..].trim_start()))
}

fn keyword<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let prefix = text.get(..name.len())?;
    let tail = &text[name.len()..];
    (prefix.eq_ignore_ascii_case(name)
        && (tail.is_empty()
            || tail.starts_with(char::is_whitespace)
            || tail.starts_with(['(', '{'])))
    .then(|| tail.trim_start())
}

fn assigned<'a>(source: &'a str, signs: &[&str]) -> Option<(String, &'a str)> {
    let (target, end) = parser::read_name(source, 0)?;
    let tail = source[end..].trim_start();
    let value = signs.iter().find_map(|sign| tail.strip_prefix(sign))?;
    Some((target, value.trim_start()))
}

fn branch_condition(source: &str) -> Option<String> {
    comparison("search", source)
        .or_else(|| comparison("where", source))
        .or_else(|| {
            let pipeline = parser::read_query(source)?;
            matches!(
                pipeline.steps.as_slice(),
                [Step::Filter(Filter::Text(_) | Filter::Bool(_))]
            )
            .then(|| source.to_owned())
        })
}

fn case_form(branches: Vec<String>) -> Option<String> {
    (!branches.is_empty()).then(|| format!("case {{ {} }}", branches.join("; ")))
}

fn control_flow(source: &str) -> Option<String> {
    if let Some(body) = keyword(source, "if") {
        return if_blocks(body);
    }
    if let Some(body) = keyword(source, "case") {
        return braced_case(body, None);
    }
    let (target, source) = assigned(source, &[":="])?;
    let body = keyword(source, "case")?;
    if body.starts_with('{') {
        braced_case(body, Some(&target))
    } else {
        when_case(body, &target)
    }
}

fn braced_case(body: &str, target: Option<&str>) -> Option<String> {
    let body = body.strip_prefix('{')?.strip_suffix('}')?.trim();
    let parts = split_top(body.trim_end_matches(';'), ";,");
    let mut branches = Vec::new();
    let mut changed = target.is_some() || !top_level(body, ",").is_empty();
    let mut fallback = false;
    for (index, branch) in parts.iter().enumerate() {
        let (at, width, native) = branch_separator(branch)?;
        let condition = branch[..at].trim_end();
        let value = branch[at + width..].trim_start();
        let last = index + 1 == parts.len();
        let condition = if last && (condition == "*" || fallback_word(condition)) {
            fallback = true;
            changed |= condition != "*";
            "*".into()
        } else {
            branch_condition(condition)?
        };
        let value = if let Some(target) = target {
            branch_assignment(target, value)?
        } else {
            value.to_owned()
        };
        changed |= !native;
        branches.push(format!("{condition} | {value}"));
    }
    if target.is_some() && !fallback {
        branches.push("*".into());
    }
    changed.then(|| case_form(branches)).flatten()
}

fn branch_separator(branch: &str) -> Option<(usize, usize, bool)> {
    for (at, ch) in top_level(branch, "|:=-") {
        let tail = &branch[at..];
        if ch == '|' && !tail.starts_with("||") {
            return Some((at, 1, true));
        }
        if tail.starts_with("=>") || tail.starts_with("->") {
            return Some((at, 2, false));
        }
        if ch == ':' && !tail.starts_with(":=") {
            // A namespace colon can also occur in a condition, and field:(a or b) is a borrowed filter.
            let left = branch[..at].trim_end();
            let values = tail[1..].trim_start().starts_with('(');
            if fallback_word(left) || left == "*" || !values && branch_condition(left).is_some() {
                return Some((at, 1, false));
            }
        }
    }
    None
}

fn branch_assignment(target: &str, value: &str) -> Option<String> {
    let form = assignment_form(target, value)?;
    // Each result sets the named field. A borrowed command that expands to a pipeline is ambiguous here.
    let pipeline = parser::read_query(&form)?;
    matches!(pipeline.steps.as_slice(), [Step::Assign { .. }]).then_some(form)
}

fn block(source: &str) -> Option<(&str, &str, &str)> {
    let boundaries = top_level(source, "{}");
    let &[(open, '{'), (close, '}'), ..] = boundaries.as_slice() else {
        return None;
    };
    Some((
        source[..open].trim(),
        source[open + 1..close].trim(),
        source[close + 1..].trim(),
    ))
}

fn if_blocks(mut source: &str) -> Option<String> {
    let mut branches = Vec::new();
    loop {
        let (condition, body, tail) = block(source)?;
        let condition = if let Some(inner) = condition
            .strip_prefix('(')
            .and_then(|c| c.strip_suffix(')'))
        {
            inner.trim()
        } else {
            condition
        };
        branches.push(format!("{} | {body}", branch_condition(condition)?));
        let tail = keyword(tail, "else")?;
        if let Some(next) = keyword(tail, "if") {
            source = next;
        } else {
            let ("", last, "") = block(tail)? else {
                return None;
            };
            branches.push(format!("* | {last}"));
            return case_form(branches);
        }
    }
}

fn when_case(source: &str, target: &str) -> Option<String> {
    let tokens = words(source);
    let end = *tokens.last()?;
    if !end.eq_ignore_ascii_case("end") {
        return None;
    }
    let mut tail = source[..source.len() - end.len()].trim_end();
    let mut branches = Vec::new();
    loop {
        let body = keyword(tail, "when")?;
        let (condition, results) = split_keyword(body, "then")?;
        let when = split_keyword(results, "when");
        let fallback = split_keyword(results, "else");
        let next = match (when, fallback) {
            (Some((value, _)), Some((last, _))) if last.len() < value.len() => fallback,
            (Some(_), _) => when,
            (None, _) => fallback,
        };
        let value = next.map_or(results, |(value, _)| value);
        branches.push(format!(
            "{} | {}",
            branch_condition(condition)?,
            branch_assignment(target, value)?
        ));
        tail = results[value.len()..].trim_start();
        if let Some(last) = keyword(tail, "else") {
            branches.push(format!("* | {}", branch_assignment(target, last)?));
            return case_form(branches);
        }
        if tail.is_empty() {
            branches.push("*".into());
            return case_form(branches);
        }
    }
}

fn scalar(source: &str) -> Option<(&'static str, String)> {
    let (target, body) = assigned(source, &[":="])?;
    let target = field(&target);
    if let Some(text) = body
        .strip_prefix(['f', 'F'])
        .filter(|text| text.starts_with('"'))
    {
        let (Value::String(text), end) = parser::read_expression(text, 0, 0)? else {
            return None;
        };
        if end + 1 != body.len() {
            return None;
        }
        return Some((
            "Use format() to insert field values.",
            format!("{target} := {}", template_format(&text)?),
        ));
    }
    if let Some(text) = body
        .strip_prefix('`')
        .and_then(|rest| rest.strip_suffix('`'))
    {
        if text.contains(['`', '\\']) {
            return None;
        }
        return Some((
            "Use format() to insert field values.",
            format!("{target} := {}", template_format(text)?),
        ));
    }
    let (why, condition, yes, no) = if let Some(body) = keyword(body, "if") {
        let (condition, branches) = split_keyword(body, "then")?;
        let (yes, no) = split_keyword(branches, "else")?;
        ("if() takes both results as arguments.", condition, yes, no)
    } else {
        let delimiters = top_level(body, "?:");
        if delimiters.len() >= 2 && delimiters.iter().all(|(_, ch)| *ch == '?') {
            let mut start = 0;
            let mut values = Vec::new();
            for pair in delimiters.chunks(2) {
                let &[(left, '?'), (right, '?')] = pair else {
                    return None;
                };
                if left + 1 != right {
                    return None;
                }
                values.push(raw_value(body[start..left].trim())?);
                start = right + 1;
            }
            values.push(raw_value(body[start..].trim())?);
            return Some((
                "Use coalesce() to choose the first available value.",
                format!("{target} := coalesce([{}])", values.join(", ")),
            ));
        }
        let &[(question, '?'), (colon, ':')] = delimiters.as_slice() else {
            return None;
        };
        (
            "CQL has no ? operator.",
            body[..question].trim_end(),
            body[question + 1..colon].trim(),
            body[colon + 1..].trim_start(),
        )
    };
    let condition = inline_condition(condition)?;
    Some((
        why,
        format!(
            "{target} := if({condition}, then={}, else={})",
            raw_value(yes)?,
            raw_value(no)?
        ),
    ))
}

fn raw_value(source: &str) -> Option<&str> {
    let (_, end) = parser::read_expression(source, 0, 0)?;
    (end == source.len()).then_some(source)
}

fn inline_condition(source: &str) -> Option<String> {
    let source = source
        .strip_prefix('(')
        .and_then(|inner| inner.strip_suffix(')'))
        .map(str::trim)
        .filter(|inner| raw_value(inner).is_some())
        .unwrap_or(source);
    if let Some((value, end)) = parser::read_expression(source, 0, 0)
        && end == source.len()
        && (matches!(value, Value::Word(_) | Value::Bool(_))
            || matches!(&value, Value::Binary { op, .. } if comparison_operator(op)))
    {
        return Some(source.to_owned());
    }
    let condition = comparison("where", source)?;
    Some(
        condition
            .strip_prefix("test(")
            .and_then(|rest| rest.strip_suffix(')'))
            .unwrap_or(&condition)
            .to_owned(),
    )
}

fn having(source: &str) -> Option<String> {
    let (aggregate, condition) = split_keyword(source, "having")?;
    let pipeline = parser::read_query(aggregate)?;
    let [Step::Call(call)] = pipeline.steps.as_slice() else {
        return None;
    };
    catalog::function(&call.name).filter(|f| f.effect == Effect::Aggregate)?;
    Some(format!(
        "{aggregate} | {}",
        comparison("search", condition).or_else(|| comparison("where", condition))?
    ))
}

fn divided_assignment(source: &str) -> Option<String> {
    let (target, body) = assigned(source, &["="])?;
    let body = body.strip_prefix('(')?.strip_suffix(')')?.trim();
    let (Value::Binary { op, .. }, end) = parser::read_expression(body, 0, 0)? else {
        return None;
    };
    (op == "/" && end == body.len()).then(|| format!("{} := {body}", field(&target)))
}

fn call_arguments(source: &str) -> Option<String> {
    let (target, source) =
        assigned(source, &[":="]).map_or((None, source), |(target, body)| (Some(target), body));
    let form = rewrite_call(source, 0)?;
    Some(match target {
        Some(target) => format!("{} := {form}", field(&target)),
        None => form,
    })
}

fn rewrite_call(source: &str, depth: usize) -> Option<String> {
    if depth >= crate::contracts::MAX_DEPTH {
        return None;
    }
    let (name, arguments) = source.split_once('(')?;
    let spec = catalog::function(name.trim_end())?;
    let arguments = arguments.strip_suffix(')')?;
    let mut changed = false;
    let mut parts = Vec::new();
    for (index, argument) in split_top(arguments, ",").into_iter().enumerate() {
        let named = assigned(argument, &["="]);
        let (key, value) = named.as_ref().map_or_else(
            || (spec.positional.get(index).copied().unwrap_or(""), argument),
            |(key, value)| (key.as_str(), *value),
        );
        let kind = spec.argument_kind(key);
        let repair = if matches!(kind, Some("t" | "d"))
            || kind == Some("s") && matches!(key, "span" | "minSpan" | "duration")
        {
            compact_duration(value)
        } else if kind == Some("g") {
            aggregate_argument_form(value, depth + 1)
        } else {
            None
        };
        if let Some(repair) = repair {
            changed = true;
            parts.push(if named.is_some() {
                format!("{key}={repair}")
            } else {
                repair
            });
        } else {
            parts.push(argument.to_owned());
        }
    }
    changed.then(|| format!("{name}({})", parts.join(", ")))
}

fn compact_duration(value: &str) -> Option<String> {
    let mut tokens = value.split_whitespace();
    let (amount, unit, None) = (tokens.next()?, tokens.next()?, tokens.next()) else {
        return None;
    };
    let count = amount.strip_prefix('-').unwrap_or(amount);
    count.parse::<u64>().ok()?;
    let unit = match unit.to_ascii_lowercase().as_str() {
        "ms" | "millisecond" | "milliseconds" => "ms",
        "s" | "sec" | "secs" | "second" | "seconds" => "s",
        "m" | "min" | "mins" | "minute" | "minutes" => "m",
        "h" | "hr" | "hrs" | "hour" | "hours" => "h",
        "d" | "day" | "days" => "d",
        "w" | "wk" | "wks" | "week" | "weeks" => "w",
        _ => return None,
    };
    Some(format!("{amount}{unit}"))
}

fn aggregate_argument_form(value: &str, depth: usize) -> Option<String> {
    if let Some(inner) = value
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        let mut changed = false;
        let mut arguments = Vec::new();
        for arg in split_top(inner, ",") {
            let repaired = aggregate_alias(arg).or_else(|| rewrite_call(arg, depth));
            changed |= repaired.is_some();
            arguments.push(repaired.unwrap_or_else(|| arg.to_owned()));
        }
        return changed.then(|| format!("[{}]", arguments.join(", ")));
    }
    aggregate_alias(value).or_else(|| rewrite_call(value, depth))
}

pub(in crate::language) fn aggregate_stage_alias(source: &str) -> Option<String> {
    let (_, body) = assigned(source, &["="])?;
    if !body.ends_with(')') {
        return None;
    }
    aggregate_alias(source)
}

fn aggregate_alias(value: &str) -> Option<String> {
    let value = if let Some(inner) = value
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    {
        inner.trim()
    } else {
        value
    };
    let (target, body) = assigned(value, &[":=", "="])?;
    if !value.starts_with('"') && (!bare_field(&target) || reserved_field_prefix(&target)) {
        return None;
    }
    let (value, end) = parser::read_expression(body, 0, 0)?;
    if end != body.len() || catalog::assigned_aggregate(&value).is_none() {
        return None;
    }
    let mut call = catalog::aliased_call(&target, &value)?;
    call.args.last_mut()?.value = Value::Word(field(&target));
    Some(call.render())
}

pub(in crate::language) fn aggregate_division(
    query: &str,
    range: Range<usize>,
    projected: &BTreeSet<String>,
) -> Option<String> {
    let stage = without_comments(query.get(range.clone())?);
    let (target, source) = assigned(stage.trim_end(), &["="])?;
    if projected.contains(&target) {
        return None;
    }
    let (
        Value::Binary {
            op, left, right, ..
        },
        end,
    ) = parser::read_expression(source, 0, 0)?
    else {
        return None;
    };
    let known = |arg: &Value| matches!(arg, Value::Word(name) if projected.contains(name));
    let operand = |arg: &Value| known(arg) || matches!(arg, Value::Number(_));
    if op != "/"
        || end != source.len()
        || !operand(&left)
        || !operand(&right)
        || !(known(&left) || known(&right))
    {
        return None;
    }
    let form = format!("{} := {source}", field(&target));
    checked_replacement(query, range, &form).then_some(form)
}
