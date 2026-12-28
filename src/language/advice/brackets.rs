use super::{Advice, LONGEST, comment, passes};
use crate::language::parser::{Stop, TRAILING, regex_delimiter};

pub(super) fn repair(input: &str, stop: &Stop) -> Option<Advice> {
    let mut open = Vec::new();
    let mut early_pipe = None;
    let mut previous = None;
    let mut word = "";
    let mut chars = input.char_indices().peekable();
    let mut comments = stop.comments.iter().peekable();
    let mut regexes = stop.regexes.iter().peekable();
    let mut may_close_block = true;
    while let Some((at, ch)) = chars.next() {
        let tail = &input[at..];
        if ch.is_whitespace() {
            continue;
        }
        while comments.peek().is_some_and(|range| range.start < at) {
            comments.next();
        }
        if let Some(range) = comments.next_if(|range| range.start == at) {
            advance(&mut chars, range.end);
            continue;
        }
        while regexes.peek().is_some_and(|range| range.start < at) {
            regexes.next();
        }
        if let Some(range) = regexes.next_if(|range| range.start == at) {
            advance(&mut chars, range.end);
        } else if at >= stop.pos
            && (tail.starts_with("//") || may_close_block && tail.starts_with("/*"))
        {
            if let Some(length) = comment(tail) {
                advance(&mut chars, at + length);
                continue;
            }
            may_close_block = false;
        } else if ch == '"' {
            let mut escaped = false;
            for (_, next) in chars.by_ref() {
                if !escaped && next == '"' {
                    break;
                }
                escaped = !escaped && next == '\\';
            }
        } else if ch == '/'
            && (previous.is_none_or(|c| "=~!|({;,>[".contains(c))
                || matches!(word, "or" | "OR" | "and" | "AND" | "not" | "NOT")
                || previous == Some(')') && input[..at].ends_with(char::is_whitespace))
        {
            let length = match regex_delimiter(&tail[1..]) {
                Ok(end) => end + 2,
                Err(end) => end + 1,
            };
            advance(&mut chars, at + length);
        } else if ch.is_alphanumeric() || ch == '_' {
            let length = tail
                .find(|c: char| !c.is_alphanumeric() && c != '_')
                .unwrap_or(tail.len());
            word = &tail[..length];
            advance(&mut chars, at + length);
            previous = Some(ch);
            continue;
        } else {
            match ch {
                '(' | '[' | '{' => open.push((at, ch)),
                ')' | ']' | '}' => match open.last().copied() {
                    Some((_, bracket)) if closing(bracket) == ch => {
                        open.pop();
                    }
                    Some((start, bracket)) => {
                        if input.len() < LONGEST {
                            let mut repaired = input.to_owned();
                            repaired.remove(at);
                            if passes(&repaired) {
                                return Some(extra(at, ch));
                            }
                        }
                        return Some(missing(input, stop.stage, start, bracket, at, Some(ch)));
                    }
                    None => {
                        if let Some(advice) = early_call_end(input, stop, at) {
                            return Some(advice);
                        }
                        return Some(extra(at, ch));
                    }
                },
                '|' if at == stop.pos => {
                    early_pipe = open.last().copied().filter(|(_, ch)| *ch != '{');
                }
                _ => {}
            }
        }
        previous = Some(ch);
        word = "";
    }
    let (start, bracket) = open.pop()?;
    let at = if early_pipe == Some((start, bracket)) || stop.pos == input.len() {
        stop.end.max(start + 1)
    } else {
        input.trim_end().len()
    };
    Some(missing(input, stop.stage, start, bracket, at, None))
}

fn extra(at: usize, bracket: char) -> Advice {
    (
        at..at + 1,
        format!("Closing bracket `{bracket}` has nothing to close. Remove it."),
    )
}

fn advance(chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>, end: usize) {
    while chars.peek().is_some_and(|(at, _)| *at < end) {
        chars.next();
    }
}

fn closing(open: char) -> char {
    match open {
        '(' => ')',
        '[' => ']',
        '{' => '}',
        _ => unreachable!(),
    }
}

fn missing(
    input: &str,
    step: usize,
    start: usize,
    open: char,
    at: usize,
    wrong: Option<char>,
) -> Advice {
    let close = closing(open);
    let word = |c: char| c.is_alphanumeric() || "_:".contains(c);
    let before = if open == '{' {
        input[..start].trim_end()
    } else {
        &input[..start]
    };
    let name = before.rsplit(|c| !word(c)).next().unwrap_or_default();
    let named = !name.is_empty() && name.len() < 40 && matches!(open, '(' | '{');
    let place = if named && open == '(' {
        format!("in `{name}(`")
    } else if named && open == '{' {
        format!("in `{name} {{`")
    } else {
        format!("`{open}`")
    };
    let mut message = format!("The opening bracket {place} needs a closing `{close}`.");
    let region_start = if named {
        before.len() - name.len()
    } else {
        start
    };
    let region_start = if step <= region_start {
        step
    } else {
        region_start
    };
    if region_start <= at && input.len() < LONGEST {
        let mut form = input.to_owned();
        form.insert(at, close);
        let mut accepted = passes(&form);
        if !accepted && wrong.is_some() {
            form.remove(at + 1);
            accepted = passes(&form);
        }
        let region_end = if wrong.is_some() { form.len() } else { at + 1 };
        if accepted && let Some(piece) = form.get(region_start..region_end) {
            message += &format!(" Write `{}` here.", piece.trim_end());
        }
    }
    let range = if wrong.is_some() {
        at..at + 1
    } else {
        start..start + 1
    };
    (range, message)
}

fn early_call_end(input: &str, stop: &Stop, close: usize) -> Option<Advice> {
    if stop.failure.diagnostic.message != TRAILING
        || input.len() >= LONGEST
        || stop.call.end != stop.end
        || close <= stop.pos
        || !input[stop.pos..].starts_with(',')
        || !input[stop.call.clone()].ends_with(')')
        || !input[stop.pos + 1..close].contains('=')
    {
        return None;
    }
    let mut repaired = input.to_owned();
    repaired.remove(stop.call.end - 1);
    if !passes(&repaired) {
        return None;
    }
    let call = &repaired[stop.call.start..close];
    Some((
        stop.pos..stop.pos + 1,
        format!(
            "The call ends at the first closing bracket `)`. Put the arguments inside it. Write `{call}`."
        ),
    ))
}
