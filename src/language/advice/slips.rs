use super::*;

pub(in crate::language) const COMMENT: &str = "CQL_COMMENT_TEXT";
pub(in crate::language) const FALLBACK: &str = "CQL_CASE_FALLBACK";

/// How the advice about text after a regex starts.
pub(in crate::language) const REGEX_END: &str = "The regex ends at the / before ";

/// Advice for `tail`, the text directly after the closing slash of the regex that starts at `regex`.
pub(in crate::language) fn regex_end(input: &str, regex: usize, tail: Range<usize>) -> String {
    let source = &input[regex..tail.end];
    let text = &input[tail.clone()];
    let doubled = input[regex..tail.start].ends_with(r"\\/");
    let cause = if doubled {
        r", because \\ is an escaped backslash"
    } else {
        ""
    };
    let advice = match escaped_slashes(source) {
        Some(repaired) if doubled => {
            format!(r"Remove one backslash in front of each slash: write {repaired}.")
        }
        Some(repaired) => format!(r"A slash inside a regex is written \/, so write {repaired}."),
        None => {
            r"Write a slash inside the regex as \/, or add a space for a separate filter.".into()
        }
    };
    format!("{REGEX_END}{text}{cause}. {advice}")
}

/// The regex from its first to its last slash, with every slash between them escaped.
fn escaped_slashes(source: &str) -> Option<String> {
    let (body, flags) = source.strip_prefix('/')?.rsplit_once('/')?;
    if !parser::valid_literal_regex_flags(flags) {
        return None;
    }
    let mut pattern = String::new();
    let mut in_class = false;
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                let next = chars.next()?;
                // `\\/` stands for an escaped slash, but in a class for both characters.
                if next != '\\' || chars.peek() != Some(&'/') || in_class {
                    pattern.extend(['\\', next]);
                }
            }
            '/' => pattern.push_str(r"\/"),
            _ => {
                in_class = ch == '[' || in_class && ch != ']';
                pattern.push(ch);
            }
        }
    }
    super::super::validate::regex_analysis(&pattern).ok()?;
    Some(format!("/{pattern}/{flags}"))
}

/// `##name=value`, with two signs where a tag has one.
fn doubled_tag(source: &str) -> Option<(usize, String)> {
    let rest = source.strip_prefix("##")?;
    let length = rest
        .find(|ch: char| !(ch.is_alphanumeric() || matches!(ch, '_' | '.' | '-')))
        .unwrap_or(rest.len());
    let (name, after) = rest.split_at(length);
    let operator = after.trim_start_matches([' ', '\t']);
    let value = (operator.strip_prefix("!=")).or_else(|| operator.strip_prefix(['=', '<', '>']))?;
    let words = value
        .lines()
        .next()?
        .split('|')
        .next()?
        .split_whitespace()
        .count();
    // With spaces around the sign, only one value tells a filter from a sentence.
    if !name.starts_with(|ch: char| ch.is_alphabetic() || ch == '_')
        || words == 0
        || operator.len() < after.len() && words > 1
    {
        return None;
    }
    Some((2 + length, format!("A tag has one #. Write #{name}.")))
}

/// Called at a filter token or where the parser expects the next stage separator.
pub(in crate::language) fn comment_text(
    input: &str,
    at: usize,
    stage: usize,
) -> Option<(Range<usize>, String)> {
    let source = &input[at..];
    let head = &input[..at];
    if at == stage
        && let Some((length, message)) = doubled_tag(source)
    {
        return Some((at..at + length, message));
    }
    let prefix = source
        .strip_prefix("--")
        .or_else(|| source.strip_prefix('#'))?;
    let starts = at == stage
        || head
            .chars()
            .rev()
            .find(|ch| *ch == '\n' || !ch.is_whitespace())
            .is_none_or(|ch| ch == '\n');
    let word = |source: &str| source.find(char::is_whitespace).unwrap_or(source.len());
    let first_end = word(prefix);
    let first = &prefix[..first_end];
    let gap = &prefix[first_end..];
    let next = filter_scope::trivia(gap);
    let separator = &gap[..gap.len() - next.len()];
    if !first.is_empty() && (separator.contains(['\n', '\r']) || separator.contains("/*")) {
        let second_end = word(next);
        let second = &next[..second_end];
        let third = filter_scope::trivia(&next[second_end..]);
        let third = &third[..word(third)];
        let plain = |word: &str| {
            !word.is_empty() && word.chars().all(|ch| ch.is_alphanumeric() || ch == '_')
        };
        let directive = source.starts_with('#')
            && ["group", "order", "sort"]
                .iter()
                .any(|head| first.eq_ignore_ascii_case(head))
            && second.eq_ignore_ascii_case("by");
        if plain(first)
            && plain(second)
            && plain(third)
            && (directive || starts && source.starts_with("--"))
        {
            let end = source.len() - gap.len();
            return Some((
                at..at + end,
                "CQL line comments begin with //. Mark each intended comment line.".into(),
            ));
        }
    }
    let space = |ch: char| ch != '\n' && ch != '\r' && ch.is_whitespace();
    if !starts && !(head.ends_with(char::is_whitespace) && prefix.starts_with(space)) {
        return None;
    }
    let line = source.lines().next()?;
    let line = line
        .split_once(" //")
        .or_else(|| line.split_once(" /*"))
        .map_or(line, |(line, _)| line.trim_end());
    let dashes = source.starts_with("--");
    let alone =
        |rest: &str| rest.starts_with(space) || rest.lines().next().is_none_or(str::is_empty);
    let mut tag = String::new();
    // A longer run of dashes is a comment sign too, but not in `-----BEGIN`.
    let prefix = Some(prefix.trim_start_matches('-'))
        .filter(|rest| dashes && alone(rest))
        .unwrap_or(prefix);
    let body = if alone(prefix) {
        &line[source.len() - prefix.len()..]
    } else if !dashes && starts && prefix.starts_with('#') {
        line.trim_start_matches('#')
    } else if starts {
        // `#ripe fruit` and `--count ripe fruit` read as sentences. `--no-sandbox` is a text to find.
        let rest = &line[source.len() - prefix.len()..];
        let words: Vec<_> = rest.split_whitespace().collect();
        let plain = |word: &&str| {
            word.chars()
                .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-'))
        };
        let [name, first, ..] = words.as_slice() else {
            return None;
        };
        if words.len() < if dashes { 3 } else { 2 }
            || !name.starts_with(|ch: char| ch.is_alphabetic() || ch == '_')
            || words.iter().any(|word| word.starts_with('-'))
            || [
                "and", "or", "not", "like", "in", "match", "equals", "exists",
            ]
            .iter()
            .any(|op| first.eq_ignore_ascii_case(op))
            || !words.iter().all(plain)
        {
            return None;
        }
        // Without its operator, a filter on a tag looks the same.
        if words.len() == 2 && !dashes {
            tag = format!("To filter on the tag, write #{name}={first}. ");
        }
        rest
    } else {
        return None;
    };
    let body = body.trim();
    let corrected = if body.is_empty() {
        "//".into()
    } else {
        format!("// {body}")
    };
    Some((
        at..at + line.trim_end().len(),
        format!("{tag}CQL line comments begin with //. Write {corrected}"),
    ))
}

pub(in crate::language) fn comment_failure(input: &str, stop: &Stop) -> Option<Failure> {
    let after_call =
        !stop.call.is_empty() && stop.call.start >= stop.stage && stop.end == stop.call.end;
    let (range, message) = stop
        .terms
        .iter()
        .copied()
        .chain([stop.stage])
        .chain(
            (after_call
                || matches!(
                    stop.failure.diagnostic.message.as_str(),
                    UNREAD | parser::TRAILING
                ))
            .then_some(stop.pos),
        )
        .find_map(|at| comment_text(input, at, stop.stage))?;
    let mut diagnostic = Diagnostic::error(COMMENT, message);
    diagnostic.span = Some(Box::new(span(input, range.start, range.end)));
    Some(Failure {
        diagnostic,
        unsupported: false,
    })
}

pub(in crate::language) fn fallback_word(text: &str) -> bool {
    ["else", "default", "otherwise", "_"]
        .iter()
        .any(|word| text.eq_ignore_ascii_case(word))
}

pub(in crate::language) fn last_case_branch(
    input: &str,
    branch: &Pipeline,
) -> Option<(Range<usize>, Range<usize>)> {
    let [Step::Filter(Filter::Text(Pattern::Text(word))), ..] = branch.steps.as_slice() else {
        return None;
    };
    let start = branch.step_ranges.first()?.start;
    let end = start + word.len();
    if !fallback_word(word) || input.get(start..end)? != word {
        return None;
    }
    Some((start..end, start..branch.step_ranges.last()?.end))
}

pub(in crate::language) fn template_format(text: &str) -> Option<String> {
    let mut text = text;
    let mut format = String::new();
    let mut fields = Vec::new();
    while let Some((prefix, rest)) = text.split_once('{') {
        let (name, rest) = rest.split_once('}')?;
        if prefix.contains('}') || !bare_field(name) || reserved_field_prefix(name) {
            return None;
        }
        let prefix = prefix.strip_suffix('$').unwrap_or(prefix);
        format.push_str(&prefix.replace('%', "%%"));
        format.push_str("%s");
        fields.push(field(name));
        text = rest;
    }
    if fields.is_empty() || text.contains('}') {
        return None;
    }
    format.push_str(&text.replace('%', "%%"));
    Some(format!(
        "format({}, field=[{}])",
        quote(&format),
        fields.join(", ")
    ))
}

pub(in crate::language) fn checked_replacement(
    input: &str,
    range: Range<usize>,
    form: &str,
) -> bool {
    let mut repaired = input.to_owned();
    repaired.replace_range(range, form);
    let limit = crate::contracts::MAX_QUERY_UTF16;
    if repaired.len() > limit && repaired.encode_utf16().take(limit + 1).count() > limit {
        return false;
    }
    parser::read_query(&repaired)
        .is_some_and(|query| super::super::validate::ready_for_advice(&query, &repaired))
}
