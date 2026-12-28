use super::*;

pub(in crate::language) const COMMENT: &str = "CQL_COMMENT_TEXT";
pub(in crate::language) const FALLBACK: &str = "CQL_CASE_FALLBACK";

/// Called at a filter token or where the parser expects the next stage separator.
pub(in crate::language) fn comment_text(
    input: &str,
    at: usize,
    stage: usize,
) -> Option<(Range<usize>, String)> {
    let source = &input[at..];
    let head = &input[..at];
    let prefix = source
        .strip_prefix("--")
        .or_else(|| source.strip_prefix('#'))?;
    let starts = at == stage
        || head
            .chars()
            .rev()
            .find(|ch| *ch == '\n' || !ch.is_whitespace())
            .is_none_or(|ch| ch == '\n');
    let space = |ch: char| ch != '\n' && ch != '\r' && ch.is_whitespace();
    if !starts && !(head.ends_with(char::is_whitespace) && prefix.starts_with(space)) {
        return None;
    }
    let line = source.lines().next()?;
    let dashes = source.starts_with("--");
    let alone =
        |rest: &str| rest.starts_with(space) || rest.lines().next().is_none_or(str::is_empty);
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
        format!("CQL line comments begin with //. Write {corrected}"),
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
